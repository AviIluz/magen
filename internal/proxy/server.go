package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"magen-v1-core/internal/ca"
	"magen-v1-core/internal/config"
	"magen-v1-core/internal/filter"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/version"
)

// WorkerStatus is returned by the worker's internal /health endpoint.
type WorkerStatus struct {
	OK              bool                `json:"ok"`
	PID             int                 `json:"pid"`
	Version         string              `json:"version"`
	ProxyAddr       string              `json:"proxy_addr"`
	CtrlAddr        string              `json:"ctrl_addr"`
	StartedAt       time.Time           `json:"started_at"`
	UptimeSec       int64               `json:"uptime_sec"`
	Paused          bool                `json:"paused"`
	Level           config.Level        `json:"level"`
	HTTPSInspectOn  bool                `json:"https_inspect_on"`
	CAFingerprint   string              `json:"ca_fingerprint,omitempty"`
	ImagesBlocked   int64               `json:"images_blocked"`
	VideosBlocked   int64               `json:"videos_blocked"`
	Stats           filter.Stats        `json:"stats"`
	RecentBlocks    []filter.BlockEvent `json:"recent_blocks"`
}

// Worker runs the local HTTP/HTTPS filtering proxy (zero-CA domain blocking always on,
// plus full HTTPS MITM media/SafeSearch inspection when local CA is verified in ROOT store).
type Worker struct {
	cfgPath   string
	listsDir  string
	caDir     string
	quotaPath string
	token     string
	store     *config.Store
	engine    *filter.Engine
	caMgr     *ca.Manager
	logger    *logging.Logger
	startedAt time.Time

	httpsReady    atomic.Bool
	imagesBlocked atomic.Int64
	videosBlocked atomic.Int64

	proxyServer *http.Server
	ctrlServer  *http.Server
	transport   *http.Transport

	once     sync.Once
	shutdown chan struct{}
}

var blockedImageSVG = []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="120" height="80" viewBox="0 0 120 80"><rect width="120" height="80" fill="#f1f5f9" stroke="#cbd5e1"/><text x="60" y="44" font-family="Segoe UI,Arial" font-size="11" fill="#64748b" text-anchor="middle">תמונה נחסמה</text></svg>`)

// NewWorker initializes a filtering proxy worker.
func NewWorker(paths config.Paths, logger *logging.Logger, controlToken string) (*Worker, error) {
	store, err := config.LoadStore(paths.ConfigPath)
	if err != nil {
		return nil, err
	}
	engine := filter.NewEngine(store, paths.ListsDir, paths.QuotaStatePath)
	caMgr := ca.NewManager(paths.CADir)
	tr := &http.Transport{
		Proxy: nil, // NEVER loop back through Windows system proxy!
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          100,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
	}
	w := &Worker{
		cfgPath:   paths.ConfigPath,
		listsDir:  paths.ListsDir,
		caDir:     paths.CADir,
		quotaPath: paths.QuotaStatePath,
		token:     controlToken,
		store:     store,
		engine:    engine,
		caMgr:     caMgr,
		logger:    logger,
		startedAt: time.Now(),
		transport: tr,
		shutdown:  make(chan struct{}),
	}
	w.refreshCAState()
	return w, nil
}

// Engine exposes the underlying filter engine (primarily for tests).
func (w *Worker) Engine() *filter.Engine { return w.engine }

func (w *Worker) refreshCAState() {
	cfg := w.store.Get()
	if !cfg.EnableHTTPSInspection {
		w.httpsReady.Store(false)
		return
	}
	st := w.caMgr.VerifyStatus()
	w.httpsReady.Store(st.Verified)
	if st.Verified {
		w.logger.Info("worker", "https_mitm_enabled", fmt.Sprintf("ca_fp=%s", st.Fingerprint))
	}
}

// Start listens on proxyAddr and ctrlAddr (127.0.0.1) and blocks until Shutdown or ctx cancellation.
func (w *Worker) Start(ctx context.Context) error {
	cfg := w.store.Get()
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
	ctrlAddr := fmt.Sprintf("127.0.0.1:%d", cfg.WorkerCtrlPort)

	proxyLn, err := net.Listen("tcp", proxyAddr)
	if err != nil {
		return fmt.Errorf("listen proxy %s: %w", proxyAddr, err)
	}
	ctrlLn, err := net.Listen("tcp", ctrlAddr)
	if err != nil {
		_ = proxyLn.Close()
		return fmt.Errorf("listen worker ctrl %s: %w", ctrlAddr, err)
	}

	w.proxyServer = &http.Server{
		Addr:              proxyLn.Addr().String(),
		Handler:           http.HandlerFunc(w.handleProxy),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	w.ctrlServer = &http.Server{
		Addr:              ctrlLn.Addr().String(),
		Handler:           w.buildCtrlMux(proxyLn.Addr().String(), ctrlLn.Addr().String()),
		ReadHeaderTimeout: 5 * time.Second,
	}

	w.logger.Info("worker", "started", fmt.Sprintf("pid=%d proxy=%s ctrl=%s level=%d https_mitm=%v",
		os.Getpid(), proxyLn.Addr(), ctrlLn.Addr(), cfg.Level, w.httpsReady.Load()))

	errCh := make(chan error, 2)
	go func() {
		if err := w.proxyServer.Serve(proxyLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("proxy serve: %w", err)
		}
	}()
	go func() {
		if err := w.ctrlServer.Serve(ctrlLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("ctrl serve: %w", err)
		}
	}()

	select {
	case <-ctx.Done():
		w.Stop()
		return nil
	case <-w.shutdown:
		w.Stop()
		return nil
	case err := <-errCh:
		w.Stop()
		return err
	}
}

// Stop gracefully closes proxy and control listeners.
func (w *Worker) Stop() {
	w.once.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if w.proxyServer != nil {
			_ = w.proxyServer.Shutdown(ctx)
		}
		if w.ctrlServer != nil {
			_ = w.ctrlServer.Shutdown(ctx)
		}
		if w.transport != nil {
			w.transport.CloseIdleConnections()
		}
		w.logger.Info("worker", "stopped", fmt.Sprintf("pid=%d", os.Getpid()))
		close(w.shutdown)
	})
}

func (w *Worker) buildCtrlMux(proxyAddr, ctrlAddr string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(rw http.ResponseWriter, r *http.Request) {
		cfg := w.store.Get()
		st := WorkerStatus{
			OK:             true,
			PID:            os.Getpid(),
			Version:        version.Version,
			ProxyAddr:      proxyAddr,
			CtrlAddr:       ctrlAddr,
			StartedAt:      w.startedAt,
			UptimeSec:      int64(time.Since(w.startedAt).Seconds()),
			Paused:         w.engine.IsPaused(),
			Level:          cfg.Level,
			HTTPSInspectOn: w.httpsReady.Load(),
			CAFingerprint:  w.caMgr.Fingerprint(),
			ImagesBlocked:  w.imagesBlocked.Load(),
			VideosBlocked:  w.videosBlocked.Load(),
			Stats:          w.engine.Stats(),
			RecentBlocks:   w.engine.RecentBlocks(50),
		}
		writeJSON(rw, http.StatusOK, st)
	})

	requireCtrl := func(next http.HandlerFunc) http.HandlerFunc {
		return func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if w.token != "" && r.Header.Get("X-Magen-Control") != w.token {
				http.Error(rw, "forbidden", http.StatusForbidden)
				return
			}
			next(rw, r)
		}
	}

	mux.HandleFunc("/reload", requireCtrl(func(rw http.ResponseWriter, r *http.Request) {
		reloaded, err := config.LoadStore(w.cfgPath)
		if err != nil {
			w.logger.Error("worker", "reload_failed", err.Error())
			writeJSON(rw, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		cfg := reloaded.Get()
		_ = w.store.Update(func(c *config.Config) error {
			*c = cfg
			return nil
		})
		total, ext := w.engine.ReloadLists()
		w.refreshCAState()
		w.logger.Info("worker", "reloaded", fmt.Sprintf("level=%d total_domains=%d https_mitm=%v ext_files=%v",
			cfg.Level, total, w.httpsReady.Load(), ext))
		writeJSON(rw, http.StatusOK, map[string]any{
			"ok":               true,
			"level":            cfg.Level,
			"total_domains":    total,
			"https_inspect_on": w.httpsReady.Load(),
			"external_files":   ext,
		})
	}))

	mux.HandleFunc("/pause", requireCtrl(func(rw http.ResponseWriter, r *http.Request) {
		w.engine.SetPaused(true)
		w.logger.Warn("worker", "paused", "filtering temporarily paused")
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "paused": true})
	}))

	mux.HandleFunc("/resume", requireCtrl(func(rw http.ResponseWriter, r *http.Request) {
		w.engine.SetPaused(false)
		w.logger.Info("worker", "resumed", "filtering resumed")
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "paused": false})
	}))

	mux.HandleFunc("/shutdown", requireCtrl(func(rw http.ResponseWriter, r *http.Request) {
		w.logger.Info("worker", "shutdown_requested", "control endpoint")
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
		go func() {
			time.Sleep(100 * time.Millisecond)
			w.Stop()
		}()
	}))

	return mux
}

func (w *Worker) handleProxy(rw http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		w.handleConnect(rw, r)
		return
	}
	w.handleHTTP(rw, r)
}

func (w *Worker) isSelfLoop(hostPort string) bool {
	cfg := w.store.Get()
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
		portStr = "80"
	}
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h != "127.0.0.1" && h != "localhost" && h != "::1" {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return false
	}
	return port == cfg.ProxyPort || port == cfg.WorkerCtrlPort
}

func shouldBypassMITM(host string) bool {
	h := filter.NormalizeDomain(host)
	for _, suffix := range []string{
		"windowsupdate.com",
		"update.microsoft.com",
		"crl.microsoft.com",
		"ocsp.digicert.com",
		"ocsp.sectigo.com",
		"ocsp.pki.goog",
	} {
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			return true
		}
	}
	return false
}

func isVideoURLPath(p string) bool {
	low := strings.ToLower(p)
	if strings.Contains(low, "/videoplayback") || strings.Contains(low, "/hls/") || strings.Contains(low, "/dash/") {
		return true
	}
	ext := filepath.Ext(low)
	switch ext {
	case ".mp4", ".webm", ".m3u8", ".mpd", ".mov", ".avi", ".flv", ".mkv", ".m4v", ".m4s":
		return true
	}
	return false
}

func isVideoContentType(ct string) bool {
	low := strings.ToLower(ct)
	return strings.HasPrefix(low, "video/") ||
		strings.Contains(low, "application/vnd.apple.mpegurl") ||
		strings.Contains(low, "application/x-mpegurl") ||
		strings.Contains(low, "application/dash+xml")
}

func isBlockedImageContentType(ct string) bool {
	low := strings.ToLower(ct)
	if !strings.HasPrefix(low, "image/") {
		return false
	}
	// Keep tiny browser favicons so tabs stay clean.
	if strings.Contains(low, "x-icon") || strings.Contains(low, "vnd.microsoft.icon") {
		return false
	}
	return true
}

func (w *Worker) handleConnect(rw http.ResponseWriter, r *http.Request) {
	target := r.Host
	if !strings.Contains(target, ":") {
		target += ":443"
	}
	if w.isSelfLoop(target) {
		http.Error(rw, "loop blocked", http.StatusForbidden)
		return
	}

	// ALWAYS block forbidden domains at CONNECT stage — works WITHOUT CA!
	dec := w.engine.Evaluate(target, "", "CONNECT", true)
	if !dec.Allowed {
		w.logger.Info("proxy", "blocked_https", fmt.Sprintf("domain=%s category=%s source=%s", dec.Domain, dec.Category, dec.RuleSource))
		rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
		rw.Header().Set("X-Magen-Blocked", "true")
		rw.Header().Set("X-Magen-Category", dec.Category)
		rw.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(rw, "Blocked by Magen (%s): %s\n", dec.Category, dec.Domain)
		return
	}

	// If local CA is verified & enabled, decrypt HTTPS to enforce SafeSearch, block videos/images,
	// and serve styled Hebrew block pages inside HTTPS.
	if w.httpsReady.Load() && !w.engine.IsPaused() && !shouldBypassMITM(target) {
		hostOnly, _, err := net.SplitHostPort(target)
		if err != nil {
			hostOnly = target
		}
		if leaf, err := w.caMgr.MintLeafCertificate(hostOnly); err == nil {
			w.handleMITM(rw, target, hostOnly, leaf)
			return
		} else {
			w.logger.Warn("proxy", "leaf_mint_failed", fmt.Sprintf("host=%s err=%v", hostOnly, err))
		}
	}

	// Blind tunnel fallback (domain already verified allowed above).
	upstream, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		http.Error(rw, "upstream connect failed", http.StatusBadGateway)
		return
	}
	hijacker, ok := rw.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(rw, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	if _, err = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		_ = upstream.Close()
		return
	}
	if buf != nil && buf.Reader.Buffered() > 0 {
		buffered := make([]byte, buf.Reader.Buffered())
		if n, rErr := buf.Read(buffered); rErr == nil && n > 0 {
			_, _ = upstream.Write(buffered[:n])
		}
	}
	pipeBoth(clientConn, upstream)
}

func (w *Worker) handleMITM(rw http.ResponseWriter, target, hostOnly string, leaf *tls.Certificate) {
	hijacker, ok := rw.(http.Hijacker)
	if !ok {
		http.Error(rw, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	rawClient, _, err := hijacker.Hijack()
	if err != nil {
		return
	}
	if _, err := rawClient.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = rawClient.Close()
		return
	}

	tlsClient := tls.Server(rawClient, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
	})
	_ = tlsClient.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tlsClient.Handshake(); err != nil {
		_ = tlsClient.Close()
		return
	}
	_ = tlsClient.SetDeadline(time.Time{})

	reader := bufio.NewReader(tlsClient)
	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			break
		}
		req.URL.Scheme = "https"
		if req.URL.Host == "" {
			req.URL.Host = hostOnly
		}
		req.RequestURI = ""

		if w.serveInspectedRequest(tlsClient, req, target, true) {
			break
		}
	}
	_ = tlsClient.Close()
}

func (w *Worker) serveInspectedRequest(clientConn net.Conn, r *http.Request, targetAddr string, isHTTPS bool) (closeConn bool) {
	cfg := w.store.Get()
	dec := w.engine.Evaluate(r.URL.Host, r.URL.String(), r.Method, true)
	if !dec.Allowed {
		w.writeBlockResponse(clientConn, dec, cfg.UIPort)
		return true
	}

	// Aggressive video URL blocking at Strict/Max levels (unless allowlisted).
	if cfg.BlockVideoStreams && cfg.Level >= config.LevelStrict && dec.RuleSource != "override_allow" && isVideoURLPath(r.URL.Path) {
		w.videosBlocked.Add(1)
		w.logger.Info("proxy", "blocked_video_url", fmt.Sprintf("host=%s path=%s", r.URL.Host, r.URL.Path))
		vDec := filter.Decision{
			Allowed:       false,
			Domain:        r.URL.Host,
			Category:      "video",
			CategoryLabel: "וידאו",
			Reason:        "סרטונים חסומים ברמת השמירה הנוכחית",
		}
		w.writeBlockResponse(clientConn, vDec, cfg.UIPort)
		return true
	}

	// Enforce SafeSearch on both HTTP and decrypted HTTPS!
	if cfg.SafeSearchEnabled && cfg.Level >= config.LevelBalancedLight {
		if rewritten, changed := filter.ApplySafeSearchURL(r.URL.String()); changed {
			if u, err := url.Parse(rewritten); err == nil {
				w.logger.Info("proxy", "safesearch_applied", fmt.Sprintf("scheme=%s host=%s", u.Scheme, u.Hostname()))
				r.URL = u
			}
		}
	}

	r.Host = r.URL.Host
	stripHopByHopHeaders(r.Header)
	r.Header.Del("Accept-Encoding") // Simplify safe Content-Type inspection without gzip confusion.

	resp, err := w.transport.RoundTrip(r)
	if err != nil {
		msg := "upstream error"
		_, _ = fmt.Fprintf(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
		return true
	}
	defer resp.Body.Close()

	ct := resp.Header.Get("Content-Type")
	if cfg.BlockVideoStreams && cfg.Level >= config.LevelStrict && dec.RuleSource != "override_allow" && isVideoContentType(ct) {
		w.videosBlocked.Add(1)
		w.logger.Info("proxy", "blocked_video_mime", fmt.Sprintf("host=%s ct=%s", r.URL.Host, ct))
		vDec := filter.Decision{
			Allowed:       false,
			Domain:        r.URL.Host,
			Category:      "video",
			CategoryLabel: "וידאו",
			Reason:        "זרם וידאו נחסם ברמת השמירה הנוכחית",
		}
		w.writeBlockResponse(clientConn, vDec, cfg.UIPort)
		return true
	}

	if cfg.BlockImagesInMax && cfg.Level >= config.LevelMax && dec.RuleSource != "override_allow" && isBlockedImageContentType(ct) {
		w.imagesBlocked.Add(1)
		w.logger.Info("proxy", "blocked_image", fmt.Sprintf("host=%s path=%s ct=%s", r.URL.Host, r.URL.Path, ct))
		_, _ = fmt.Fprintf(clientConn, "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml\r\nX-Magen-Image-Blocked: true\r\nCache-Control: no-store\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(blockedImageSVG))
		_, _ = clientConn.Write(blockedImageSVG)
		return true
	}

	stripHopByHopHeaders(resp.Header)
	resp.Close = true
	resp.Header.Set("Connection", "close")
	if isHTTPS {
		_ = resp.Write(clientConn)
	} else {
		_ = resp.Write(clientConn)
	}
	return true
}

func (w *Worker) writeBlockResponse(conn net.Conn, dec filter.Decision, uiPort int) {
	body := []byte(RenderBlockPageHTML(dec, uiPort))
	hdr := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nX-Magen-Blocked: true\r\nX-Magen-Category: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", dec.Category, len(body))
	_, _ = conn.Write([]byte(hdr))
	_, _ = conn.Write(body)
}

func (w *Worker) handleHTTP(rw http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() && r.Host == "" {
		http.Error(rw, "Magen proxy expects HTTP proxy requests", http.StatusBadRequest)
		return
	}

	targetURL := r.URL
	if !targetURL.IsAbs() {
		parsed, err := url.Parse("http://" + r.Host + r.RequestURI)
		if err != nil {
			http.Error(rw, "bad target URL", http.StatusBadRequest)
			return
		}
		targetURL = parsed
	}
	if w.isSelfLoop(targetURL.Host) {
		http.Error(rw, "loop blocked", http.StatusForbidden)
		return
	}

	cfg := w.store.Get()
	dec := w.engine.Evaluate(targetURL.Host, targetURL.String(), r.Method, true)
	if !dec.Allowed {
		w.logger.Info("proxy", "blocked_http", fmt.Sprintf("domain=%s category=%s source=%s", dec.Domain, dec.Category, dec.RuleSource))
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("X-Magen-Blocked", "true")
		rw.Header().Set("X-Magen-Category", dec.Category)
		rw.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(rw, RenderBlockPageHTML(dec, cfg.UIPort))
		return
	}

	if cfg.BlockVideoStreams && cfg.Level >= config.LevelStrict && dec.RuleSource != "override_allow" && isVideoURLPath(targetURL.Path) {
		w.videosBlocked.Add(1)
		vDec := filter.Decision{
			Allowed:       false,
			Domain:        targetURL.Host,
			Category:      "video",
			CategoryLabel: "וידאו",
			Reason:        "סרטונים חסומים ברמת השמירה הנוכחית",
		}
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.Header().Set("X-Magen-Blocked", "true")
		rw.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(rw, RenderBlockPageHTML(vDec, cfg.UIPort))
		return
	}

	if dec.SafeSearchURL != "" {
		if rewritten, err := url.Parse(dec.SafeSearchURL); err == nil {
			w.logger.Info("proxy", "safesearch_applied", fmt.Sprintf("domain=%s", dec.Domain))
			targetURL = rewritten
		}
	}

	outReq := r.Clone(r.Context())
	outReq.URL = targetURL
	outReq.Host = targetURL.Host
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	resp, err := w.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(rw, fmt.Sprintf("upstream error: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	ct := resp.Header.Get("Content-Type")
	if cfg.BlockVideoStreams && cfg.Level >= config.LevelStrict && dec.RuleSource != "override_allow" && isVideoContentType(ct) {
		w.videosBlocked.Add(1)
		vDec := filter.Decision{
			Allowed:       false,
			Domain:        targetURL.Host,
			Category:      "video",
			CategoryLabel: "וידאו",
			Reason:        "זרם וידאו נחסם ברמת השמירה הנוכחית",
		}
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.Header().Set("X-Magen-Blocked", "true")
		rw.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(rw, RenderBlockPageHTML(vDec, cfg.UIPort))
		return
	}

	if cfg.BlockImagesInMax && cfg.Level >= config.LevelMax && dec.RuleSource != "override_allow" && isBlockedImageContentType(ct) {
		w.imagesBlocked.Add(1)
		rw.Header().Set("Content-Type", "image/svg+xml")
		rw.Header().Set("X-Magen-Image-Blocked", "true")
		rw.Header().Set("Cache-Control", "no-store")
		rw.WriteHeader(http.StatusOK)
		_, _ = io.Copy(rw, bytes.NewReader(blockedImageSVG))
		return
	}

	stripHopByHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			rw.Header().Add(k, v)
		}
	}
	rw.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(rw, resp.Body)
}

func pipeBoth(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if tc, ok := b.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if tc, ok := a.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	_ = b.Close()
	_ = a.Close()
}

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"TE",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	if conn := h.Get("Connection"); conn != "" {
		for _, field := range strings.Split(conn, ",") {
			h.Del(strings.TrimSpace(field))
		}
	}
	for _, k := range hopByHopHeaders {
		h.Del(k)
	}
}

func writeJSON(rw http.ResponseWriter, status int, payload any) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(payload)
}
