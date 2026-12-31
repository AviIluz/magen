package ui

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"magen-v1-core/internal/auth"
	"magen-v1-core/internal/config"
	"magen-v1-core/internal/filter"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/proxy"
	"magen-v1-core/internal/supervisor"
	"magen-v1-core/internal/version"
)

//go:embed index.html
var indexHTML []byte

// Server exposes the local Hebrew web UI, /api/health, and authenticated control endpoints
// bound strictly to 127.0.0.1.
type Server struct {
	paths        config.Paths
	store        *config.Store
	auth         *auth.Manager
	sup          *supervisor.Supervisor
	logger       *logging.Logger
	controlToken string
	testEngine   *filter.Engine
	httpServer   *http.Server
}

// NewServer creates the local UI/API server.
func NewServer(paths config.Paths, store *config.Store, authMgr *auth.Manager, sup *supervisor.Supervisor, logger *logging.Logger, controlToken string) *Server {
	return &Server{
		paths:        paths,
		store:        store,
		auth:         authMgr,
		sup:          sup,
		logger:       logger,
		controlToken: controlToken,
		testEngine:   filter.NewEngine(store, paths.ListsDir, ""),
	}
}

// Start binds to 127.0.0.1:<uiPort> and serves until ctx is cancelled.
func (s *Server) Start(ctx context.Context) error {
	cfg := s.store.Get()
	addr := fmt.Sprintf("127.0.0.1:%d", cfg.UIPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen ui %s: %w", addr, err)
	}
	s.httpServer = &http.Server{
		Addr:              addr,
		Handler:           loopbackOnly(s.buildHandler()),
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.logger.Info("ui", "started", fmt.Sprintf("url=http://%s/", addr))

	errCh := make(chan error, 1)
	go func() {
		if err := s.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.httpServer.Shutdown(shCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(rw, r)
			return
		}
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.Header().Set("Cache-Control", "no-store")
		_, _ = rw.Write(indexHTML)
	})

	mux.HandleFunc("/blocked", func(rw http.ResponseWriter, r *http.Request) {
		dec := filter.Decision{
			Allowed:       false,
			Domain:        r.URL.Query().Get("domain"),
			Category:      r.URL.Query().Get("category"),
			CategoryLabel: r.URL.Query().Get("label"),
			Reason:        r.URL.Query().Get("reason"),
		}
		cfg := s.store.Get()
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		rw.WriteHeader(http.StatusForbidden)
		_, _ = rw.Write([]byte(proxy.RenderBlockPageHTML(dec, cfg.UIPort)))
	})

	// Unauthenticated loopback health check (for CLI, scripts, and monitoring).
	mux.HandleFunc("/api/health", func(rw http.ResponseWriter, r *http.Request) {
		snap := s.sup.Snapshot()
		status := http.StatusOK
		if snap.Mode == supervisor.ModeFailOpen || !snap.OK {
			status = http.StatusServiceUnavailable
		}
		writeJSON(rw, status, map[string]any{
			"ok":                      snap.OK,
			"version":                 version.Version,
			"mode":                    snap.Mode,
			"supervisor_pid":          snap.SupervisorPID,
			"worker_pid":              snap.WorkerPID,
			"worker_healthy":          snap.WorkerHealthy,
			"proxy_addr":              snap.ProxyAddr,
			"proxy_applied":           snap.ProxyApplied,
			"ca_installed":            snap.CAInstalled,
			"ca_verified":             snap.CAVerified,
			"ca_fingerprint":          snap.CAFingerprint,
			"ca_detail":               snap.CADetail,
			"https_inspect_on":        snap.HTTPSInspectOn,
			"safesearch_hosts_active": snap.SafeSearchHostsActive,
			"browser_doh_hardened":    snap.BrowserDoHHardened,
			"last_log_error":          snap.LastLogError,
			"warnings":                snap.Warnings,
			"restart_count":           snap.RestartCount,
			"uptime_sec":              snap.UptimeSec,
			"log_path":                snap.LogPath,
		})
	})

	mux.HandleFunc("/api/status", func(rw http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("X-Magen-Session")
		cfg := s.store.Get()
		// Never return password hash to UI!
		cfg.Auth.PasswordHash = ""
		writeJSON(rw, http.StatusOK, map[string]any{
			"version":    version.Version,
			"supervisor": s.sup.Snapshot(),
			"config":     cfg,
			"auth":       s.auth.GetStatus(tok),
			"categories": filter.AllCategories,
		})
	})

	mux.HandleFunc("/api/logs", func(rw http.ResponseWriter, r *http.Request) {
		linesCount := 100
		if v := r.URL.Query().Get("lines"); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
				linesCount = n
			}
		}
		lines, err := logging.ReadTail(s.paths.LogFile, linesCount)
		if err != nil {
			writeJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(rw, http.StatusOK, map[string]any{"log_path": s.paths.LogFile, "lines": lines})
	})

	mux.HandleFunc("/api/test", func(rw http.ResponseWriter, r *http.Request) {
		domain := r.URL.Query().Get("domain")
		if strings.TrimSpace(domain) == "" {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "חסר דומיין לבדיקה"})
			return
		}
		dec := s.testEngine.Evaluate(domain, "", "TEST", false)
		writeJSON(rw, http.StatusOK, dec)
	})

	// Auth endpoints
	mux.HandleFunc("/api/auth/setup", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var body struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "בקשה לא תקינה"})
			return
		}
		tok, exp, err := s.auth.SetupPassword(body.Password)
		if err != nil {
			s.logger.Warn("auth", "setup_failed", err.Error())
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.logger.Info("auth", "password_configured", "argon2id hash saved (no plaintext)")
		writeJSON(rw, http.StatusOK, map[string]any{"token": tok, "expires_at": exp})
	})

	mux.HandleFunc("/api/auth/login", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var body struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "בקשה לא תקינה"})
			return
		}
		tok, exp, err := s.auth.Login(body.Password)
		if err != nil {
			s.logger.Warn("auth", "login_failed", err.Error())
			code := http.StatusUnauthorized
			if errors.Is(err, auth.ErrCooldownActive) {
				code = http.StatusTooManyRequests
			}
			writeJSON(rw, code, map[string]any{"error": err.Error()})
			return
		}
		s.logger.Info("auth", "login_succeeded", "session issued")
		writeJSON(rw, http.StatusOK, map[string]any{"token": tok, "expires_at": exp})
	})

	mux.HandleFunc("/api/auth/logout", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		s.auth.Logout(r.Header.Get("X-Magen-Session"))
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/auth/change", s.requireAuthorized(func(rw http.ResponseWriter, r *http.Request) {
		var body struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "בקשה לא תקינה"})
			return
		}
		if err := s.auth.ChangePassword(body.CurrentPassword, body.NewPassword); err != nil {
			s.logger.Warn("auth", "password_change_failed", err.Error())
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		s.logger.Info("auth", "password_changed", "all sessions invalidated")
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
	}, false))

	// One-click real live protection check (no password required!).
	mux.HandleFunc("/api/selftest", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		res := s.sup.RunSelfTest()
		s.logger.Info("ui", "selftest_run", fmt.Sprintf("all_critical_ok=%v items=%d", res.AllCriticalOK, len(res.Items)))
		writeJSON(rw, http.StatusOK, res)
	})

	// Install local CA into CurrentUser\ROOT (Windows shows native trust dialog; no password needed).
	mux.HandleFunc("/api/ca/install", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		st, err := s.sup.CAManager().InstallAndVerify(func(event, details string) {
			s.logger.Info("ca", event, details)
		})
		s.sup.InvalidateHealthCache()
		_ = s.sup.ReloadWorker()
		s.sup.RefreshWorkerStatus()
		if err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "ca": st, "error": err.Error()})
			return
		}
		writeJSON(rw, http.StatusOK, map[string]any{"ok": st.Verified, "ca": st})
	})

	// Remove local CA (requires password if one is configured).
	mux.HandleFunc("/api/ca/remove", s.requireAuthorized(func(rw http.ResponseWriter, r *http.Request) {
		removed, err := s.sup.CAManager().RemoveAll(func(event, details string) {
			s.logger.Info("ca", event, details)
		})
		s.sup.InvalidateHealthCache()
		_ = s.sup.ReloadWorker()
		s.sup.RefreshWorkerStatus()
		if err != nil {
			writeJSON(rw, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "removed": removed})
	}, true))

	// Single-action "הפעל / שמור": smart password rule —
	// raising protection level or resuming protection does NOT require a password!
	// Lowering protection level requires password if one is configured.
	mux.HandleFunc("/api/apply", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		var body struct {
			Level             config.Level `json:"level"`
			SafeSearchEnabled *bool        `json:"safe_search_enabled"`
			BlockImagesInMax  *bool        `json:"block_images_in_max"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.Level.Valid() {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "רמת שמירה לא תקינה (1–5)"})
			return
		}
		curCfg := s.store.Get()
		isLowering := body.Level < curCfg.Level
		if isLowering && s.auth.HasPassword() {
			ctrlOK := s.controlToken != "" && r.Header.Get("X-Magen-Control") == s.controlToken
			if !ctrlOK && !s.auth.ValidateToken(r.Header.Get("X-Magen-Session")) {
				writeJSON(rw, http.StatusUnauthorized, map[string]any{"error": "כדי להוריד רמת שמירה צריך לאשר סיסמה."})
				return
			}
		}

		if err := s.store.Update(func(c *config.Config) error {
			c.Level = body.Level
			c.AutoManageProxy = true
			if body.SafeSearchEnabled != nil {
				c.SafeSearchEnabled = *body.SafeSearchEnabled
			}
			if body.BlockImagesInMax != nil {
				c.BlockImagesInMax = *body.BlockImagesInMax
			}
			return nil
		}); err != nil {
			s.logger.Error("ui", "apply_save_failed", err.Error())
			writeJSON(rw, http.StatusInternalServerError, map[string]any{"error": "שמירת ההגדרות נכשלה: " + err.Error()})
			return
		}

		// Ensure protection is active and proxy applied.
		snapBefore := s.sup.Snapshot()
		if snapBefore.Mode == supervisor.ModeFailOpen {
			_ = s.sup.RetryFromFailOpen()
		} else if snapBefore.Mode == supervisor.ModePaused || !snapBefore.ProxyApplied {
			if err := s.sup.Resume(); err != nil {
				s.logger.Error("ui", "apply_resume_failed", err.Error())
				writeJSON(rw, http.StatusInternalServerError, map[string]any{
					"ok":         false,
					"error":      "לא ניתן להפעיל את פרוקסי המערכת: " + err.Error(),
					"supervisor": s.sup.Snapshot(),
				})
				return
			}
		}

		// Push config reload straight to the running worker process and confirm ack.
		reloadErr := s.sup.ReloadWorker()
		if reloadErr != nil {
			deadline := time.Now().Add(2500 * time.Millisecond)
			for time.Now().Before(deadline) {
				time.Sleep(250 * time.Millisecond)
				if reloadErr = s.sup.ReloadWorker(); reloadErr == nil {
					break
				}
			}
		}
		if reloadErr != nil {
			s.logger.Error("ui", "apply_reload_failed", fmt.Sprintf("level=%d err=%v", body.Level, reloadErr))
			writeJSON(rw, http.StatusServiceUnavailable, map[string]any{
				"ok":         false,
				"saved":      true,
				"error":      "הרמה נשמרה, אך מנוע הסינון לא אישר טעינה מיידית: " + reloadErr.Error(),
				"supervisor": s.sup.Snapshot(),
			})
			return
		}

		s.sup.InvalidateHealthCache()
		snap := s.sup.Snapshot()
		s.logger.Info("ui", "apply_succeeded", fmt.Sprintf("level=%d (%s) proxy_applied=%v worker_healthy=%v", body.Level, body.Level.HebrewName(), snap.ProxyApplied, snap.WorkerHealthy))
		writeJSON(rw, http.StatusOK, map[string]any{
			"ok":         snap.OK,
			"saved":      true,
			"enforced":   true,
			"level":      body.Level,
			"supervisor": snap,
		})
	})

	// Protected configuration & control endpoints
	mux.HandleFunc("/api/level", s.requireAuthorized(func(rw http.ResponseWriter, r *http.Request) {
		var body struct {
			Level config.Level `json:"level"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !body.Level.Valid() {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "רמה לא תקינה (1–5)"})
			return
		}
		if err := s.store.Update(func(c *config.Config) error {
			c.Level = body.Level
			return nil
		}); err != nil {
			writeJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		if err := s.sup.ReloadWorker(); err != nil {
			s.logger.Error("ui", "level_reload_failed", err.Error())
			writeJSON(rw, http.StatusServiceUnavailable, map[string]any{
				"ok":    false,
				"saved": true,
				"error": "הרמה נשמרה, אך המנוע לא הגיב לטעינה מחדש: " + err.Error(),
			})
			return
		}
		s.logger.Info("ui", "level_changed", fmt.Sprintf("level=%d (%s)", body.Level, body.Level.HebrewName()))
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "enforced": true, "level": body.Level})
	}, true))

	mux.HandleFunc("/api/protection", s.requireAuthorized(func(rw http.ResponseWriter, r *http.Request) {
		var body struct {
			Action string `json:"action"` // pause | resume | retry
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "בקשה לא תקינה"})
			return
		}
		var err error
		switch body.Action {
		case "pause":
			err = s.sup.Pause()
		case "resume":
			err = s.sup.Resume()
		case "retry":
			err = s.sup.RetryFromFailOpen()
		default:
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "פעולה לא מוכרת"})
			return
		}
		if err != nil {
			writeJSON(rw, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
	}, true))

	mux.HandleFunc("/api/settings", s.requireAuthorized(func(rw http.ResponseWriter, r *http.Request) {
		var body struct {
			SafeSearchEnabled *bool                `json:"safe_search_enabled"`
			Schedule          *config.ScheduleRule `json:"schedule"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "בקשה לא תקינה"})
			return
		}
		err := s.store.Update(func(c *config.Config) error {
			if body.SafeSearchEnabled != nil {
				c.SafeSearchEnabled = *body.SafeSearchEnabled
			}
			if body.Schedule != nil {
				if body.Schedule.StartHour < 0 || body.Schedule.StartHour > 23 || body.Schedule.EndHour < 0 || body.Schedule.EndHour > 23 {
					return errors.New("שעות לא תקינות (0–23)")
				}
				c.Schedule = *body.Schedule
			}
			return nil
		})
		if err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if err := s.sup.ReloadWorker(); err != nil {
			s.logger.Error("ui", "settings_reload_failed", err.Error())
			writeJSON(rw, http.StatusServiceUnavailable, map[string]any{"ok": false, "saved": true, "error": "ההגדרות נשמרו, אך המנוע לא הגיב: " + err.Error()})
			return
		}
		s.logger.Info("ui", "settings_updated", "safesearch/schedule saved")
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "enforced": true})
	}, true))

	mux.HandleFunc("/api/overrides", s.requireAuthorized(func(rw http.ResponseWriter, r *http.Request) {
		var body struct {
			Op           string `json:"op"` // add | remove
			Domain       string `json:"domain"`
			Action       string `json:"action"` // allow | block
			Note         string `json:"note"`
			ExpiresHours int    `json:"expires_hours"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "בקשה לא תקינה"})
			return
		}
		domain := filter.NormalizeDomain(body.Domain)
		if domain == "" {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": "דומיין לא תקין"})
			return
		}
		err := s.store.Update(func(c *config.Config) error {
			next := make([]config.SiteOverride, 0, len(c.Overrides))
			for _, o := range c.Overrides {
				if filter.NormalizeDomain(o.Domain) != domain {
					next = append(next, o)
				}
			}
			if body.Op == "add" {
				act := strings.ToLower(body.Action)
				if act != "allow" && act != "block" {
					return errors.New("פעולה חייבת להיות allow או block")
				}
				ov := config.SiteOverride{
					Domain:    domain,
					Action:    act,
					Note:      body.Note,
					CreatedAt: time.Now(),
				}
				if body.ExpiresHours > 0 {
					exp := time.Now().Add(time.Duration(body.ExpiresHours) * time.Hour)
					ov.ExpiresAt = &exp
				}
				next = append(next, ov)
			}
			c.Overrides = next
			return nil
		})
		if err != nil {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if err := s.sup.ReloadWorker(); err != nil {
			s.logger.Error("ui", "override_reload_failed", err.Error())
			writeJSON(rw, http.StatusServiceUnavailable, map[string]any{"ok": false, "saved": true, "error": "הכלל נשמר, אך המנוע לא הגיב: " + err.Error()})
			return
		}
		s.logger.Info("ui", "override_updated", fmt.Sprintf("op=%s domain=%s action=%s", body.Op, domain, body.Action))
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "enforced": true})
	}, true))

	mux.HandleFunc("/api/lists/reload", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		total, ext := s.testEngine.ReloadLists()
		_ = s.sup.ReloadWorker()
		s.logger.Info("ui", "lists_reloaded", fmt.Sprintf("total=%d external=%v", total, ext))
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true, "total_domains": total, "external_files": ext})
	})

	// Clean shutdown accepts either authenticated UI session OR local CLI control token
	// so clean uninstallation always succeeds cleanly.
	mux.HandleFunc("/api/shutdown", s.requireAuthorized(func(rw http.ResponseWriter, r *http.Request) {
		s.logger.Info("ui", "shutdown_requested", "clean shutdown initiated")
		writeJSON(rw, http.StatusOK, map[string]any{"ok": true})
		go func() {
			time.Sleep(100 * time.Millisecond)
			s.sup.RequestStop()
		}()
	}, true))

	return mux
}

func (s *Server) requireAuthorized(next http.HandlerFunc, allowControlToken bool) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(rw, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		if allowControlToken && s.controlToken != "" && r.Header.Get("X-Magen-Control") == s.controlToken {
			next(rw, r)
			return
		}
		if !s.auth.HasPassword() {
			writeJSON(rw, http.StatusForbidden, map[string]any{"error": "יש להגדיר סיסמה לפני שינוי הגדרות"})
			return
		}
		tok := r.Header.Get("X-Magen-Session")
		if !s.auth.ValidateToken(tok) {
			writeJSON(rw, http.StatusUnauthorized, map[string]any{"error": auth.ErrUnauthorized.Error()})
			return
		}
		next(rw, r)
	}
}

func loopbackOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(strings.Trim(host, "[]"))
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			http.Error(rw, "forbidden: loopback only", http.StatusForbidden)
			return
		}
		next.ServeHTTP(rw, r)
	})
}

func writeJSON(rw http.ResponseWriter, status int, payload any) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(payload)
}
