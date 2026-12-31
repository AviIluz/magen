package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"magen-v1-core/internal/config"
	"magen-v1-core/internal/logging"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestProxyHTTPAndConnectBlocking(t *testing.T) {
	dir := t.TempDir()
	paths := config.ResolvePaths(dir)
	_ = paths.EnsureDirs()
	store, err := config.LoadStore(paths.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	proxyPort := freePort(t)
	ctrlPort := freePort(t)
	_ = store.Update(func(c *config.Config) error {
		c.ProxyPort = proxyPort
		c.WorkerCtrlPort = ctrlPort
		c.UIPort = freePort(t)
		return nil
	})
	logger, err := logging.New(paths.LogFile, 1024*1024, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	w, err := NewWorker(paths, logger, "test-token")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = w.Start(ctx) }()

	// Wait for worker health
	ctrlURL := fmt.Sprintf("http://127.0.0.1:%d/health", ctrlPort)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(ctrlURL); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}

	// 1. Blocked HTTP domain returns Hebrew 403 block page
	resp, err := client.Get("http://blocked-test.magen.invalid/")
	if err != nil {
		t.Fatalf("HTTP blocked request error: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Magen-Blocked") != "true" || !strings.Contains(string(body), "הגישה לאתר נחסמה") {
		t.Fatalf("expected Hebrew block page, got headers=%v body=%s", resp.Header, string(body))
	}

	// 2. Blocked HTTPS CONNECT (DoH evasion) returns 403 immediately
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "CONNECT sub.dns.google:443 HTTP/1.1\r\nHost: sub.dns.google:443\r\n\r\n")
	statusLine, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("expected 403 for CONNECT dns.google, got %q", statusLine)
	}

	// 3. Allowed upstream HTTP traffic passes through cleanly
	upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(rw, "hello-allowed-upstream")
	}))
	defer upstream.Close()
	// Note: loopback is allowed by filter engine, and our test upstream uses a random ephemeral port (not proxyPort/ctrlPort).
	upResp, err := client.Get(upstream.URL + "/ok")
	if err != nil {
		t.Fatalf("allowed upstream failed: %v", err)
	}
	upBody, _ := io.ReadAll(upResp.Body)
	_ = upResp.Body.Close()
	if string(upBody) != "hello-allowed-upstream" {
		t.Fatalf("unexpected upstream body: %q", string(upBody))
	}

	// 4. Control token required for /pause
	badReq, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/pause", ctrlPort), nil)
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without control token, got %d", badResp.StatusCode)
	}
}

func TestAggressiveImageAndVideoBlocking(t *testing.T) {
	dir := t.TempDir()
	paths := config.ResolvePaths(dir)
	_ = paths.EnsureDirs()
	store, err := config.LoadStore(paths.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	proxyPort := freePort(t)
	ctrlPort := freePort(t)
	_ = store.Update(func(c *config.Config) error {
		c.Level = config.LevelMax
		c.BlockVideoStreams = true
		c.BlockImagesInMax = true
		c.ProxyPort = proxyPort
		c.WorkerCtrlPort = ctrlPort
		c.UIPort = freePort(t)
		return nil
	})
	logger, err := logging.New(paths.LogFile, 1024*1024, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	w, err := NewWorker(paths, logger, "tok")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = w.Start(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/health", ctrlPort)); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clip.mp4", "/stream":
			rw.Header().Set("Content-Type", "video/mp4")
			_, _ = rw.Write([]byte("fake-mp4-bytes"))
		case "/photo.jpg":
			rw.Header().Set("Content-Type", "image/jpeg")
			_, _ = rw.Write([]byte("fake-jpeg-bytes"))
		default:
			_, _ = rw.Write([]byte("clean-text"))
		}
	}))
	defer upstream.Close()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}

	// Video URL path blocked 403
	r1, err := client.Get(upstream.URL + "/clip.mp4")
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for video URL, got %d", r1.StatusCode)
	}

	// Video MIME blocked 403
	r2, err := client.Get(upstream.URL + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for video MIME, got %d", r2.StatusCode)
	}

	// Image MIME replaced with placeholder SVG in Extreme mode (Level 5)
	r3, err := client.Get(upstream.URL + "/photo.jpg")
	if err != nil {
		t.Fatal(err)
	}
	b3, _ := io.ReadAll(r3.Body)
	_ = r3.Body.Close()
	if r3.Header.Get("X-Magen-Image-Blocked") != "true" || !strings.Contains(string(b3), "<svg") {
		t.Fatalf("expected blocked image SVG placeholder, got headers=%v body=%s", r3.Header, string(b3))
	}

	// Normal allowed text passes cleanly
	r4, err := client.Get(upstream.URL + "/page")
	if err != nil {
		t.Fatal(err)
	}
	b4, _ := io.ReadAll(r4.Body)
	_ = r4.Body.Close()
	if string(b4) != "clean-text" {
		t.Fatalf("expected clean-text allowed, got %q", string(b4))
	}
}
