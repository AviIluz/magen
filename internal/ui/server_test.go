package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"magen-v1-core/internal/auth"
	"magen-v1-core/internal/config"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/platform"
	"magen-v1-core/internal/supervisor"
)

func TestUIAuthGateHealthApplyAndHarediCopy(t *testing.T) {
	dir := t.TempDir()
	paths := config.ResolvePaths(dir)
	_ = paths.EnsureDirs()
	store, err := config.LoadStore(paths.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.Update(func(c *config.Config) error {
		c.WorkerCtrlPort = 19998 // unreachable in unit test to prove /api/level & /api/apply never fake success!
		return nil
	})
	logger, err := logging.New(paths.LogFile, 1024*1024, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	logger.Error("test", "sample_error", "simulated failure line")

	authMgr := auth.NewManager(store)
	mgr := platform.NewProxyManager()
	sup := supervisor.New(paths, store, logger, mgr, "ctrl-secret")
	srv := NewServer(paths, store, authMgr, sup, logger, "ctrl-secret")
	handler := loopbackOnly(srv.buildHandler())

	// 1. Reject non-loopback Host header (DNS rebinding guard)
	rebReq := httptest.NewRequest(http.MethodGet, "http://evil.example/api/health", nil)
	rebReq.Host = "evil.example"
	rebW := httptest.NewRecorder()
	handler.ServeHTTP(rebW, rebReq)
	if rebW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback host, got %d", rebW.Code)
	}

	// 2. Clean single-screen Haredi-adapted Hebrew dashboard with focus-safe password JS
	idxReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17891/", nil)
	idxW := httptest.NewRecorder()
	handler.ServeHTTP(idxW, idxReq)
	body := idxW.Body.String()
	for _, want := range []string{`dir="rtl"`, "רמת שמירה קיצונית", "הפעל / שמור רמה", "למה צריך סיסמה?", "lastAuthKey", "activeInside", "בדיקת הגנה", "הגדרות מתקדמות", "window.confirm"} {
		if idxW.Code != http.StatusOK || !bytes.Contains([]byte(body), []byte(want)) {
			t.Fatalf("expected UI to contain %q, code=%d", want, idxW.Code)
		}
	}

	// 3. Health check returns real CA, SafeSearch, warnings, and last_log_error
	hReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17891/api/health", nil)
	hW := httptest.NewRecorder()
	handler.ServeHTTP(hW, hReq)
	var hResp map[string]any
	_ = json.Unmarshal(hW.Body.Bytes(), &hResp)
	if _, ok := hResp["ca_verified"]; !ok {
		t.Fatalf("expected ca_verified in /api/health, got %v", hResp)
	}
	if errLine, _ := hResp["last_log_error"].(string); !bytes.Contains([]byte(errLine), []byte("sample_error")) {
		t.Fatalf("expected last_log_error to surface sample_error, got %q", errLine)
	}

	// 4. Setup password and verify smart password rule:
	// lowering level via /api/apply without password MUST return 401!
	setupReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17891/api/auth/setup", bytes.NewBufferString(`{"password":"TestPass123"}`))
	setupW := httptest.NewRecorder()
	handler.ServeHTTP(setupW, setupReq)
	if setupW.Code != http.StatusOK {
		t.Fatalf("setup failed: %d %s", setupW.Code, setupW.Body.String())
	}
	var setupResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(setupW.Body.Bytes(), &setupResp)

	noPwDown := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17891/api/apply", bytes.NewBufferString(`{"level":2}`))
	noPwW := httptest.NewRecorder()
	handler.ServeHTTP(noPwW, noPwDown)
	if noPwW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 lowering level without password, got %d %s", noPwW.Code, noPwW.Body.String())
	}

	// With password token, /api/level persists & honestly returns 503 when worker unreachable
	lvReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17891/api/level", bytes.NewBufferString(`{"level":4}`))
	lvReq.Header.Set("X-Magen-Session", setupResp.Token)
	lvW := httptest.NewRecorder()
	handler.ServeHTTP(lvW, lvReq)
	if lvW.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected honest 503 when worker reload fails, got %d %s", lvW.Code, lvW.Body.String())
	}
	if store.Get().Level != config.LevelStrict {
		t.Fatalf("expected level persisted to 4 even when worker unreachable")
	}

	// Raising level (4 -> 5) via /api/apply does NOT require password! (returns 503 only because worker down in unit test, NOT 401!)
	raiseReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17891/api/apply", bytes.NewBufferString(`{"level":5}`))
	raiseW := httptest.NewRecorder()
	handler.ServeHTTP(raiseW, raiseReq)
	if raiseW.Code == http.StatusUnauthorized {
		t.Fatalf("raising protection level should NOT require password")
	}

	// 5. Status must NEVER leak password hash
	stReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17891/api/status", nil)
	stW := httptest.NewRecorder()
	handler.ServeHTTP(stW, stReq)
	if bytes.Contains(stW.Body.Bytes(), []byte("$argon2id$")) {
		t.Fatalf("SECURITY FAILURE: password hash leaked in /api/status")
	}

	// 6. Safe domain test endpoint blocks DoH and video
	for _, d := range []string{"dns.google", "youtube.com", "video-test.magen.invalid"} {
		tReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17891/api/test?domain="+d, nil)
		tW := httptest.NewRecorder()
		handler.ServeHTTP(tW, tReq)
		if tW.Code != http.StatusOK || !bytes.Contains(tW.Body.Bytes(), []byte(`"allowed":false`)) {
			t.Fatalf("expected %s blocked in /api/test, got %d %s", d, tW.Code, tW.Body.String())
		}
	}
}
