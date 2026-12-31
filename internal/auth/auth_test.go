package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"magen-v1-core/internal/config"
)

func TestArgon2idSetupLoginCooldownNoPlaintext(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	store, err := config.LoadStore(cfgPath)
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	mgr := NewManager(store)

	secret := "S3cret-Magen-Pass!"
	tok, exp, err := mgr.SetupPassword(secret)
	if err != nil {
		t.Fatalf("SetupPassword: %v", err)
	}
	if !mgr.ValidateToken(tok) {
		t.Fatalf("expected valid session token")
	}
	if !exp.After(time.Now()) {
		t.Fatalf("expected future expiry")
	}

	// Ensure NO plaintext password ever hits disk!
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("SECURITY FAILURE: plaintext password found in config.json")
	}
	if !strings.Contains(string(raw), "$argon2id$") {
		t.Fatalf("expected argon2id PHC hash in config.json")
	}

	// Logout invalidates token
	mgr.Logout(tok)
	if mgr.ValidateToken(tok) {
		t.Fatalf("expected token invalid after logout")
	}

	// 5 wrong attempts trigger cooldown
	for i := 0; i < 4; i++ {
		if _, _, err := mgr.Login("wrong"); !errors.Is(err, ErrInvalidPassword) {
			t.Fatalf("attempt %d: expected ErrInvalidPassword, got %v", i+1, err)
		}
	}
	if _, _, err := mgr.Login("wrong"); !errors.Is(err, ErrCooldownActive) {
		t.Fatalf("attempt 5: expected ErrCooldownActive, got %v", err)
	}

	// Cooldown persists across reload (new manager instance)
	reloadedStore, err := config.LoadStore(cfgPath)
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	mgr2 := NewManager(reloadedStore)
	if _, _, err := mgr2.Login(secret); !errors.Is(err, ErrCooldownActive) {
		t.Fatalf("expected cooldown to block even valid password after reload, got %v", err)
	}

	// Advance clock past cooldown
	mgr2.nowFn = func() time.Time { return time.Now().Add(5 * time.Minute) }
	tok2, _, err := mgr2.Login(secret)
	if err != nil {
		t.Fatalf("expected login after cooldown, got %v", err)
	}
	if !mgr2.ValidateToken(tok2) {
		t.Fatalf("expected valid token after cooldown login")
	}

	// Change password invalidates existing session
	if err := mgr2.ChangePassword(secret, "NewPass#99"); err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if mgr2.ValidateToken(tok2) {
		t.Fatalf("expected old session invalidated after password change")
	}
	if _, _, err := mgr2.Login("NewPass#99"); err != nil {
		t.Fatalf("expected login with new password, got %v", err)
	}
}
