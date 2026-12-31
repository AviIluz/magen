package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"

	"magen-v1-core/internal/config"
	"magen-v1-core/internal/version"
)

const (
	argonMemory  = 64 * 1024 // 64 MiB
	argonTime    = 3
	argonThreads = 2
	argonKeyLen  = 32
	saltLen      = 16
	minPassLen   = 4
)

var (
	ErrPasswordAlreadySet = errors.New("סיסמה כבר מוגדרת")
	ErrPasswordNotSet     = errors.New("לא הוגדרה סיסמה")
	ErrInvalidPassword    = errors.New("סיסמה שגויה")
	ErrPasswordTooShort   = errors.New("הסיסמה חייבת להכיל לפחות 4 תווים")
	ErrCooldownActive     = errors.New("יותר מדי ניסיונות שגויים — המתן לפני ניסיון נוסף")
	ErrUnauthorized       = errors.New("נדרשת הזדהות עם סיסמה")
)

type session struct {
	token     string
	expiresAt time.Time
}

// Manager enforces Argon2id local password verification, expiring sessions,
// and persisted brute-force cooldowns. Plaintext passwords are never stored.
type Manager struct {
	mu       sync.Mutex
	store    *config.Store
	sessions map[string]session
	nowFn    func() time.Time
}

// NewManager creates an auth Manager backed by store.
func NewManager(store *config.Store) *Manager {
	return &Manager{
		store:    store,
		sessions: make(map[string]session),
		nowFn:    time.Now,
	}
}

// Status describes current authentication and cooldown state for the UI.
type Status struct {
	PasswordSet     bool       `json:"password_set"`
	Authenticated   bool       `json:"authenticated"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	CooldownActive  bool       `json:"cooldown_active"`
	CooldownSeconds int        `json:"cooldown_seconds"`
	FailedAttempts  int        `json:"failed_attempts"`
}

// HashPassword computes a PHC-encoded Argon2id hash with a random salt.
func HashPassword(password string) (string, error) {
	if len(password) < minPassLen {
		return "", ErrPasswordTooShort
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads, b64Salt, b64Hash), nil
}

// VerifyPassword checks password against a PHC-encoded Argon2id hash using constant-time compare.
func VerifyPassword(password, encodedHash string) (bool, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("invalid argon2id hash format")
	}
	var ver int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &ver); err != nil || ver != argon2.Version {
		return false, errors.New("unsupported argon2id version")
	}
	var mem uint32
	var iter uint32
	var threads uint8
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			continue
		}
		v, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false, errors.New("invalid argon2id parameter")
		}
		switch pair[0] {
		case "m":
			mem = uint32(v)
		case "t":
			iter = uint32(v)
		case "p":
			threads = uint8(v)
		}
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, errors.New("invalid salt encoding")
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) == 0 {
		return false, errors.New("invalid hash encoding")
	}
	computed := argon2.IDKey([]byte(password), salt, iter, mem, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(computed, expected) == 1, nil
}

// HasPassword reports whether a local password has been configured.
func (m *Manager) HasPassword() bool {
	return m.store.Get().Auth.PasswordHash != ""
}

// GetStatus returns auth status for the given session token (empty if anonymous).
func (m *Manager) GetStatus(token string) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	m.pruneLocked(now)

	cfg := m.store.Get()
	st := Status{
		PasswordSet:    cfg.Auth.PasswordHash != "",
		FailedAttempts: cfg.Auth.FailedAttempts,
	}
	if cfg.Auth.CooldownUntil != nil && now.Before(*cfg.Auth.CooldownUntil) {
		rem := int(cfg.Auth.CooldownUntil.Sub(now).Seconds())
		if rem < 1 {
			rem = 1
		}
		st.CooldownActive = true
		st.CooldownSeconds = rem
	}
	if token != "" {
		if s, ok := m.sessions[token]; ok && now.Before(s.expiresAt) {
			exp := s.expiresAt
			st.Authenticated = true
			st.ExpiresAt = &exp
		}
	}
	return st
}

// SetupPassword sets the initial password and returns an active session token.
func (m *Manager) SetupPassword(password string) (string, time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.store.Get().Auth.PasswordHash != "" {
		return "", time.Time{}, ErrPasswordAlreadySet
	}
	hash, err := HashPassword(password)
	if err != nil {
		return "", time.Time{}, err
	}
	now := m.nowFn()
	err = m.store.Update(func(cfg *config.Config) error {
		cfg.Auth.PasswordHash = hash
		cfg.Auth.FailedAttempts = 0
		cfg.Auth.CooldownUntil = nil
		cfg.Auth.UpdatedAt = &now
		return nil
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return m.issueSessionLocked(now)
}

// Login verifies password, enforces brute-force cooldown, and issues an expiring token.
func (m *Manager) Login(password string) (string, time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	m.pruneLocked(now)

	cfg := m.store.Get()
	if cfg.Auth.PasswordHash == "" {
		return "", time.Time{}, ErrPasswordNotSet
	}
	if cfg.Auth.CooldownUntil != nil && now.Before(*cfg.Auth.CooldownUntil) {
		rem := int(cfg.Auth.CooldownUntil.Sub(now).Seconds()) + 1
		return "", time.Time{}, fmt.Errorf("%w (%d שניות)", ErrCooldownActive, rem)
	}

	ok, err := VerifyPassword(password, cfg.Auth.PasswordHash)
	if err != nil || !ok {
		failures := cfg.Auth.FailedAttempts + 1
		var cooldownUntil *time.Time
		if failures >= version.DefaultMaxAuthFailures {
			multiplier := failures - version.DefaultMaxAuthFailures + 1
			if multiplier > 5 {
				multiplier = 5
			}
			cd := now.Add(time.Duration(version.DefaultCooldownSeconds*multiplier) * time.Second)
			cooldownUntil = &cd
		}
		_ = m.store.Update(func(c *config.Config) error {
			c.Auth.FailedAttempts = failures
			c.Auth.CooldownUntil = cooldownUntil
			return nil
		})
		if cooldownUntil != nil {
			rem := int(cooldownUntil.Sub(now).Seconds())
			return "", time.Time{}, fmt.Errorf("%w (%d שניות)", ErrCooldownActive, rem)
		}
		return "", time.Time{}, ErrInvalidPassword
	}

	if cfg.Auth.FailedAttempts > 0 || cfg.Auth.CooldownUntil != nil {
		_ = m.store.Update(func(c *config.Config) error {
			c.Auth.FailedAttempts = 0
			c.Auth.CooldownUntil = nil
			return nil
		})
	}
	return m.issueSessionLocked(now)
}

// ChangePassword updates the password (caller must already be authenticated or verify oldPassword).
func (m *Manager) ChangePassword(currentPassword, newPassword string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.store.Get()
	if cfg.Auth.PasswordHash == "" {
		return ErrPasswordNotSet
	}
	ok, err := VerifyPassword(currentPassword, cfg.Auth.PasswordHash)
	if err != nil || !ok {
		return ErrInvalidPassword
	}
	newHash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	now := m.nowFn()
	if err := m.store.Update(func(c *config.Config) error {
		c.Auth.PasswordHash = newHash
		c.Auth.FailedAttempts = 0
		c.Auth.CooldownUntil = nil
		c.Auth.UpdatedAt = &now
		return nil
	}); err != nil {
		return err
	}
	// Invalidate all existing sessions after password change.
	m.sessions = make(map[string]session)
	return nil
}

// Logout invalidates a session token.
func (m *Manager) Logout(token string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, token)
}

// RequireAuth checks whether a mutation is allowed.
// If NO password has been configured yet, returns false so the UI prompts setup first
// (fail-safe: sensitive actions require configuring a password OR explicit unlocked setup).
func (m *Manager) ValidateToken(token string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowFn()
	m.pruneLocked(now)
	if token == "" {
		return false
	}
	s, ok := m.sessions[token]
	return ok && now.Before(s.expiresAt)
}

func (m *Manager) issueSessionLocked(now time.Time) (string, time.Time, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", time.Time{}, err
	}
	tok := hex.EncodeToString(buf)
	ttl := m.store.Get().SessionTTLMinutes
	if ttl <= 0 {
		ttl = version.DefaultSessionTTLMinutes
	}
	exp := now.Add(time.Duration(ttl) * time.Minute)
	m.sessions[tok] = session{token: tok, expiresAt: exp}
	return tok, exp, nil
}

func (m *Manager) pruneLocked(now time.Time) {
	for k, s := range m.sessions {
		if !now.Before(s.expiresAt) {
			delete(m.sessions, k)
		}
	}
}
