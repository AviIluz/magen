package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"magen-v1-core/internal/version"
)

// Level represents one of the 5 Magen filtering levels.
type Level int

const (
	LevelBasic         Level = 1 // בסיסית
	LevelBalancedLight Level = 2 // מאוזנת קלה
	LevelBalanced      Level = 3 // מאוזן (ברירת מחדל)
	LevelStrict        Level = 4 // מחמיר
	LevelMax           Level = 5 // הכי חזקה
)

func (l Level) Valid() bool {
	return l >= LevelBasic && l <= LevelMax
}

func (l Level) HebrewName() string {
	switch l {
	case LevelBasic:
		return "בסיסית"
	case LevelBalancedLight:
		return "מאוזנת קלה"
	case LevelBalanced:
		return "מאוזנת"
	case LevelStrict:
		return "מחמירה"
	case LevelMax:
		return "קיצונית (ברירת מחדל)"
	default:
		return "לא ידוע"
	}
}

func (l Level) HebrewDescription() string {
	switch l {
	case LevelBasic:
		return "חסימת תכנים פוגעניים ועקיפות (DoH/VPN) בלבד."
	case LevelBalancedLight:
		return "כולל רמה 1 + הימורים, סמים, הכרויות וחיפוש בטוח."
	case LevelBalanced:
		return "כולל רמה 2 + פגיעה עצמית (רשימת זרע חלקית)."
	case LevelStrict:
		return "כולל רמה 3 + אלימות, בידור ווידאו לא מאושר."
	case LevelMax:
		return "רמת שמירה קיצונית: חסימת תכנים פוגעניים ווידאו, רשתות חברתיות, משחקים, חדשות ומיסיון."
	default:
		return ""
	}
}

// SiteOverride is a user-configured per-site allow or block rule with optional expiration.
type SiteOverride struct {
	Domain    string     `json:"domain"`
	Action    string     `json:"action"` // "allow" or "block"
	Note      string     `json:"note,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// ScheduleRule restricts browsing outside allowed local hours (empty = 24/7 allowed).
type ScheduleRule struct {
	Enabled    bool   `json:"enabled"`
	StartHour  int    `json:"start_hour"`  // 0..23 inclusive
	EndHour    int    `json:"end_hour"`    // 0..23 exclusive (if Start==End, 24h)
	Label      string `json:"label,omitempty"`
	BlockNote  string `json:"block_note,omitempty"`
}

// QuotaRule limits daily allowed requests/minutes for a category or domain.
type QuotaRule struct {
	Target          string `json:"target"`           // category name or domain
	DailyLimitMins  int    `json:"daily_limit_mins"` // estimated active minutes per day
	Enabled         bool   `json:"enabled"`
}

// AuthState stores password hash metadata and persisted brute-force lockout state.
// Plaintext passwords are NEVER written to disk.
type AuthState struct {
	PasswordHash   string     `json:"password_hash,omitempty"`
	FailedAttempts int        `json:"failed_attempts,omitempty"`
	CooldownUntil  *time.Time `json:"cooldown_until,omitempty"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
}

// Config holds the full persistent configuration for Magen v1-core.
type Config struct {
	Version               string         `json:"version"`
	Level                 Level          `json:"level"`
	SafeSearchEnabled     bool           `json:"safe_search_enabled"`
	EnableHTTPSInspection bool           `json:"enable_https_inspection"`
	BlockVideoStreams     bool           `json:"block_video_streams"`
	BlockImagesInMax      bool           `json:"block_images_in_max"`
	AutoManageProxy       bool           `json:"auto_manage_proxy"`
	ProxyPort             int            `json:"proxy_port"`
	UIPort                int            `json:"ui_port"`
	WorkerCtrlPort        int            `json:"worker_ctrl_port"`
	MaxCrashesInWindow    int            `json:"max_crashes_in_window"`
	CrashWindowSeconds    int            `json:"crash_window_seconds"`
	SessionTTLMinutes     int            `json:"session_ttl_minutes"`
	Overrides             []SiteOverride `json:"overrides"`
	Schedule              ScheduleRule   `json:"schedule"`
	Quotas                []QuotaRule    `json:"quotas"`
	Auth                  AuthState      `json:"auth"`
}

// Paths describes all persistent filesystem paths used by Magen v1-core.
type Paths struct {
	BaseDir         string
	ConfigPath      string
	LogsDir         string
	LogFile         string
	ListsDir        string
	CADir           string
	RuntimeDir      string
	ProxyBackupPath string
	ControlToken    string
	SupervisorPID   string
	WorkerPID       string
	QuotaStatePath  string
}

// DefaultBaseDir resolves %LOCALAPPDATA%\Magen on Windows (or XDG/HOME fallback on Linux/macOS).
// Can be overridden with MAGEN_HOME environment variable (useful for tests & portable runs).
func DefaultBaseDir() string {
	if override := os.Getenv("MAGEN_HOME"); override != "" {
		return override
	}
	if runtime.GOOS == "windows" {
		if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
			return filepath.Join(localAppData, version.AppName)
		}
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, "AppData", "Local", version.AppName)
		}
	}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "magen")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".local", "share", "magen")
	}
	return filepath.Join(".", "magen-data")
}

// ResolvePaths computes all runtime paths rooted at baseDir.
func ResolvePaths(baseDir string) Paths {
	if baseDir == "" {
		baseDir = DefaultBaseDir()
	}
	logsDir := filepath.Join(baseDir, "logs")
	runtimeDir := filepath.Join(baseDir, "runtime")
	return Paths{
		BaseDir:         baseDir,
		ConfigPath:      filepath.Join(baseDir, "config.json"),
		LogsDir:         logsDir,
		LogFile:         filepath.Join(logsDir, "magen.log"),
		ListsDir:        filepath.Join(baseDir, "lists"),
		CADir:           filepath.Join(baseDir, "ca"),
		RuntimeDir:      runtimeDir,
		ProxyBackupPath: filepath.Join(runtimeDir, "proxy_backup.json"),
		ControlToken:    filepath.Join(runtimeDir, "control.token"),
		SupervisorPID:   filepath.Join(runtimeDir, "supervisor.pid"),
		WorkerPID:       filepath.Join(runtimeDir, "worker.pid"),
		QuotaStatePath:  filepath.Join(runtimeDir, "quota_usage.json"),
	}
}

// EnsureDirs creates all required directories if missing.
func (p Paths) EnsureDirs() error {
	for _, dir := range []string{p.BaseDir, p.LogsDir, p.ListsDir, p.CADir, p.RuntimeDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create dir %s: %w", dir, err)
		}
	}
	return nil
}

// Default returns a safe, ready-to-use default configuration.
func Default() Config {
	return Config{
		Version:               version.Version,
		Level:                 LevelMax,
		SafeSearchEnabled:     true,
		EnableHTTPSInspection: true,
		BlockVideoStreams:     true,
		BlockImagesInMax:      true,
		AutoManageProxy:       true,
		ProxyPort:             version.DefaultProxyPort,
		UIPort:                version.DefaultUIPort,
		WorkerCtrlPort:        version.DefaultWorkerCtrlPort,
		MaxCrashesInWindow:    version.DefaultMaxCrashesInWindow,
		CrashWindowSeconds:    version.DefaultCrashWindowSeconds,
		SessionTTLMinutes:     version.DefaultSessionTTLMinutes,
		Overrides:             []SiteOverride{},
		Schedule: ScheduleRule{
			Enabled:   false,
			StartHour: 6,
			EndHour:   23,
			Label:     "שעות גלישה מותרות",
		},
		Quotas: []QuotaRule{},
		Auth:   AuthState{},
	}
}

// Store provides thread-safe atomic load/save access to config.json.
type Store struct {
	mu   sync.RWMutex
	path string
	cfg  Config
}

// LoadStore loads config from path, creating defaults if absent.
func LoadStore(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create config dir: %w", err)
	}
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s := &Store{path: path, cfg: cfg}
			if saveErr := s.saveLocked(); saveErr != nil {
				return nil, saveErr
			}
			return s, nil
		}
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		// Corrupt leftover config must NEVER crash setup or block recovery!
		_ = os.Rename(path, path+".corrupt")
		cfg = Default()
		s := &Store{path: path, cfg: cfg}
		if saveErr := s.saveLocked(); saveErr != nil {
			return nil, fmt.Errorf("parse config %s: %w (reset save failed: %v)", path, err, saveErr)
		}
		return s, nil
	}
	normalize(&cfg)
	return &Store{path: path, cfg: cfg}, nil
}

func normalize(cfg *Config) {
	def := Default()
	if !cfg.Level.Valid() {
		cfg.Level = def.Level
	}
	if cfg.ProxyPort <= 0 {
		cfg.ProxyPort = def.ProxyPort
	}
	if cfg.UIPort <= 0 {
		cfg.UIPort = def.UIPort
	}
	if cfg.WorkerCtrlPort <= 0 {
		cfg.WorkerCtrlPort = def.WorkerCtrlPort
	}
	if cfg.MaxCrashesInWindow <= 0 {
		cfg.MaxCrashesInWindow = def.MaxCrashesInWindow
	}
	if cfg.CrashWindowSeconds <= 0 {
		cfg.CrashWindowSeconds = def.CrashWindowSeconds
	}
	if cfg.SessionTTLMinutes <= 0 {
		cfg.SessionTTLMinutes = def.SessionTTLMinutes
	}
	if cfg.Overrides == nil {
		cfg.Overrides = []SiteOverride{}
	}
	if cfg.Quotas == nil {
		cfg.Quotas = []QuotaRule{}
	}
	cfg.Version = version.Version
}

// Get returns a deep-enough copy of the current config.
func (s *Store) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Overrides = append([]SiteOverride(nil), s.cfg.Overrides...)
	cp.Quotas = append([]QuotaRule(nil), s.cfg.Quotas...)
	return cp
}

// Update mutates the config inside a lock and atomically persists it.
func (s *Store) Update(fn func(cfg *Config) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := s.cfg
	candidate.Overrides = append([]SiteOverride(nil), s.cfg.Overrides...)
	candidate.Quotas = append([]QuotaRule(nil), s.cfg.Quotas...)
	if err := fn(&candidate); err != nil {
		return err
	}
	normalize(&candidate)
	s.cfg = candidate
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit config: %w", err)
	}
	return nil
}

// EnsureControlToken creates or reads a local random token used by CLI commands.
func EnsureControlToken(tokenPath string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0o700); err != nil {
		return "", err
	}
	if data, err := os.ReadFile(tokenPath); err == nil {
		tok := string(data)
		if len(tok) >= 32 {
			return tok, nil
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	if err := os.WriteFile(tokenPath, []byte(tok), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}
