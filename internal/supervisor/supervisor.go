package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"magen-v1-core/internal/ca"
	"magen-v1-core/internal/config"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/platform"
	"magen-v1-core/internal/proxy"
)

// Mode reflects the supervisor's operational state.
type Mode string

const (
	ModeStarting Mode = "starting"
	ModeActive   Mode = "active"
	ModePaused   Mode = "paused"
	ModeFailOpen Mode = "fail_open"
	ModeStopping Mode = "stopping"
	ModeStopped  Mode = "stopped"
)

// SelfTestItem is a single real end-to-end check result.
type SelfTestItem struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Status string `json:"status"` // pass | fail | warn | skip
	Detail string `json:"detail"`
}

// SelfTestResult holds the outcome of a real live proxy self-test.
type SelfTestResult struct {
	AllCriticalOK bool           `json:"all_critical_ok"`
	TestedAt      time.Time      `json:"tested_at"`
	Items         []SelfTestItem `json:"items"`
}

// Snapshot describes live supervisor state exposed via /api/health and /api/status.
type Snapshot struct {
	Mode                  Mode                `json:"mode"`
	OK                    bool                `json:"ok"`
	SupervisorPID         int                 `json:"supervisor_pid"`
	WorkerPID             int                 `json:"worker_pid"`
	WorkerHealthy         bool                `json:"worker_healthy"`
	ProxyAddr             string              `json:"proxy_addr"`
	ProxyApplied          bool                `json:"proxy_applied"`
	CurrentWinProxy       string              `json:"current_win_proxy"`
	CAInstalled           bool                `json:"ca_installed"`
	CAVerified            bool                `json:"ca_verified"`
	CAFingerprint         string              `json:"ca_fingerprint,omitempty"`
	CADetail              string              `json:"ca_detail"`
	HTTPSInspectOn        bool                `json:"https_inspect_on"`
	SafeSearchHostsActive bool                `json:"safesearch_hosts_active"`
	BrowserDoHHardened    bool                `json:"browser_doh_hardened"`
	LastLogError          string              `json:"last_log_error,omitempty"`
	Warnings              []string            `json:"warnings,omitempty"`
	RestartCount          int                 `json:"restart_count"`
	CrashesInWindow       int                 `json:"crashes_in_window"`
	MaxCrashes            int                 `json:"max_crashes"`
	WindowSeconds         int                 `json:"window_seconds"`
	FailOpenReason        string              `json:"fail_open_reason,omitempty"`
	FailOpenAt            *time.Time          `json:"fail_open_at,omitempty"`
	LastError             string              `json:"last_error,omitempty"`
	StartedAt             time.Time           `json:"started_at"`
	UptimeSec             int64               `json:"uptime_sec"`
	WorkerStatus          *proxy.WorkerStatus `json:"worker_status,omitempty"`
	LogPath               string              `json:"log_path"`
	ConfigPath            string              `json:"config_path"`
	ListsDir              string              `json:"lists_dir"`
}

// WorkerLauncher creates the command to start the child worker process.
// Overridable in unit tests to simulate crashes cleanly.
type WorkerLauncher func(paths config.Paths, controlToken string) *exec.Cmd

// DefaultWorkerLauncher launches the current executable with `--worker`.
func DefaultWorkerLauncher(paths config.Paths, controlToken string) *exec.Cmd {
	exe, _ := os.Executable()
	cmd := exec.Command(exe, "--worker", "--home", paths.BaseDir)
	cmd.Env = append(os.Environ(), "MAGEN_CONTROL_TOKEN="+controlToken)
	platform.ConfigureWorkerCmd(cmd)
	return cmd
}

// Supervisor runs the watchdog loop monitoring the filtering worker process.
// On single crashes it restarts automatically; after repeated crashes within the
// configured window it enters explicit fail-open mode, restores the system proxy,
// writes a CRITICAL log entry, and triggers a visible notification.
type Supervisor struct {
	paths        config.Paths
	store        *config.Store
	logger       *logging.Logger
	proxyMgr     platform.ProxyManager
	caMgr        *ca.Manager
	controlToken string
	launcher     WorkerLauncher
	httpClient   *http.Client

	healthInterval time.Duration
	restartDelay   time.Duration

	mu             sync.Mutex
	mode           Mode
	workerCmd      *exec.Cmd
	workerPID      int
	workerHealthy  bool
	workerStatus   *proxy.WorkerStatus
	proxyApplied   bool
	crashTimes     []time.Time
	restartCount   int
	failOpenReason string
	failOpenAt     *time.Time
	lastError      string
	startedAt      time.Time
	paused         bool
	stopRequested  bool

	// Cached OS health checks (refreshed every 30s or explicitly invalidated).
	cacheAt          time.Time
	cachedCA         ca.Status
	cachedSSHosts    bool
	cachedDoHOff     bool
	cachedLastLogErr string

	wakeCh chan struct{}
	doneCh chan struct{}
}

// New creates a Supervisor instance.
func New(paths config.Paths, store *config.Store, logger *logging.Logger, proxyMgr platform.ProxyManager, controlToken string) *Supervisor {
	return &Supervisor{
		paths:          paths,
		store:          store,
		logger:         logger,
		proxyMgr:       proxyMgr,
		caMgr:          ca.NewManager(paths.CADir),
		controlToken:   controlToken,
		launcher:       DefaultWorkerLauncher,
		httpClient:     &http.Client{Timeout: 2 * time.Second},
		healthInterval: 3 * time.Second,
		restartDelay:   800 * time.Millisecond,
		mode:           ModeStarting,
		startedAt:      time.Now(),
		wakeCh:         make(chan struct{}, 4),
		doneCh:         make(chan struct{}),
	}
}

// CAManager exposes the local CA manager for install/verify/remove endpoints.
func (s *Supervisor) CAManager() *ca.Manager { return s.caMgr }

// InvalidateHealthCache forces the next Snapshot() to re-read OS CA/policy/log state.
func (s *Supervisor) InvalidateHealthCache() {
	s.mu.Lock()
	s.cacheAt = time.Time{}
	s.mu.Unlock()
}

// RefreshWorkerStatus immediately fetches /health from the running worker and updates Snapshot cache.
func (s *Supervisor) RefreshWorkerStatus() {
	if st, err := s.fetchWorkerHealth(); err == nil && st.OK {
		s.mu.Lock()
		s.workerHealthy = true
		s.workerStatus = st
		s.mu.Unlock()
	}
}

// SetLauncher overrides worker command creation (for tests).
func (s *Supervisor) SetLauncher(fn WorkerLauncher) { s.launcher = fn }

// SetTimings tunes health poll and restart backoff (for fast deterministic tests).
func (s *Supervisor) SetTimings(healthInterval, restartDelay time.Duration) {
	s.healthInterval = healthInterval
	s.restartDelay = restartDelay
}

// Run starts the watchdog loop and blocks until Stop or ctx cancellation.
func (s *Supervisor) Run(ctx context.Context) {
	defer close(s.doneCh)
	_ = platform.WritePID(s.paths.SupervisorPID, os.Getpid())
	defer os.Remove(s.paths.SupervisorPID)

	cfg := s.store.Get()
	s.logger.Info("supervisor", "started", fmt.Sprintf("pid=%d proxy=127.0.0.1:%d ui=127.0.0.1:%d max_crashes=%d/%ds",
		os.Getpid(), cfg.ProxyPort, cfg.UIPort, cfg.MaxCrashesInWindow, cfg.CrashWindowSeconds))

	s.ensureWorkerRunning(ctx)

	ticker := time.NewTicker(s.healthInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.shutdownAll("context_cancelled")
			return
		case <-s.wakeCh:
			s.mu.Lock()
			stopping := s.stopRequested
			s.mu.Unlock()
			if stopping {
				s.shutdownAll("stop_requested")
				return
			}
			s.tick(ctx)
		case <-ticker.C:
			s.tick(ctx)
		}
	}
}

// RequestStop triggers clean shutdown of worker and proxy restoration.
func (s *Supervisor) RequestStop() {
	s.mu.Lock()
	s.stopRequested = true
	s.mode = ModeStopping
	s.mu.Unlock()
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

// Wait blocks until the supervisor loop has fully exited.
func (s *Supervisor) Wait() { <-s.doneCh }

func (s *Supervisor) tick(ctx context.Context) {
	s.mu.Lock()
	mode := s.mode
	stopping := s.stopRequested
	s.mu.Unlock()

	if stopping || mode == ModeFailOpen || mode == ModeStopped {
		return
	}
	s.ensureWorkerRunning(ctx)
}

func (s *Supervisor) ensureWorkerRunning(ctx context.Context) {
	s.mu.Lock()
	hasCmd := s.workerCmd != nil
	s.mu.Unlock()

	if hasCmd {
		st, err := s.fetchWorkerHealth()
		if err == nil && st.OK {
			s.mu.Lock()
			s.workerHealthy = true
			s.workerStatus = st
			if s.paused {
				s.mode = ModePaused
			} else {
				s.mode = ModeActive
			}
			s.mu.Unlock()
			return
		}
		// Health probe failed once; log warning if process exited it'll be handled by waiter goroutine.
		s.mu.Lock()
		s.workerHealthy = false
		s.lastError = fmt.Sprintf("worker health check failed: %v", err)
		s.mu.Unlock()
		return
	}

	s.startWorker(ctx)
}

func (s *Supervisor) startWorker(ctx context.Context) {
	cfg := s.store.Get()
	cmd := s.launcher(s.paths, s.controlToken)
	if err := cmd.Start(); err != nil {
		s.recordCrash(fmt.Sprintf("failed to launch worker: %v", err))
		return
	}
	pid := cmd.Process.Pid
	_ = platform.WritePID(s.paths.WorkerPID, pid)

	s.mu.Lock()
	s.workerCmd = cmd
	s.workerPID = pid
	s.workerHealthy = false
	s.lastError = ""
	s.mu.Unlock()

	s.logger.Info("supervisor", "worker_spawned", fmt.Sprintf("worker_pid=%d", pid))

	exited := make(chan struct{})
	go func(c *exec.Cmd, p int) {
		err := c.Wait()
		close(exited)
		_ = os.Remove(s.paths.WorkerPID)

		s.mu.Lock()
		if s.workerCmd == c {
			s.workerCmd = nil
			s.workerPID = 0
			s.workerHealthy = false
		}
		stopping := s.stopRequested || ctx.Err() != nil
		s.mu.Unlock()

		if stopping {
			return
		}
		reason := fmt.Sprintf("worker_pid=%d exited unexpectedly", p)
		if err != nil {
			reason = fmt.Sprintf("worker_pid=%d crashed: %v", p, err)
		}
		s.recordCrash(reason)
	}(cmd, pid)

	// Wait for worker readiness briefly before applying system proxy,
	// aborting immediately if the worker exits or supervisor stops.
	ready := false
	deadline := time.Now().Add(4 * time.Second)
waitLoop:
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			break waitLoop
		case <-ctx.Done():
			break waitLoop
		default:
		}
		if st, err := s.fetchWorkerHealth(); err == nil && st.OK {
			s.mu.Lock()
			s.workerHealthy = true
			s.workerStatus = st
			s.mu.Unlock()
			ready = true
			break
		}
		select {
		case <-exited:
			break waitLoop
		case <-ctx.Done():
			break waitLoop
		case <-time.After(100 * time.Millisecond):
		}
	}

	if ready {
		if cfg.AutoManageProxy && !s.isPaused() {
			proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
			if err := s.proxyMgr.Apply(proxyAddr, s.paths.ProxyBackupPath); err != nil {
				s.logger.Error("supervisor", "proxy_apply_failed", err.Error())
				s.mu.Lock()
				s.lastError = err.Error()
				s.proxyApplied = false
				s.mu.Unlock()
			} else {
				if err := platform.ApplyBrowserDoHPoliciesHKCU(); err != nil {
					s.logger.Warn("supervisor", "browser_policy_failed", err.Error())
				}
				s.InvalidateHealthCache()
				s.mu.Lock()
				s.proxyApplied = true
				s.mu.Unlock()
				s.logger.Info("supervisor", "proxy_verified", fmt.Sprintf("proxy=%s doh_policy=applied", proxyAddr))
			}
		}
		if s.isPaused() {
			_ = s.postWorkerControl("/pause")
			s.mu.Lock()
			s.mode = ModePaused
			s.mu.Unlock()
		} else {
			s.mu.Lock()
			s.mode = ModeActive
			s.mu.Unlock()
		}
	}
}

func (s *Supervisor) recordCrash(reason string) {
	cfg := s.store.Get()
	now := time.Now()
	window := time.Duration(cfg.CrashWindowSeconds) * time.Second
	cutoff := now.Add(-window)

	s.mu.Lock()
	// Keep only crashes inside the sliding window.
	kept := s.crashTimes[:0]
	for _, t := range s.crashTimes {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	s.crashTimes = kept
	crashes := len(s.crashTimes)
	s.lastError = reason
	shouldFailOpen := crashes >= cfg.MaxCrashesInWindow
	if !shouldFailOpen {
		s.restartCount++
	}
	s.mu.Unlock()

	if shouldFailOpen {
		s.enterFailOpen(fmt.Sprintf("%d קריסות ב-%d שניות (%s)", crashes, cfg.CrashWindowSeconds, reason))
		return
	}

	s.logger.Warn("supervisor", "worker_restarting", fmt.Sprintf("crash %d/%d in %ds — %s", crashes, cfg.MaxCrashesInWindow, cfg.CrashWindowSeconds, reason))
	go func() {
		time.Sleep(s.restartDelay)
		select {
		case s.wakeCh <- struct{}{}:
		default:
		}
	}()
}

func (s *Supervisor) enterFailOpen(reason string) {
	cfg := s.store.Get()
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
	restoreMsg, err := s.proxyMgr.Restore(proxyAddr, s.paths.ProxyBackupPath)
	if err != nil {
		s.logger.Critical("supervisor", "fail_open_proxy_restore_failed", err.Error())
	} else {
		s.logger.Critical("supervisor", "fail_open_activated", fmt.Sprintf("reason=%s | %s", reason, restoreMsg))
	}

	now := time.Now()
	s.mu.Lock()
	s.mode = ModeFailOpen
	s.proxyApplied = false
	s.failOpenReason = reason
	s.failOpenAt = &now
	s.workerHealthy = false
	s.mu.Unlock()

	msg := fmt.Sprintf("מגן נכנס למצב פתיחה-בטוחה (Fail-Open) לאחר קריסות חוזרות של מנוע הסינון.\nהגלישה פתוחה זמנית כדי לא לנתק את האינטרנט.\n\nפרטים: %s\nלוג: %s", reason, s.paths.LogFile)
	platform.ShowNotification("מגן — התראת מצב חירום (Fail-Open)", msg, "critical")
}

// RetryFromFailOpen clears crash history and tries to start protection again.
func (s *Supervisor) RetryFromFailOpen() error {
	s.mu.Lock()
	s.crashTimes = nil
	s.failOpenReason = ""
	s.failOpenAt = nil
	s.paused = false
	s.mode = ModeStarting
	s.mu.Unlock()

	s.logger.Info("supervisor", "retry_requested", "exiting fail-open and restarting worker")
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
	return nil
}

// Pause pauses filtering and restores system proxy so browsing proceeds cleanly.
func (s *Supervisor) Pause() error {
	cfg := s.store.Get()
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
	s.mu.Lock()
	s.paused = true
	if s.mode == ModeActive {
		s.mode = ModePaused
	}
	s.mu.Unlock()

	_ = s.postWorkerControl("/pause")
	restoreMsg, err := s.proxyMgr.Restore(proxyAddr, s.paths.ProxyBackupPath)
	s.mu.Lock()
	s.proxyApplied = false
	s.mu.Unlock()
	s.logger.Warn("supervisor", "protection_paused", fmt.Sprintf("proxy_restore=%s err=%v", restoreMsg, err))
	return err
}

// Resume re-enables filtering and reapplies system proxy.
func (s *Supervisor) Resume() error {
	cfg := s.store.Get()
	s.mu.Lock()
	s.paused = false
	if s.mode == ModeFailOpen {
		s.mu.Unlock()
		return s.RetryFromFailOpen()
	}
	s.mode = ModeActive
	s.mu.Unlock()

	_ = s.postWorkerControl("/resume")
	if cfg.AutoManageProxy {
		proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
		if err := s.proxyMgr.Apply(proxyAddr, s.paths.ProxyBackupPath); err != nil {
			s.logger.Error("supervisor", "proxy_apply_failed", err.Error())
			return err
		}
		s.mu.Lock()
		s.proxyApplied = true
		s.mu.Unlock()
		s.logger.Info("supervisor", "protection_resumed", fmt.Sprintf("proxy=%s", proxyAddr))
	}
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
	return nil
}

// ReloadWorker tells the running worker to reload config.json and external lists.
func (s *Supervisor) ReloadWorker() error {
	return s.postWorkerControl("/reload")
}

// Snapshot returns a thread-safe summary of supervisor & worker state.
// Heavy OS store/file checks (CA thumbprint, hosts, policies, log scan) are cached
// for 30 seconds (or until InvalidateHealthCache() is called) to prevent flicker/churn.
func (s *Supervisor) Snapshot() Snapshot {
	cfg := s.store.Get()
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
	winEnabled, winServer, _ := s.proxyMgr.Status(proxyAddr)

	now := time.Now()
	s.mu.Lock()
	needRefresh := s.cacheAt.IsZero() || now.Sub(s.cacheAt) >= 30*time.Second
	s.mu.Unlock()

	if needRefresh {
		caSt := s.caMgr.VerifyStatus()
		ssHosts := platform.SafeSearchHostsActive()
		dohHardened := platform.BrowserDoHHardened()
		lastLogErr := logging.FindLastError(s.paths.LogFile)
		s.mu.Lock()
		s.cachedCA = caSt
		s.cachedSSHosts = ssHosts
		s.cachedDoHOff = dohHardened
		s.cachedLastLogErr = lastLogErr
		s.cacheAt = now
		s.mu.Unlock()
	}

	cutoff := now.Add(-time.Duration(cfg.CrashWindowSeconds) * time.Second)

	s.mu.Lock()
	defer s.mu.Unlock()
	caSt := s.cachedCA
	ssHosts := s.cachedSSHosts
	dohHardened := s.cachedDoHOff
	lastLogErr := s.cachedLastLogErr

	crashes := 0
	for _, t := range s.crashTimes {
		if t.After(cutoff) {
			crashes++
		}
	}
	// NEVER fake proxy active: trust real WinINET readback status!
	proxyActive := winEnabled
	var warnings []string
	if s.mode == ModeFailOpen {
		warnings = append(warnings, "השירות במצב חירום: הגלישה פתוחה זמנית כדי לא לנתק את הרשת.")
	}
	if s.mode == ModePaused {
		warnings = append(warnings, "הגנת הרשת מושבתת כעת.")
	}
	if s.mode == ModeActive && !s.workerHealthy {
		warnings = append(warnings, "מנוע הסינון אינו מגיב — האתרים לא נחסמים כרגע.")
	}
	if cfg.AutoManageProxy && s.mode == ModeActive && !proxyActive {
		warnings = append(warnings, "פרוקסי המערכת אינו מוגדר במחשב — דפדפנים עוקפים את מגן.")
	}
	if runtime.GOOS == "windows" && s.mode == ModeActive && !dohHardened {
		warnings = append(warnings, "הגדרות הדפדפנים למניעת עקיפת DNS עדיין לא אומתו.")
	}
	if !caSt.Verified {
		warnings = append(warnings, "תעודת אבטחה מקומית טרם אושרה: חסימת אתרים ווידאו פעילה (כולל יוטיוב), אך סינון תמונות וסרטונים בתוך HTTPS דורש אישור תעודה.")
	}

	ok := s.mode == ModeActive && s.workerHealthy && (!cfg.AutoManageProxy || proxyActive) &&
		(runtime.GOOS != "windows" || dohHardened)
	var stCopy *proxy.WorkerStatus
	httpsInspect := false
	if s.workerStatus != nil {
		cp := *s.workerStatus
		httpsInspect = cp.HTTPSInspectOn
		stCopy = &cp
	}
	return Snapshot{
		Mode:                  s.mode,
		OK:                    ok,
		SupervisorPID:         os.Getpid(),
		WorkerPID:             s.workerPID,
		WorkerHealthy:         s.workerHealthy,
		ProxyAddr:             proxyAddr,
		ProxyApplied:          proxyActive,
		CurrentWinProxy:       winServer,
		CAInstalled:           caSt.Installed,
		CAVerified:            caSt.Verified,
		CAFingerprint:         caSt.Fingerprint,
		CADetail:              caSt.Detail,
		HTTPSInspectOn:        httpsInspect,
		SafeSearchHostsActive: ssHosts,
		BrowserDoHHardened:    dohHardened,
		LastLogError:          lastLogErr,
		Warnings:              warnings,
		RestartCount:          s.restartCount,
		CrashesInWindow:       crashes,
		MaxCrashes:            cfg.MaxCrashesInWindow,
		WindowSeconds:         cfg.CrashWindowSeconds,
		FailOpenReason:        s.failOpenReason,
		FailOpenAt:            s.failOpenAt,
		LastError:             s.lastError,
		StartedAt:             s.startedAt,
		UptimeSec:             int64(time.Since(s.startedAt).Seconds()),
		WorkerStatus:          stCopy,
		LogPath:               s.paths.LogFile,
		ConfigPath:            s.paths.ConfigPath,
		ListsDir:              s.paths.ListsDir,
	}
}

// RunSelfTest executes REAL live requests through the local filtering proxy
// and reads back WinINET & CA store state (never fakes "working").
func (s *Supervisor) RunSelfTest() SelfTestResult {
	s.InvalidateHealthCache()
	cfg := s.store.Get()
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
	res := SelfTestResult{
		TestedAt:      time.Now(),
		AllCriticalOK: true,
		Items:         []SelfTestItem{},
	}

	// 1. Worker listener & health
	ws, wErr := s.fetchWorkerHealth()
	if wErr == nil && ws.OK {
		res.Items = append(res.Items, SelfTestItem{
			Name:   "מנוע סינון",
			OK:     true,
			Status: "pass",
			Detail: fmt.Sprintf("מאזין ותקין (%s, רמה %d)", proxyAddr, ws.Level),
		})
	} else {
		res.AllCriticalOK = false
		res.Items = append(res.Items, SelfTestItem{
			Name:   "מנוע סינון",
			OK:     false,
			Status: "fail",
			Detail: fmt.Sprintf("לא מגיב (%v)", wErr),
		})
	}

	// 2. WinINET system proxy readback
	winOn, winSrv, _ := s.proxyMgr.Status(proxyAddr)
	if winOn {
		res.Items = append(res.Items, SelfTestItem{
			Name:   "פרוקסי מערכת",
			OK:     true,
			Status: "pass",
			Detail: fmt.Sprintf("מאומת בקריאה חוזרת (%s)", winSrv),
		})
	} else {
		res.AllCriticalOK = false
		res.Items = append(res.Items, SelfTestItem{
			Name:   "פרוקסי מערכת",
			OK:     false,
			Status: "fail",
			Detail: fmt.Sprintf("לא פעיל ב-Windows (ערך נוכחי: %q)", winSrv),
		})
	}

	// 3. Real CONNECT block probe: youtube.com (level >= 4)
	if cfg.Level >= config.LevelStrict {
		code, err := probeProxyConnect(proxyAddr, "youtube.com:443")
		if err == nil && code == 403 {
			res.Items = append(res.Items, SelfTestItem{
				Name:   "חסימת YouTube",
				OK:     true,
				Status: "pass",
				Detail: "נחסם בפועל דרך הפרוקסי (HTTP 403)",
			})
		} else {
			res.AllCriticalOK = false
			res.Items = append(res.Items, SelfTestItem{
				Name:   "חסימת YouTube",
				OK:     false,
				Status: "fail",
				Detail: fmt.Sprintf("לא נחסם! (קוד=%d שגיאה=%v)", code, err),
			})
		}
	}

	// Probe a video-shaped request through the proxy itself; this is independent
	// of upstream media servers and proves path-based stream blocking works.
	if cfg.Level >= config.LevelStrict {
		code, err := probeProxyHTTP(proxyAddr, "http://example.com/magen-ci-video-test.mp4")
		if err == nil && code == http.StatusForbidden {
			res.Items = append(res.Items, SelfTestItem{
				Name:   "חסימת סרטונים",
				OK:     true,
				Status: "pass",
				Detail: "בקשת וידאו נחסמה בפועל דרך הפרוקסי (HTTP 403)",
			})
		} else {
			res.AllCriticalOK = false
			res.Items = append(res.Items, SelfTestItem{
				Name:   "חסימת סרטונים",
				OK:     false,
				Status: "fail",
				Detail: fmt.Sprintf("בקשת וידאו לא נחסמה (קוד=%d שגיאה=%v)", code, err),
			})
		}
	}

	// 4. Real CONNECT block probe: dns.google (DoH bypass — always blocked!)
	dohCode, dohErr := probeProxyConnect(proxyAddr, "dns.google:443")
	if dohErr == nil && dohCode == 403 {
		res.Items = append(res.Items, SelfTestItem{
			Name:   "חסימת DoH עוקף",
			OK:     true,
			Status: "pass",
			Detail: "dns.google נחסם בפועל דרך הפרוקסי (HTTP 403)",
		})
	} else {
		res.AllCriticalOK = false
		res.Items = append(res.Items, SelfTestItem{
			Name:   "חסימת DoH עוקף",
			OK:     false,
			Status: "fail",
			Detail: fmt.Sprintf("dns.google לא נחסם! (קוד=%d שגיאה=%v)", dohCode, dohErr),
		})
	}

	// 5. Allowed site probe via real proxy
	allowOK, allowDetail, allowStatus := probeProxyAllowed(proxyAddr, "http://example.com/")
	res.Items = append(res.Items, SelfTestItem{
		Name:   "אתר מותר (example.com)",
		OK:     allowOK,
		Status: allowStatus,
		Detail: allowDetail,
	})
	if allowStatus == "fail" {
		res.AllCriticalOK = false
	}

	// 6. CA fingerprint verification in OS store
	caSt := s.caMgr.VerifyStatus()
	if caSt.Verified {
		res.Items = append(res.Items, SelfTestItem{
			Name:   "תעודת אבטחה (HTTPS)",
			OK:     true,
			Status: "pass",
			Detail: caSt.Detail,
		})
	} else {
		res.Items = append(res.Items, SelfTestItem{
			Name:   "תעודת אבטחה (HTTPS)",
			OK:     false,
			Status: "warn",
			Detail: caSt.Detail,
		})
	}

	if runtime.GOOS == "windows" {
		if platform.BrowserDoHHardened() {
			res.Items = append(res.Items, SelfTestItem{
				Name:   "הגדרות דפדפנים",
				OK:     true,
				Status: "pass",
				Detail: "Chrome, Edge, Brave ו-Firefox משתמשים בפרוקסי המערכת ו-DoH כבוי",
			})
		} else {
			res.AllCriticalOK = false
			res.Items = append(res.Items, SelfTestItem{
				Name:   "הגדרות דפדפנים",
				OK:     false,
				Status: "fail",
				Detail: "מדיניות DoH/פרוקסי לא אומתה בכל הדפדפנים הנתמכים",
			})
		}
	}

	return res
}

func probeProxyHTTP(proxyAddr, targetURL string) (int, error) {
	u, err := url.Parse(targetURL)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return 0, fmt.Errorf("invalid probe URL %q", targetURL)
	}
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u.String(), u.Host); err != nil {
		return 0, err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return 0, err
	}
	var proto string
	var code int
	if _, err := fmt.Sscanf(strings.TrimSpace(line), "%s %d", &proto, &code); err != nil {
		return 0, fmt.Errorf("parse proxy response %q: %w", strings.TrimSpace(line), err)
	}
	return code, nil
}

func probeProxyConnect(proxyAddr, hostPort string) (int, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hostPort, hostPort)
	if err != nil {
		return 0, err
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return 0, err
	}
	var proto string
	var code int
	_, _ = fmt.Sscanf(strings.TrimSpace(line), "%s %d", &proto, &code)
	return code, nil
}

func probeProxyAllowed(proxyAddr, targetURL string) (bool, string, string) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		return false, fmt.Sprintf("שגיאת חיבור לפרוקסי: %v", err), "fail"
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n", targetURL)
	if err != nil {
		return false, err.Error(), "fail"
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return false, "אין חיבור אינטרנט חיצוני כעת לבדיקה", "skip"
	}
	var proto string
	var code int
	_, _ = fmt.Sscanf(strings.TrimSpace(line), "%s %d", &proto, &code)
	if code == 403 {
		return false, "אתר מותר נחסם בטעות (403)!", "fail"
	}
	if code >= 200 && code < 400 {
		return true, fmt.Sprintf("עבר תקין דרך הפרוקסי (HTTP %d)", code), "pass"
	}
	if code == 502 {
		return false, "אין חיבור אינטרנט חיצוני כעת לבדיקה (502)", "skip"
	}
	return true, fmt.Sprintf("תגובה: %s", strings.TrimSpace(line)), "warn"
}

func (s *Supervisor) shutdownAll(reason string) {
	cfg := s.store.Get()
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)

	s.logger.Info("supervisor", "shutting_down", reason)
	// Always restore Windows system proxy first so user is never disconnected.
	if msg, err := s.proxyMgr.Restore(proxyAddr, s.paths.ProxyBackupPath); err != nil {
		s.logger.Error("supervisor", "proxy_restore_failed", err.Error())
	} else {
		s.logger.Info("supervisor", "proxy_restored", msg)
	}

	_ = s.postWorkerControl("/shutdown")

	s.mu.Lock()
	cmd := s.workerCmd
	s.proxyApplied = false
	s.mode = ModeStopped
	s.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		done := make(chan struct{})
		go func() {
			time.Sleep(1500 * time.Millisecond)
			close(done)
		}()
		select {
		case <-done:
			_ = cmd.Process.Kill()
		}
	}
	_ = os.Remove(s.paths.WorkerPID)
	s.logger.Info("supervisor", "stopped", "clean shutdown complete")
}

func (s *Supervisor) isPaused() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paused
}

func (s *Supervisor) fetchWorkerHealth() (*proxy.WorkerStatus, error) {
	cfg := s.store.Get()
	url := fmt.Sprintf("http://127.0.0.1:%d/health", cfg.WorkerCtrlPort)
	resp, err := s.httpClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	var st proxy.WorkerStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (s *Supervisor) postWorkerControl(path string) error {
	cfg := s.store.Get()
	url := fmt.Sprintf("http://127.0.0.1:%d%s", cfg.WorkerCtrlPort, path)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(nil))
	if err != nil {
		return err
	}
	req.Header.Set("X-Magen-Control", s.controlToken)
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("worker %s returned %d", path, resp.StatusCode)
	}
	return nil
}
