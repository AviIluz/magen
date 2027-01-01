package installer

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"magen-v1-core/internal/config"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/platform"
	"magen-v1-core/internal/version"
)

// AllLegacyProcessNames lists every current or historical Magen process name
// to terminate during seamless upgrade or clean uninstall.
var AllLegacyProcessNames = []string{
	"Magen.exe",
	"magen.exe",
	"magen-agent.exe",
	"magen-worker.exe",
	"magen-service.exe",
	"magen-core.exe",
	"magen-ui.exe",
}

// PayloadFile represents an embedded executable extracted during installation.
type PayloadFile struct {
	Name string
	Data []byte
}

// InstallOptions configures a fresh install or in-place upgrade over broken leftovers.
type InstallOptions struct {
	InstallDir string
	DataDir    string
	Payloads   []PayloadFile
	Silent     bool
	NoLaunch   bool
}

// UninstallOptions configures bulletproof clean uninstallation.
type UninstallOptions struct {
	InstallDir string
	DataDir    string
	PurgeData  bool
	Silent     bool
}

// RequestGracefulStop sends authenticated shutdown to any running Magen instance
// using its local control token, and waits briefly for it to exit cleanly.
func RequestGracefulStop(paths config.Paths, uiPort int, logger *logging.Logger) bool {
	tokenBytes, _ := os.ReadFile(paths.ControlToken)
	token := strings.TrimSpace(string(tokenBytes))

	url := fmt.Sprintf("http://127.0.0.1:%d/api/shutdown", uiPort)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(nil))
	if err != nil {
		return false
	}
	if token != "" {
		req.Header.Set("X-Magen-Control", token)
	}
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		logger.Warn("installer", "graceful_stop_status", fmt.Sprintf("HTTP %d", resp.StatusCode))
		return false
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !isHealthReachable(uiPort) {
			logger.Info("installer", "graceful_stop_ok", "previous instance exited cleanly")
			return true
		}
		time.Sleep(150 * time.Millisecond)
	}
	return false
}

// WriteFileWithUpgradeRename writes data to dst safely even on Windows where an
// old EXE may still be briefly locked while exiting (renames old to .old first).
func WriteFileWithUpgradeRename(dst string, data []byte) error {
	oldPath := dst + ".old"
	_ = os.Remove(oldPath)
	if _, err := os.Stat(dst); err == nil {
		_ = os.Rename(dst, oldPath)
	}

	var lastErr error
	for attempt := 0; attempt < 10; attempt++ {
		if err := os.WriteFile(dst, data, 0o755); err == nil {
			_ = os.Remove(oldPath)
			return nil
		} else {
			lastErr = err
			time.Sleep(300 * time.Millisecond)
		}
	}
	return fmt.Errorf("write %s failed: %w", dst, lastErr)
}

// StopAllRunning stops EVERY current/legacy Magen process (even if hung or broken)
// and ALWAYS restores/clears Windows System Proxy so browsing is never broken.
func StopAllRunning(paths config.Paths, cfg config.Config, logger *logging.Logger) {
	RequestGracefulStop(paths, cfg.UIPort, logger)
	for round := 0; round < 2; round++ {
		if killed, err := KillProcessesByName(AllLegacyProcessNames); err != nil {
			logger.Warn("installer", "kill_warn", err.Error())
		} else if killed > 0 {
			logger.Info("installer", "killed_stray", fmt.Sprintf("round=%d terminated=%d", round+1, killed))
			time.Sleep(350 * time.Millisecond)
		} else {
			break
		}
	}
	mgr := platform.NewProxyManager()
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
	if msg, err := mgr.Restore(proxyAddr, paths.ProxyBackupPath); err != nil {
		logger.Warn("installer", "proxy_restore_warn", err.Error())
	} else {
		logger.Info("installer", "proxy_restored", msg)
	}
}

// CleanLeftoverArtifacts removes stale PIDs, .old/.tmp files, legacy Run/Uninstall keys,
// and old shortcuts without touching valid user config.json or password hash.
func CleanLeftoverArtifacts(installDir string, paths config.Paths, logger *logging.Logger) {
	_ = platform.RemoveAutostart()
	_ = UnregisterWindowsApp()
	RemoveStartMenuShortcut()

	// Remove stale runtime PID/lock files.
	if entries, err := os.ReadDir(paths.RuntimeDir); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".pid") || strings.HasSuffix(e.Name(), ".tmp") {
				_ = os.Remove(filepath.Join(paths.RuntimeDir, e.Name()))
			}
		}
	}
	// Remove stale binaries / .old / .tmp / old scripts from previous broken installs.
	if entries, err := os.ReadDir(installDir); err == nil {
		for _, e := range entries {
			low := strings.ToLower(e.Name())
			if strings.HasSuffix(low, ".old") || strings.HasSuffix(low, ".tmp") ||
				low == "magen-agent.exe" || low == "uninstall.exe" ||
				strings.HasSuffix(low, ".ps1") || strings.HasSuffix(low, ".cmd") {
				_ = os.RemoveAll(filepath.Join(installDir, e.Name()))
			}
		}
	}
	logger.Info("installer", "leftovers_cleaned", installDir)
}

// InstallOrUpgrade performs a clean install OR seamless upgrade over any broken leftover version.
func InstallOrUpgrade(opts InstallOptions, logger *logging.Logger) error {
	if opts.InstallDir == "" {
		opts.InstallDir = DefaultInstallDir()
	}
	paths := config.ResolvePaths(opts.DataDir)
	if err := paths.EnsureDirs(); err != nil {
		return fmt.Errorf("ensure data dirs: %w", err)
	}
	// LoadStore auto-recovers corrupt leftover config.json!
	store, err := config.LoadStore(paths.ConfigPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	cfg := store.Get()

	logger.Info("setup", "start", fmt.Sprintf("version=%s install_dir=%s data_dir=%s", version.Version, opts.InstallDir, paths.BaseDir))

	// 1. Stop any running/stuck legacy or current Magen instance and clear stale proxy.
	StopAllRunning(paths, cfg, logger)

	// 2. Sweep leftover broken files, old Run keys, old Uninstall keys, old shortcuts.
	CleanLeftoverArtifacts(opts.InstallDir, paths, logger)
	// Keep a valid CA across upgrades, but remove orphaned trusted certificates
	// left behind by older installs when either half of the local CA is missing.
	_, certErr := os.Stat(filepath.Join(paths.CADir, "magen-ca.crt"))
	_, keyErr := os.Stat(filepath.Join(paths.CADir, "magen-ca.key"))
	if certErr != nil || keyErr != nil {
		removed, details := RemoveMagenLocalCA()
		logger.Info("setup", "orphan_ca_cleanup", fmt.Sprintf("removed=%d details=%s", removed, strings.Join(details, ",")))
		if err := os.RemoveAll(paths.CADir); err != nil {
			return fmt.Errorf("remove orphaned CA files: %w", err)
		}
	}

	// 3. Ensure install directory and atomically write unified Magen.exe payload.
	if err := os.MkdirAll(opts.InstallDir, 0o755); err != nil {
		return fmt.Errorf("create install dir: %w", err)
	}
	var totalBytes int64
	for _, p := range opts.Payloads {
		dst := filepath.Join(opts.InstallDir, p.Name)
		if err := WriteFileWithUpgradeRename(dst, p.Data); err != nil {
			return err
		}
		totalBytes += int64(len(p.Data))
		logger.Info("setup", "installed_file", fmt.Sprintf("%s (%d bytes)", dst, len(p.Data)))
	}

	// 4. Register silent logon autostart (--agent) and Start Menu shortcut.
	mainExe := filepath.Join(opts.InstallDir, "Magen.exe")
	if err := platform.InstallAutostart(mainExe); err != nil {
		logger.Warn("setup", "autostart_warn", err.Error())
	} else {
		logger.Info("setup", "autostart_registered", mainExe)
	}
	_ = CreateStartMenuShortcut(opts.InstallDir)

	// 5. Register in Windows Settings -> Apps with normal Uninstall calling Magen.exe --uninstall.
	sizeKB := uint32(totalBytes / 1024)
	if sizeKB == 0 {
		sizeKB = 1
	}
	installDate := time.Now().Format("20060102")
	if err := RegisterWindowsApp(opts.InstallDir, version.Version, sizeKB, installDate); err != nil {
		logger.Warn("setup", "uninstall_registry_warn", err.Error())
	} else {
		logger.Info("setup", "registered_apps_features", "HKCU\\...\\Uninstall\\MagenV1Core")
	}

	// 6. Launch silent background agent (--agent), verify health, and open UI ONCE.
	if !opts.NoLaunch {
		cmd := exec.Command(mainExe, "--agent", "--home", paths.BaseDir)
		platform.ConfigureDetachedCmd(cmd)
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("launch Magen.exe --agent: %w", err)
		}
		_ = cmd.Process.Release()
		logger.Info("setup", "launched_agent", mainExe)

		healthy := waitForHealthy(cfg.UIPort, 10*time.Second)
		if !healthy {
			return fmt.Errorf("שירות הרקע לא הגיע למצב תקין תוך 10 שניות (בדוק לוג: %s)", paths.LogFile)
		}
		logger.Info("setup", "health_verified", fmt.Sprintf("http://127.0.0.1:%d/api/health OK", cfg.UIPort))

		if !opts.Silent {
			// Launch native NetSpark-style Windows window ONCE!
			uiCmd := exec.Command(mainExe, "--desktop", "--home", paths.BaseDir)
			platform.ConfigureDetachedCmd(uiCmd)
			if err := uiCmd.Start(); err != nil {
				return fmt.Errorf("open Magen control window: %w", err)
			}
			if uiCmd.Process != nil {
				_ = uiCmd.Process.Release()
			}
		}
	}

	logger.Info("setup", "completed", "installation/upgrade succeeded")
	return nil
}

// Uninstall ALWAYS succeeds cleanly — even when engine is hung, crashed, or files are corrupt.
// Stops all processes, clears proxy, removes CA from ROOT/CA, removes Run/Uninstall/policies/shortcuts,
// and schedules self-deletion of installDir (and optionally dataDir).
func Uninstall(opts UninstallOptions, logger *logging.Logger) (caRemoved int, err error) {
	if opts.InstallDir == "" {
		opts.InstallDir = DefaultInstallDir()
	}
	paths := config.ResolvePaths(opts.DataDir)
	store, _ := config.LoadStore(paths.ConfigPath)
	cfg := config.Default()
	if store != nil {
		cfg = store.Get()
	}
	logger.Info("uninstall", "start", fmt.Sprintf("install_dir=%s purge=%v", opts.InstallDir, opts.PurgeData))

	// 1. Stop ALL Magen processes & ALWAYS restore/clear Windows system proxy.
	StopAllRunning(paths, cfg, logger)

	// 2. Remove local Magen CA certificates from ROOT & CA stores.
	caRemoved, caDetails := RemoveMagenLocalCA()
	if caRemoved > 0 {
		logger.Info("uninstall", "ca_removed", strings.Join(caDetails, ", "))
	} else {
		logger.Info("uninstall", "ca_none", "no Magen CA certificate found in ROOT/CA stores")
	}

	// 3. Remove autostart, optional HKCU browser policies, Start Menu/Desktop shortcuts, Apps & Features entry.
	_ = platform.RemoveAutostart()
	platform.RemoveBrowserDoHPoliciesHKCU()
	RemoveBrowserPoliciesHKCU()
	RemoveStartMenuShortcut()
	_ = UnregisterWindowsApp()
	logger.Info("uninstall", "registry_cleaned", "Run, Uninstall, BrowserPolicies, Shortcuts removed")

	// 4. Delete installed files & schedule delayed self-delete for running Magen.exe folder.
	if opts.InstallDir != "" {
		if entries, readErr := os.ReadDir(opts.InstallDir); readErr == nil {
			for _, e := range entries {
				low := strings.ToLower(e.Name())
				if low == "magen.exe" || low == "uninstall.exe" {
					continue
				}
				_ = os.RemoveAll(filepath.Join(opts.InstallDir, e.Name()))
			}
		}
		ScheduleSelfDeleteDir(opts.InstallDir)
		logger.Info("uninstall", "scheduled_dir_cleanup", opts.InstallDir)
	}

	if opts.PurgeData && paths.BaseDir != "" {
		_ = os.RemoveAll(paths.CADir)
		_ = logger.Close()
		_ = os.RemoveAll(paths.BaseDir)
	} else {
		logger.Info("uninstall", "completed", "clean uninstall complete (logs/config preserved)")
	}
	return caRemoved, nil
}

func isHealthReachable(uiPort int) bool {
	client := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/api/health", uiPort))
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusServiceUnavailable
}

func waitForHealthy(uiPort int, timeout time.Duration) bool {
	client := &http.Client{Timeout: 1000 * time.Millisecond}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/api/health", uiPort))
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}
