package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"magen-v1-core/internal/config"
	"magen-v1-core/internal/filter"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/platform"
	"magen-v1-core/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}

	cmd := strings.ToLower(os.Args[1])
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	home := fs.String("home", "", "override Magen data directory")
	noBrowser := fs.Bool("no-browser", false, "do not open browser automatically on start")
	lines := fs.Int("lines", 40, "number of log lines to display")
	_ = fs.Parse(os.Args[2:])
	rest := fs.Args()

	paths := config.ResolvePaths(*home)
	_ = paths.EnsureDirs()
	store, err := config.LoadStore(paths.ConfigPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR loading config (%s): %v\n", paths.ConfigPath, err)
		os.Exit(1)
	}
	cfg := store.Get()

	switch cmd {
	case "start":
		os.Exit(cmdStart(paths, cfg, !*noBrowser))
	case "stop":
		os.Exit(cmdStop(paths, cfg))
	case "restart":
		_ = cmdStop(paths, cfg)
		time.Sleep(400 * time.Millisecond)
		os.Exit(cmdStart(paths, cfg, !*noBrowser))
	case "health", "status":
		os.Exit(cmdHealth(paths, cfg))
	case "ui":
		url := fmt.Sprintf("http://127.0.0.1:%d/", cfg.UIPort)
		if err := platform.OpenBrowser(url); err != nil {
			fmt.Fprintf(os.Stderr, "Could not open browser automatically. Open manually: %s\n", url)
		} else {
			fmt.Printf("Opened Magen UI: %s\n", url)
		}
	case "logs":
		cmdLogs(paths, *lines)
	case "test":
		target := "blocked-test.magen.invalid"
		if len(rest) > 0 {
			target = rest[0]
		}
		os.Exit(cmdTest(paths, store, cfg, target))
	case "restore-proxy":
		os.Exit(cmdRestoreProxy(paths, cfg))
	case "autostart-on":
		agentPath := findAgentBinary()
		if err := platform.InstallAutostart(agentPath); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR enabling autostart: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Autostart enabled for: %s\n", agentPath)
	case "autostart-off":
		if err := platform.RemoveAutostart(); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR removing autostart: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Autostart entry removed.")
	case "paths":
		fmt.Printf("Data Dir:      %s\n", paths.BaseDir)
		fmt.Printf("Config File:   %s\n", paths.ConfigPath)
		fmt.Printf("Log File:      %s\n", paths.LogFile)
		fmt.Printf("Lists Dir:     %s\n", paths.ListsDir)
		fmt.Printf("Proxy Backup:  %s\n", paths.ProxyBackupPath)
		fmt.Printf("UI URL:        http://127.0.0.1:%d/\n", cfg.UIPort)
		fmt.Printf("Proxy Addr:    127.0.0.1:%d\n", cfg.ProxyPort)
	case "version":
		fmt.Printf("%s (%s)\n", version.AppDisplayName, version.Version)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Printf(`Magen v1-core CLI (%s)

Usage:
  magen.exe <command> [flags]

Commands:
  start [--no-browser]   Start silent background supervisor + filter worker
  stop                   Gracefully stop Magen and restore Windows system proxy
  restart [--no-browser] Restart Magen cleanly
  health | status        Check background health & active mode (exit 0=healthy)
  ui                     Open the Hebrew local control dashboard in browser
  logs [--lines N]       Show persistent log path and last N log lines
  test [domain]          Safely test filtering decision for a domain
  restore-proxy          Emergency restore of Windows system proxy settings
  autostart-on           Register Magen to start silently on Windows logon
  autostart-off          Remove Windows logon autostart entry
  paths                  Display all persistent data/log paths and ports
  version                Print version

Common flags:
  --home <dir>           Override data directory (default: %%LOCALAPPDATA%%\Magen)
`, version.Version)
}

func findAgentBinary() string {
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exe)
		for _, name := range []string{"magen-agent.exe", "magen-agent"} {
			candidate := filepath.Join(dir, name)
			if _, statErr := os.Stat(candidate); statErr == nil {
				return candidate
			}
		}
	}
	return "magen-agent.exe"
}

func cmdStart(paths config.Paths, cfg config.Config, openBrowser bool) int {
	healthURL := fmt.Sprintf("http://127.0.0.1:%d/api/health", cfg.UIPort)
	uiURL := fmt.Sprintf("http://127.0.0.1:%d/", cfg.UIPort)

	if ok, body := checkHealth(healthURL); ok || len(body) > 0 {
		fmt.Printf("Magen is already running.\n")
		fmt.Printf("UI:  %s\n", uiURL)
		fmt.Printf("Log: %s\n", paths.LogFile)
		if openBrowser {
			_ = platform.OpenBrowser(uiURL)
		}
		return 0
	}

	agent := findAgentBinary()
	if _, err := os.Stat(agent); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: cannot find %s next to magen.exe\n", agent)
		return 1
	}

	args := []string{"--home", paths.BaseDir}
	cmd := exec.Command(agent, args...)
	platform.ConfigureDetachedCmd(cmd)
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR starting %s: %v\n", agent, err)
		return 1
	}
	_ = cmd.Process.Release()

	fmt.Printf("Starting Magen v1-core (%s)...\n", agent)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		ok, raw := checkHealth(healthURL)
		if ok {
			fmt.Println("OK: Magen background supervisor and filter worker are healthy.")
			printCompactHealth(raw)
			fmt.Printf("UI:      %s\n", uiURL)
			fmt.Printf("Health:  %s\n", healthURL)
			fmt.Printf("Log:     %s\n", paths.LogFile)
			if openBrowser {
				_ = platform.OpenBrowser(uiURL)
			}
			return 0
		}
		time.Sleep(250 * time.Millisecond)
	}

	fmt.Fprintf(os.Stderr, "WARNING: Magen did not report healthy within 8s.\nCheck log file: %s\n", paths.LogFile)
	cmdLogs(paths, 20)
	return 1
}

func cmdStop(paths config.Paths, cfg config.Config) int {
	token, _ := os.ReadFile(paths.ControlToken)
	url := fmt.Sprintf("http://127.0.0.1:%d/api/shutdown", cfg.UIPort)
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(nil))
	if len(token) > 0 {
		req.Header.Set("X-Magen-Control", strings.TrimSpace(string(token)))
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Printf("Agent not responding (%v). Ensuring system proxy is restored...\n", err)
		return cmdRestoreProxy(paths, cfg)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "Shutdown request returned HTTP %d. Restoring proxy fallback...\n", resp.StatusCode)
		return cmdRestoreProxy(paths, cfg)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ok, body := checkHealth(fmt.Sprintf("http://127.0.0.1:%d/api/health", cfg.UIPort)); !ok && len(body) == 0 {
			fmt.Println("OK: Magen stopped cleanly and system proxy was restored.")
			fmt.Printf("Log: %s\n", paths.LogFile)
			return 0
		}
		time.Sleep(200 * time.Millisecond)
	}
	fmt.Println("Shutdown signal sent. Check status shortly.")
	return 0
}

func cmdHealth(paths config.Paths, cfg config.Config) int {
	healthURL := fmt.Sprintf("http://127.0.0.1:%d/api/health", cfg.UIPort)
	ok, raw := checkHealth(healthURL)
	if len(raw) == 0 {
		fmt.Printf("STATUS: STOPPED (no response from %s)\n", healthURL)
		fmt.Printf("Log:    %s\n", paths.LogFile)
		return 1
	}
	printCompactHealth(raw)
	if ok {
		return 0
	}
	return 1
}

func cmdLogs(paths config.Paths, maxLines int) {
	fmt.Printf("Log file: %s\n", paths.LogFile)
	lines, err := logging.ReadTail(paths.LogFile, maxLines)
	if err != nil {
		fmt.Printf("(cannot read log yet: %v)\n", err)
		return
	}
	fmt.Println("--- last entries ---")
	for _, l := range lines {
		fmt.Println(l)
	}
}

func cmdTest(paths config.Paths, store *config.Store, cfg config.Config, domain string) int {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/api/test?domain=%s", cfg.UIPort, url.QueryEscape(domain)))
	if err == nil && resp.StatusCode == http.StatusOK {
		defer resp.Body.Close()
		var dec filter.Decision
		if json.NewDecoder(resp.Body).Decode(&dec) == nil {
			printDecision(dec)
			return 0
		}
	}
	// Fallback: evaluate offline using current config + lists.
	engine := filter.NewEngine(store, paths.ListsDir, "")
	dec := engine.Evaluate(domain, "", "CLI_TEST", false)
	printDecision(dec)
	return 0
}

func printDecision(dec filter.Decision) {
	if dec.Allowed {
		fmt.Printf("ALLOWED: %s (source=%s)\n", dec.Domain, dec.RuleSource)
		return
	}
	fmt.Printf("BLOCKED: %s | category=%s | source=%s | reason=%s\n", dec.Domain, dec.Category, dec.RuleSource, dec.Reason)
}

func cmdRestoreProxy(paths config.Paths, cfg config.Config) int {
	mgr := platform.NewProxyManager()
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
	msg, err := mgr.Restore(proxyAddr, paths.ProxyBackupPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR restoring proxy: %v\n", err)
		return 1
	}
	fmt.Printf("OK: %s\n", msg)
	fmt.Println("Local CA: not installed by v1-core (no cleanup needed).")
	fmt.Println("DNS:      not modified by v1-core (no cleanup needed).")
	return 0
}

func checkHealth(url string) (bool, []byte) {
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := client.Get(url)
	if err != nil {
		return false, nil
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var payload struct {
		OK bool `json:"ok"`
	}
	_ = json.Unmarshal(raw, &payload)
	return resp.StatusCode == http.StatusOK && payload.OK, raw
}

func printCompactHealth(raw []byte) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		fmt.Println(string(raw))
		return
	}
	fmt.Printf("STATUS:         %v (ok=%v)\n", m["mode"], m["ok"])
	fmt.Printf("Supervisor PID: %v | Worker PID: %v (healthy=%v)\n", m["supervisor_pid"], m["worker_pid"], m["worker_healthy"])
	fmt.Printf("Proxy:          %v (applied=%v)\n", m["proxy_addr"], m["proxy_applied"])
	fmt.Printf("Local CA:       installed=%v (%v)\n", m["ca_installed"], m["ca_detail"])
	fmt.Printf("SafeSearchHost: active=%v | BrowserDoHOff=%v\n", m["safesearch_hosts_active"], m["browser_doh_hardened"])
	if errLine, ok := m["last_log_error"].(string); ok && errLine != "" {
		fmt.Printf("Last Log Error: %s\n", errLine)
	} else {
		fmt.Println("Last Log Error: none")
	}
	if warns, ok := m["warnings"].([]any); ok && len(warns) > 0 {
		for _, w := range warns {
			fmt.Printf("WARNING:        %v\n", w)
		}
	}
	fmt.Printf("Restarts:       %v | Uptime: %vs\n", m["restart_count"], m["uptime_sec"])
	fmt.Printf("Log:            %v\n", m["log_path"])
}
