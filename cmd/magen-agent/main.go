package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"magen-v1-core/internal/auth"
	"magen-v1-core/internal/config"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/platform"
	"magen-v1-core/internal/proxy"
	"magen-v1-core/internal/supervisor"
	"magen-v1-core/internal/ui"
	"magen-v1-core/internal/version"
)

func main() {
	isWorker := flag.Bool("worker", false, "run as filtering proxy worker child process")
	homeDir := flag.String("home", "", "override Magen data directory")
	openUI := flag.Bool("open-ui", false, "open Hebrew dashboard in browser on startup")
	flag.Parse()

	paths := config.ResolvePaths(*homeDir)
	if err := paths.EnsureDirs(); err != nil {
		fatalNotify("מגן — שגיאת הפעלה", fmt.Sprintf("לא ניתן ליצור תיקיות נתונים:\n%v", err))
		os.Exit(1)
	}

	logger, err := logging.New(paths.LogFile, version.DefaultLogMaxBytes, version.DefaultLogMaxBackups, false)
	if err != nil {
		fatalNotify("מגן — שגיאת לוג", fmt.Sprintf("לא ניתן לפתוח קובץ לוג:\n%s\n%v", paths.LogFile, err))
		os.Exit(1)
	}
	defer logger.Close()

	if *isWorker {
		runWorker(paths, logger)
		return
	}
	runSupervisor(paths, logger, *openUI)
}

func runWorker(paths config.Paths, logger *logging.Logger) {
	controlToken := os.Getenv("MAGEN_CONTROL_TOKEN")
	if controlToken == "" {
		controlToken, _ = config.EnsureControlToken(paths.ControlToken)
	}
	worker, err := proxy.NewWorker(paths, logger, controlToken)
	if err != nil {
		logger.Critical("worker", "init_failed", err.Error())
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := worker.Start(ctx); err != nil {
		logger.Critical("worker", "fatal", err.Error())
		os.Exit(1)
	}
}

func runSupervisor(paths config.Paths, logger *logging.Logger, openUI bool) {
	store, err := config.LoadStore(paths.ConfigPath)
	if err != nil {
		logger.Critical("supervisor", "config_load_failed", err.Error())
		fatalNotify("מגן — שגיאת הגדרות", fmt.Sprintf("שגיאה בטעינת config.json:\n%v\n\nלוג: %s", err, paths.LogFile))
		os.Exit(1)
	}
	cfg := store.Get()

	// Single-instance check: if an agent is already responding on UI port, just open browser and exit cleanly.
	uiURL := fmt.Sprintf("http://127.0.0.1:%d/", cfg.UIPort)
	if isAgentAlive(cfg.UIPort) {
		logger.Info("supervisor", "already_running", fmt.Sprintf("existing instance healthy at %s", uiURL))
		if openUI {
			_ = platform.OpenBrowser(uiURL)
		}
		return
	}

	controlToken, err := config.EnsureControlToken(paths.ControlToken)
	if err != nil {
		logger.Critical("supervisor", "control_token_failed", err.Error())
		fatalNotify("מגן — שגיאת הפעלה", fmt.Sprintf("שגיאה ביצירת אסימון בקרה:\n%v", err))
		os.Exit(1)
	}

	proxyMgr := platform.NewProxyManager()
	authMgr := auth.NewManager(store)
	sup := supervisor.New(paths, store, logger, proxyMgr, controlToken)
	uiSrv := ui.NewServer(paths, store, authMgr, sup, logger, controlToken)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	go func() {
		if err := uiSrv.Start(ctx); err != nil {
			logger.Critical("ui", "fatal", err.Error())
			fatalNotify("מגן — שגיאת ממשק מקומי", fmt.Sprintf("לא ניתן להאזין על פורט %d:\n%v\n\nלוג: %s", cfg.UIPort, err, paths.LogFile))
			cancel()
		}
	}()

	if openUI {
		go func() {
			time.Sleep(600 * time.Millisecond)
			_ = platform.OpenBrowser(uiURL)
		}()
	}

	// Ensure clean proxy restoration even on panic.
	defer func() {
		if r := recover(); r != nil {
			logger.Critical("supervisor", "panic", fmt.Sprintf("%v", r))
			proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
			_, _ = proxyMgr.Restore(proxyAddr, paths.ProxyBackupPath)
			fatalNotify("מגן — קריסה בלתי צפויה", fmt.Sprintf("פרוקסי המערכת שוחזר.\nפרטים: %v\nלוג: %s", r, paths.LogFile))
		}
	}()

	sup.Run(ctx)
	cancel()
}

func isAgentAlive(uiPort int) bool {
	client := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/api/health", uiPort))
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusServiceUnavailable
}

func fatalNotify(title, msg string) {
	platform.ShowNotification(title, msg, "critical")
	// Give the async MessageBox goroutine a moment only if running in GUI mode.
	time.Sleep(200 * time.Millisecond)
}
