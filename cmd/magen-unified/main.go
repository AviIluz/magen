package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"magen-v1-core/internal/auth"
	"magen-v1-core/internal/config"
	"magen-v1-core/internal/desktop"
	"magen-v1-core/internal/installer"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/platform"
	"magen-v1-core/internal/proxy"
	"magen-v1-core/internal/supervisor"
	"magen-v1-core/internal/ui"
	"magen-v1-core/internal/version"
)

func main() {
	isAgent := flag.Bool("agent", false, "run silent background supervisor + local web UI")
	isWorker := flag.Bool("worker", false, "run filtering proxy worker child process")
	isDesktop := flag.Bool("desktop", false, "open NetSpark-style native Windows desktop window")
	isUninstall := flag.Bool("uninstall", false, "run clean native uninstaller")
	isFinishInstall := flag.Bool("finish-install", false, "complete setup (clean leftovers, register Windows app, autostart, launch & verify)")
	noLaunch := flag.Bool("no-launch", false, "skip launching Magen after --finish-install")
	silent := flag.Bool("silent", false, "suppress confirmation dialogs")
	purge := flag.Bool("purge", false, "delete config and logs on uninstall")
	openWeb := flag.Bool("web", false, "open local web UI in browser")
	homeDir := flag.String("home", "", "override Magen data directory")
	installDir := flag.String("install-dir", "", "override install directory")
	flag.Parse()

	paths := config.ResolvePaths(*homeDir)

	if *isFinishInstall {
		runFinishInstall(paths, *installDir, *silent, *noLaunch)
		return
	}
	if *isUninstall {
		runUninstall(paths, *installDir, *silent, *purge)
		return
	}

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
	if *isAgent {
		runAgent(paths, logger)
		return
	}
	if *openWeb {
		store, err := config.LoadStore(paths.ConfigPath)
		if err != nil {
			fatalNotify("מגן — שגיאה", err.Error())
			os.Exit(1)
		}
		cfg := store.Get()
		ensureAgentRunning(paths, cfg.UIPort)
		_ = platform.OpenBrowser(fmt.Sprintf("http://127.0.0.1:%d/", cfg.UIPort))
		return
	}

	// Default / --desktop: ensure background agent is alive, then open native NetSpark-style window!
	_ = *isDesktop
	store, err := config.LoadStore(paths.ConfigPath)
	if err != nil {
		fatalNotify("מגן — שגיאת הגדרות", err.Error())
		os.Exit(1)
	}
	cfg := store.Get()
	ensureAgentRunning(paths, cfg.UIPort)

	if err := desktop.Run(cfg.UIPort); err != nil {
		// Non-Windows fallback message
		fmt.Fprintf(os.Stderr, "desktop error: %v\n", err)
		os.Exit(1)
	}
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

func runAgent(paths config.Paths, logger *logging.Logger) {
	// Real Windows named Mutex stops duplicate spawns & restart loops!
	release, alreadyRunning := platform.AcquireSingleInstance("MagenV1CoreAgent")
	if alreadyRunning {
		logger.Info("supervisor", "already_running_mutex", "single-instance mutex already held; exiting cleanly")
		return
	}
	defer release()

	store, err := config.LoadStore(paths.ConfigPath)
	if err != nil {
		logger.Critical("supervisor", "config_load_failed", err.Error())
		fatalNotify("מגן — שגיאת הגדרות", fmt.Sprintf("שגיאה בטעינת ההגדרות:\n%v\n\nלוג: %s", err, paths.LogFile))
		os.Exit(1)
	}
	cfg := store.Get()

	if isAgentAlive(cfg.UIPort) {
		logger.Info("supervisor", "already_running_http", fmt.Sprintf("existing instance alive at 127.0.0.1:%d", cfg.UIPort))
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

	defer func() {
		if r := recover(); r != nil {
			logger.Critical("supervisor", "panic", fmt.Sprintf("%v", r))
			proxyAddr := fmt.Sprintf("127.0.0.1:%d", cfg.ProxyPort)
			_, _ = proxyMgr.Restore(proxyAddr, paths.ProxyBackupPath)
			fatalNotify("מגן — תקלה בלתי צפויה", fmt.Sprintf("פרוקסי המערכת שוחזר.\nלוג: %s", paths.LogFile))
		}
	}()

	sup.Run(ctx)
	cancel()
}

func runUninstall(paths config.Paths, installDir string, silent, purge bool) {
	if installDir == "" {
		if exe, err := os.Executable(); err == nil {
			installDir = filepath.Dir(exe)
		} else {
			installDir = installer.DefaultInstallDir()
		}
	}
	if !silent {
		if !installer.AskYesNo("הסרת מגן", "האם להסיר את מגן מהמחשב?\n\nהפעולה תעצור את המנוע, תשחזר את הגלישה הרגילה, תסיר תעודת אבטחה מקומית אם הותקנה, ותמחק את התוכנה.") {
			return
		}
	}

	_ = paths.EnsureDirs()
	logPath := filepath.Join(paths.LogsDir, "setup.log")
	logger, err := logging.New(logPath, version.DefaultLogMaxBytes, version.DefaultLogMaxBackups, false)
	if err == nil {
		defer logger.Close()
	}

	purgeData := purge
	if !silent && !purgeData {
		purgeData = installer.AskYesNo("מחיקת הגדרות ולוגים", "האם למחוק גם את כל ההגדרות, הסיסמה, התעודה והלוגים המקומיים?\n\nבחר 'כן' להסרה מלאה ללא שאריות.")
	}

	caRemoved, uErr := installer.Uninstall(installer.UninstallOptions{
		InstallDir: installDir,
		DataDir:    paths.BaseDir,
		PurgeData:  purgeData,
		Silent:     silent,
	}, logger)
	if uErr != nil {
		if !silent {
			installer.ShowError("שגיאה בהסרת מגן", fmt.Sprintf("ההסרה נתקלה בשגיאה:\n%v\n\nלוג: %s", uErr, logPath))
		}
		os.Exit(1)
	}
	if !silent {
		caMsg := "לא נמצאה תעודת אבטחה מקומית להסרה."
		if caRemoved > 0 {
			caMsg = fmt.Sprintf("הוסרו %d תעודות אבטחה מקומיות.", caRemoved)
		}
		dataMsg := "ההגדרות והלוגים נשמרו."
		if purgeData {
			dataMsg = "גם כל הנתונים והלוגים נמחקו."
		}
		installer.ShowInfo("מגן הוסר בהצלחה", fmt.Sprintf("ההסרה הושלמה בצורה נקייה:\n\n• המנוע נעצר\n• פרוקסי המערכת כובה ושוחזר\n• %s\n• רישום האפליקציות, ההפעלה האוטומטית וקיצורי הדרך הוסרו\n\n%s", caMsg, dataMsg))
	}
}

func runFinishInstall(paths config.Paths, installDir string, silent, noLaunch bool) {
	if installDir == "" {
		installDir = installer.DefaultInstallDir()
	}
	if err := paths.EnsureDirs(); err != nil {
		fatalNotify("מגן — שגיאת התקנה", fmt.Sprintf("לא ניתן ליצור תיקיות נתונים:\n%v", err))
		os.Exit(1)
	}

	exe, err := os.Executable()
	if err != nil {
		fatalNotify("מגן — שגיאת התקנה", fmt.Sprintf("לא ניתן לאתר את קובץ מגן:\n%v", err))
		os.Exit(1)
	}
	payload, err := os.ReadFile(exe)
	if err != nil {
		fatalNotify("מגן — שגיאת התקנה", fmt.Sprintf("לא ניתן לקרוא את קובץ מגן:\n%v", err))
		os.Exit(1)
	}
	payloads := []installer.PayloadFile{{Name: "Magen.exe", Data: payload}}
	if sourceInfo, err := os.Stat(exe); err == nil {
		if installedInfo, statErr := os.Stat(filepath.Join(installDir, "Magen.exe")); statErr == nil &&
			os.SameFile(sourceInfo, installedInfo) {
			// A running Windows executable cannot be replaced in place. It is
			// already installed, so finish registration without rewriting it.
			payloads = nil
		}
	}

	logPath := filepath.Join(paths.LogsDir, "setup.log")
	logger, err := logging.New(logPath, version.DefaultLogMaxBytes, version.DefaultLogMaxBackups, false)
	if err != nil {
		fatalNotify("מגן — שגיאת התקנה", fmt.Sprintf("לא ניתן לפתוח קובץ לוג:\n%s\n%v", logPath, err))
		os.Exit(1)
	}
	defer logger.Close()

	if err := installer.InstallOrUpgrade(installer.InstallOptions{
		InstallDir: installDir,
		DataDir:    paths.BaseDir,
		Payloads:   payloads,
		Silent:     silent,
		NoLaunch:   noLaunch,
	}, logger); err != nil {
		logger.Critical("setup", "finish_install_failed", err.Error())
		fatalNotify("מגן — התקנת מגן נכשלה", fmt.Sprintf("ההתקנה לא הושלמה:\n%v\n\nלוג: %s", err, logPath))
		os.Exit(1)
	}
}

func ensureAgentRunning(paths config.Paths, uiPort int) {
	if isAgentAlive(uiPort) {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	cmd := exec.Command(exe, "--agent", "--home", paths.BaseDir)
	platform.ConfigureDetachedCmd(cmd)
	if err := cmd.Start(); err == nil && cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if isAgentAlive(uiPort) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func isAgentAlive(uiPort int) bool {
	client := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/api/health", uiPort))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusServiceUnavailable
}

func fatalNotify(title, msg string) {
	platform.ShowNotification(title, msg, "critical")
	time.Sleep(200 * time.Millisecond)
}
