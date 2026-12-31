package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"magen-v1-core/internal/config"
	"magen-v1-core/internal/installer"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/version"
)

func main() {
	silent := flag.Bool("silent", false, "uninstall without interactive confirmation dialogs")
	purge := flag.Bool("purge", false, "also delete settings and logs")
	installDir := flag.String("install-dir", "", "override install directory")
	dataDir := flag.String("home", "", "override data directory")
	flag.Parse()

	targetInstall := *installDir
	if targetInstall == "" {
		if exe, err := os.Executable(); err == nil {
			targetInstall = filepath.Dir(exe)
		} else {
			targetInstall = installer.DefaultInstallDir()
		}
	}

	if !*silent {
		if !installer.AskYesNo("הסרת מגן", "האם להסיר את מגן מהמחשב?\n\nהפעולה תעצור את המנוע, תשחזר את פרוקסי המערכת, תסיר תעודת CA מקומית אם הותקנה ותמחק את התוכנה.") {
			return
		}
	}

	paths := config.ResolvePaths(*dataDir)
	_ = paths.EnsureDirs()
	logPath := filepath.Join(paths.LogsDir, "setup.log")
	logger, err := logging.New(logPath, version.DefaultLogMaxBytes, version.DefaultLogMaxBackups, false)
	if err == nil {
		defer logger.Close()
	}

	purgeData := *purge
	if !*silent && !purgeData {
		purgeData = installer.AskYesNo("מחיקת הגדרות ולוגים", "האם למחוק גם את קובצי ההגדרות, הסיסמה והלוגים המקומיים?\n\nבחר 'לא' כדי לשמור אותם לגיבוי או להתקנה חוזרת.")
	}

	caRemoved, uErr := installer.Uninstall(installer.UninstallOptions{
		InstallDir: targetInstall,
		DataDir:    paths.BaseDir,
		PurgeData:  purgeData,
		Silent:     *silent,
	}, logger)

	if uErr != nil {
		if !*silent {
			installer.ShowError("שגיאה בהסרת מגן", fmt.Sprintf("ההסרה נתקלה בשגיאה:\n%v\n\nלוג: %s", uErr, logPath))
		}
		os.Exit(1)
	}

	if !*silent {
		caMsg := "לא נמצאה תעודת CA מקומית להסרה."
		if caRemoved > 0 {
			caMsg = fmt.Sprintf("הוסרו %d תעודות CA מקומיות של מגן.", caRemoved)
		}
		dataMsg := fmt.Sprintf("קובצי הגדרות ולוג נשמרו ב:\n%s", paths.BaseDir)
		if purgeData {
			dataMsg = "גם קובצי ההגדרות והלוגים נמחקו."
		}
		installer.ShowInfo("מגן הוסר בהצלחה", fmt.Sprintf("ההסרה הושלמה בצורה נקייה:\n\n• המנוע נעצר\n• פרוקסי המערכת שוחזר\n• %s\n• התוכנה הוסרה מרשימת האפליקציות וההפעלה האוטומטית\n\n%s", caMsg, dataMsg))
	}
}
