//go:build embedpayload

package main

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"magen-v1-core/internal/config"
	"magen-v1-core/internal/installer"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/version"
)

//go:embed payload/Magen.exe.gz
var magenExeGZ []byte

func main() {
	silent := flag.Bool("silent", false, "install/upgrade silently without dialogs")
	noLaunch := flag.Bool("no-launch", false, "do not launch Magen after install")
	installDir := flag.String("install-dir", "", "override install directory")
	dataDir := flag.String("home", "", "override data directory")
	flag.Parse()

	targetInstall := *installDir
	if targetInstall == "" {
		targetInstall = installer.DefaultInstallDir()
	}

	paths := config.ResolvePaths(*dataDir)
	if err := paths.EnsureDirs(); err != nil {
		if !*silent {
			installer.ShowError("שגיאה בהתקנת מגן", fmt.Sprintf("לא ניתן ליצור תיקיית נתונים:\n%v", err))
		}
		os.Exit(1)
	}

	logPath := filepath.Join(paths.LogsDir, "setup.log")
	logger, err := logging.New(logPath, version.DefaultLogMaxBytes, version.DefaultLogMaxBackups, false)
	if err != nil {
		if !*silent {
			installer.ShowError("שגיאה בהתקנת מגן", fmt.Sprintf("לא ניתן לפתוח קובץ לוג:\n%s\n%v", logPath, err))
		}
		os.Exit(1)
	}
	defer logger.Close()

	// Decompress unified Magen.exe from embedded gzip payload (keeps Magen-Setup.exe compact, zero UPX!).
	gzr, err := gzip.NewReader(bytes.NewReader(magenExeGZ))
	if err != nil {
		logger.Critical("setup", "payload_corrupt", err.Error())
		if !*silent {
			installer.ShowError("קובץ ההתקנה פגום", fmt.Sprintf("לא ניתן לפרוס את הקובץ:\n%v", err))
		}
		os.Exit(1)
	}
	rawExe, err := io.ReadAll(gzr)
	_ = gzr.Close()
	if err != nil {
		logger.Critical("setup", "payload_decompress_failed", err.Error())
		if !*silent {
			installer.ShowError("קובץ ההתקנה פגום", fmt.Sprintf("שגיאה בפריסת התוכנה:\n%v", err))
		}
		os.Exit(1)
	}

	payloads := []installer.PayloadFile{
		{Name: "Magen.exe", Data: rawExe},
	}

	if err := installer.InstallOrUpgrade(installer.InstallOptions{
		InstallDir: targetInstall,
		DataDir:    paths.BaseDir,
		Payloads:   payloads,
		Silent:     *silent,
		NoLaunch:   *noLaunch,
	}, logger); err != nil {
		logger.Critical("setup", "failed", err.Error())
		if !*silent {
			installer.ShowError("התקנת מגן נכשלה", fmt.Sprintf("ההתקנה לא הושלמה:\n%v\n\nלוג לבדיקה:\n%s", err, logPath))
		}
		os.Exit(1)
	}

	if !*silent {
		msg := fmt.Sprintf("מגן הותקן בהצלחה, פועל כעת ופתח את חלון השליטה.\n\n• ממשק ווב מקומי: http://127.0.0.1:17891/\n• הפעלה אוטומטית בכניסה לווינדוס: מופעלת\n• הסרה רגילה: הגדרות Windows ← אפליקציות ← מגן\n• קובץ לוג: %s\n\nהערה: קובץ ההתקנה אינו חתום דיגיטלית. Windows Smart App Control או הגנת הארגון עשויים לחסום אותו.", paths.LogFile)
		installer.ShowInfo("מגן הותקן בהצלחה", msg)
	}
}
