//go:build !windows

package installer

import (
	"os"
	"path/filepath"
)

func KillProcessesByName(names []string) (int, error) { return 0, nil }

func RegisterWindowsApp(installDir, displayVersion string, sizeKB uint32, installDate string) error {
	return nil
}

func UnregisterWindowsApp() error { return nil }

func RemoveMagenLocalCA() (int, []string) { return 0, nil }

func RemoveBrowserPoliciesHKCU() {}

func ScheduleSelfDeleteDir(installDir string) {
	_ = os.RemoveAll(installDir)
}

func ShowInfo(title, message string)  {}
func ShowError(title, message string) {}
func AskYesNo(title, message string) bool {
	return true
}

func DefaultInstallDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "share", "magen-programs")
}

func CreateStartMenuShortcut(installDir string) error { return nil }
func RemoveStartMenuShortcut()                        {}
