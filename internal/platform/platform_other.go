//go:build !windows

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
)

var sharedStubProxy stubProxyState

type stubProxyState struct {
	mu      sync.Mutex
	enabled bool
	server  string
}

type stubProxyManager struct{}

// NewProxyManager returns a safe shared-state stub for non-Windows development and automated testing.
func NewProxyManager() ProxyManager {
	return &stubProxyManager{}
}

func (s *stubProxyManager) Apply(proxyAddr string, backupPath string) error {
	sharedStubProxy.mu.Lock()
	defer sharedStubProxy.mu.Unlock()
	if _, err := LoadSnapshot(backupPath); err != nil {
		snap := ProxySnapshot{
			ProxyEnable:  0,
			ProxyServer:  sharedStubProxy.server,
			SavedByMagen: true,
			AppliedAddr:  proxyAddr,
		}
		if sharedStubProxy.enabled {
			snap.ProxyEnable = 1
		}
		_ = SaveSnapshot(backupPath, snap)
	}
	sharedStubProxy.enabled = true
	sharedStubProxy.server = proxyAddr
	return nil
}

func (s *stubProxyManager) Restore(proxyAddr string, backupPath string) (string, error) {
	sharedStubProxy.mu.Lock()
	defer sharedStubProxy.mu.Unlock()
	snap, err := LoadSnapshot(backupPath)
	if err == nil && snap.SavedByMagen && !PointsToAddr(snap.ProxyServer, proxyAddr) {
		sharedStubProxy.enabled = snap.ProxyEnable == 1
		sharedStubProxy.server = snap.ProxyServer
		_ = os.Remove(backupPath)
		return fmt.Sprintf("restored original proxy (ProxyEnable=%d, ProxyServer=%q)", snap.ProxyEnable, snap.ProxyServer), nil
	}
	if PointsToAddr(sharedStubProxy.server, proxyAddr) {
		sharedStubProxy.enabled = false
		sharedStubProxy.server = ""
		_ = os.Remove(backupPath)
		return "no backup found; cleared stale Magen proxy", nil
	}
	return "no Magen proxy active", nil
}

func (s *stubProxyManager) Status(expectedAddr string) (bool, string, error) {
	sharedStubProxy.mu.Lock()
	defer sharedStubProxy.mu.Unlock()
	return sharedStubProxy.enabled && PointsToAddr(sharedStubProxy.server, expectedAddr), sharedStubProxy.server, nil
}

func ConfigureWorkerCmd(cmd *exec.Cmd) {
	// No Windows console flags needed on Unix.
}

func ConfigureDetachedCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func ShowNotification(title, message, severity string) {
	// No-op on headless test environments; caller always logs notification.
}

func OpenBrowser(url string) error {
	return nil
}

func InstallAutostart(exePath string) error { return nil }
func RemoveAutostart() error                { return nil }
func IsAutostartInstalled() bool            { return false }

func IsProcessRunning(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

// CheckLocalCA returns honest non-Windows status.
func CheckLocalCA() CAStatus {
	return CAStatus{
		Installed: false,
		Detail:    "תעודת CA מקומית אינה מותקנת ב-v1-core (חסימת דומיינים פעילה ללא שגיאות SSL).",
	}
}

// SafeSearchHostsActive checks standard Unix hosts path during dev/tests.
func SafeSearchHostsActive() bool {
	return CheckSafeSearchHosts("/etc/hosts")
}

// BrowserDoHHardened returns false on non-Windows environments.
func BrowserDoHHardened() bool {
	return false
}

func ApplyBrowserDoHPoliciesHKCU() error { return nil }
func RemoveBrowserDoHPoliciesHKCU()      {}
func AcquireSingleInstance(name string) (func(), bool) {
	return func() {}, false
}
