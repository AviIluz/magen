//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	runKey              = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValueName        = "MagenV1Core"

	internetOptionSettingsChanged      = 39
	internetOptionRefresh              = 37
	internetOptionProxySettingsChanged = 95

	createNewProcessGroup = 0x00000200
	detachedProcess       = 0x00000008
	createNoWindow        = 0x08000000

	mbIconWarning     = 0x00000030
	mbIconInformation = 0x00000040
	mbIconError       = 0x00000010
	mbOK              = 0x00000000
	mbSetForeground   = 0x00010000
	mbRTLReading      = 0x00100000
	mbRight           = 0x00080000

	errorAlreadyExists = 183
	certNameSimpleType = 4
)

var (
	wininet                  = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW   = wininet.NewProc("InternetSetOptionW")
	user32                   = syscall.NewLazyDLL("user32.dll")
	procMessageBoxW          = user32.NewProc("MessageBoxW")
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess          = kernel32.NewProc("OpenProcess")
	procGetExitCodeProcess   = kernel32.NewProc("GetExitCodeProcess")
	procCloseHandle          = kernel32.NewProc("CloseHandle")
	procCreateMutexW         = kernel32.NewProc("CreateMutexW")
	crypt32                  = syscall.NewLazyDLL("crypt32.dll")
	procCertOpenSystemStoreW = crypt32.NewProc("CertOpenSystemStoreW")
	procCertEnumCerts        = crypt32.NewProc("CertEnumCertificatesInStore")
	procCertGetNameStringW   = crypt32.NewProc("CertGetNameStringW")
	procCertCloseStore       = crypt32.NewProc("CertCloseStore")
)

const (
	processQueryLimitedInformation = 0x1000
	stillActive                    = 259
)

type windowsProxyManager struct{}

// NewProxyManager returns the native Windows HKCU WinINet proxy manager.
func NewProxyManager() ProxyManager {
	return &windowsProxyManager{}
}

func notifyProxyChanged() {
	_, _, _ = procInternetSetOptionW.Call(0, uintptr(internetOptionProxySettingsChanged), 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, uintptr(internetOptionSettingsChanged), 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, uintptr(internetOptionRefresh), 0, 0)
}

func readCurrentWinProxy() (ProxySnapshot, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return ProxySnapshot{}, fmt.Errorf("open Internet Settings: %w", err)
	}
	defer k.Close()

	var snap ProxySnapshot
	if val, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		snap.ProxyEnable = uint32(val)
	}
	if val, _, err := k.GetStringValue("ProxyServer"); err == nil {
		snap.ProxyServer = val
	}
	if val, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		snap.ProxyOverride = val
	}
	if val, _, err := k.GetStringValue("AutoConfigURL"); err == nil {
		snap.AutoConfigURL = val
	}
	if val, _, err := k.GetIntegerValue("AutoDetect"); err == nil {
		snap.AutoDetect = uint32(val)
		snap.HasAutoDetect = true
	}
	return snap, nil
}

func isMagenLikeProxy(server, expectedAddr string) bool {
	if PointsToAddr(server, expectedAddr) {
		return true
	}
	s := strings.ToLower(strings.TrimSpace(server))
	return strings.Contains(s, "127.0.0.1:17890") ||
		strings.Contains(s, "localhost:17890")
}

// Apply writes HKCU WinINET proxy settings, disables conflicting AutoConfigURL,
// broadcasts WinINET refresh, and STRICTLY reads back the registry to verify enforcement!
func (w *windowsProxyManager) Apply(proxyAddr string, backupPath string) error {
	current, err := readCurrentWinProxy()
	if err != nil {
		return err
	}
	existing, err := LoadSnapshot(backupPath)
	if err != nil || !existing.SavedByMagen {
		if !isMagenLikeProxy(current.ProxyServer, proxyAddr) {
			current.SavedByMagen = true
			current.AppliedAddr = proxyAddr
			if err := SaveSnapshot(backupPath, current); err != nil {
				return fmt.Errorf("save proxy backup: %w", err)
			}
		} else {
			snap := ProxySnapshot{ProxyEnable: 0, SavedByMagen: true, AppliedAddr: proxyAddr}
			_ = SaveSnapshot(backupPath, snap)
		}
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open Internet Settings for write: %w", err)
	}
	defer k.Close()

	// Disable conflicting PAC AutoConfigURL if set (original is saved in backup!).
	if err := k.DeleteValue("AutoConfigURL"); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("disable AutoConfigURL: %w", err)
	}
	if err := k.SetDWordValue("AutoDetect", 0); err != nil {
		return fmt.Errorf("disable AutoDetect: %w", err)
	}
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return fmt.Errorf("set ProxyEnable: %w", err)
	}
	if err := k.SetStringValue("ProxyServer", proxyAddr); err != nil {
		return fmt.Errorf("set ProxyServer: %w", err)
	}
	override := "localhost;127.0.0.1;::1;<local>"
	if err := k.SetStringValue("ProxyOverride", override); err != nil {
		return fmt.Errorf("set ProxyOverride: %w", err)
	}
	notifyProxyChanged()

	// STRICT READBACK VERIFICATION: never pretend proxy is active if registry didn't stick!
	verified, rErr := readCurrentWinProxy()
	if rErr != nil {
		return fmt.Errorf("verify proxy readback failed: %w", rErr)
	}
	if verified.ProxyEnable != 1 || !PointsToAddr(verified.ProxyServer, proxyAddr) {
		return fmt.Errorf("WinINET readback mismatch: ProxyEnable=%d ProxyServer=%q (expected %q)",
			verified.ProxyEnable, verified.ProxyServer, proxyAddr)
	}
	if verified.ProxyOverride != "localhost;127.0.0.1;::1;<local>" {
		return fmt.Errorf("WinINET ProxyOverride readback mismatch: %q", verified.ProxyOverride)
	}
	if verified.AutoConfigURL != "" {
		return fmt.Errorf("AutoConfigURL still active (%q) and may bypass Magen proxy", verified.AutoConfigURL)
	}
	if verified.AutoDetect != 0 {
		return fmt.Errorf("AutoDetect remains enabled (%d) and may bypass Magen proxy", verified.AutoDetect)
	}
	return nil
}

func (w *windowsProxyManager) Restore(proxyAddr string, backupPath string) (string, error) {
	current, curErr := readCurrentWinProxy()
	snap, snapErr := LoadSnapshot(backupPath)

	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return "", fmt.Errorf("open Internet Settings for restore: %w", err)
	}
	defer k.Close()

	if snapErr == nil && snap.SavedByMagen && !isMagenLikeProxy(snap.ProxyServer, proxyAddr) {
		if err := k.SetDWordValue("ProxyEnable", snap.ProxyEnable); err != nil {
			return "", fmt.Errorf("restore ProxyEnable: %w", err)
		}
		if snap.ProxyServer != "" {
			if err := k.SetStringValue("ProxyServer", snap.ProxyServer); err != nil {
				return "", fmt.Errorf("restore ProxyServer: %w", err)
			}
		} else if err := k.DeleteValue("ProxyServer"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return "", fmt.Errorf("remove Magen ProxyServer: %w", err)
		}
		if snap.ProxyOverride != "" {
			if err := k.SetStringValue("ProxyOverride", snap.ProxyOverride); err != nil {
				return "", fmt.Errorf("restore ProxyOverride: %w", err)
			}
		} else if err := k.DeleteValue("ProxyOverride"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return "", fmt.Errorf("remove Magen ProxyOverride: %w", err)
		}
		if snap.AutoConfigURL != "" {
			if err := k.SetStringValue("AutoConfigURL", snap.AutoConfigURL); err != nil {
				return "", fmt.Errorf("restore AutoConfigURL: %w", err)
			}
		} else if err := k.DeleteValue("AutoConfigURL"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return "", fmt.Errorf("remove Magen AutoConfigURL: %w", err)
		}
		if snap.HasAutoDetect {
			if err := k.SetDWordValue("AutoDetect", snap.AutoDetect); err != nil {
				return "", fmt.Errorf("restore AutoDetect: %w", err)
			}
		} else if err := k.DeleteValue("AutoDetect"); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return "", fmt.Errorf("remove Magen AutoDetect: %w", err)
		}
		notifyProxyChanged()
		verified, err := readCurrentWinProxy()
		if err != nil {
			return "", fmt.Errorf("verify restored proxy settings: %w", err)
		}
		if verified.ProxyEnable != snap.ProxyEnable || verified.ProxyServer != snap.ProxyServer ||
			verified.ProxyOverride != snap.ProxyOverride || verified.AutoConfigURL != snap.AutoConfigURL ||
			snap.HasAutoDetect && verified.AutoDetect != snap.AutoDetect {
			return "", fmt.Errorf("restored proxy settings did not match saved state")
		}
		if err := os.Remove(backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("remove proxy backup: %w", err)
		}
		return fmt.Sprintf("restored original proxy (ProxyEnable=%d, ProxyServer=%q)", snap.ProxyEnable, snap.ProxyServer), nil
	}

	// Safe fallback: ALWAYS clear stale Magen proxy even if backup is missing or corrupt!
	if curErr == nil && isMagenLikeProxy(current.ProxyServer, proxyAddr) {
		if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
			return "", fmt.Errorf("disable stale Magen proxy: %w", err)
		}
		for _, name := range []string{"ProxyServer", "ProxyOverride", "AutoConfigURL"} {
			if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
				return "", fmt.Errorf("remove stale proxy value %s: %w", name, err)
			}
		}
		notifyProxyChanged()
		if err := os.Remove(backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("remove proxy backup: %w", err)
		}
		return "cleared stale Magen proxy (ProxyEnable=0)", nil
	}

	if snapErr == nil {
		_ = os.Remove(backupPath)
	}
	return "no Magen proxy active; left current system proxy unchanged", nil
}

func (w *windowsProxyManager) Status(expectedAddr string) (bool, string, error) {
	cur, err := readCurrentWinProxy()
	if err != nil {
		return false, "", err
	}
	enabled := cur.ProxyEnable == 1 && PointsToAddr(cur.ProxyServer, expectedAddr) &&
		cur.ProxyOverride == "localhost;127.0.0.1;::1;<local>" &&
		cur.AutoConfigURL == "" && (!cur.HasAutoDetect || cur.AutoDetect == 0)
	return enabled, cur.ProxyServer, nil
}

// ConfigureWorkerCmd hides any console window for child worker processes on Windows.
func ConfigureWorkerCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
}

// ConfigureDetachedCmd starts a background daemon completely detached with no flashing console window.
func ConfigureDetachedCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNewProcessGroup | detachedProcess | createNoWindow,
	}
}

// ShowNotification displays a visible non-blocking RTL Hebrew Windows notification dialog.
func ShowNotification(title, message, severity string) {
	go func() {
		flags := uintptr(mbOK | mbSetForeground | mbRTLReading | mbRight)
		switch severity {
		case "error", "critical":
			flags |= mbIconError
		case "warn":
			flags |= mbIconWarning
		default:
			flags |= mbIconInformation
		}
		tPtr, _ := syscall.UTF16PtrFromString(title)
		mPtr, _ := syscall.UTF16PtrFromString(message)
		_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), flags)
	}()
}

// OpenBrowser opens url in the user's default Windows browser with zero flashing console.
func OpenBrowser(url string) error {
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	ConfigureWorkerCmd(cmd)
	return cmd.Start()
}

// InstallAutostart writes HKCU\...\Run\MagenV1Core so Magen starts silently on logon.
func InstallAutostart(exePath string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	// Always pass --agent so startup is completely silent (no popup window on boot!).
	return k.SetStringValue(runValueName, fmt.Sprintf(`"%s" --agent`, exePath))
}

// RemoveAutostart removes current and any known legacy HKCU Run entries cleanly.
func RemoveAutostart() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	for _, val := range []string{runValueName, "Magen", "MagenFilter", "MagenLocal", "MagenAgent"} {
		_ = k.DeleteValue(val)
	}
	return nil
}

// ApplyBrowserDoHPoliciesHKCU disables built-in DoH bypass and selects the system proxy
// in Chromium browsers and Firefox using Win32 registry calls.
func ApplyBrowserDoHPoliciesHKCU() error {
	keys := []string{
		`SOFTWARE\Policies\Google\Chrome`,
		`SOFTWARE\Policies\Microsoft\Edge`,
		`SOFTWARE\Policies\BraveSoftware\Brave`,
	}
	for _, path := range keys {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
		if err != nil {
			return fmt.Errorf("create browser policy %s: %w", path, err)
		}
		if err := k.SetStringValue("DnsOverHttpsMode", "off"); err != nil {
			_ = k.Close()
			return fmt.Errorf("set DoH policy %s: %w", path, err)
		}
		if err := k.SetStringValue("ProxyMode", "system"); err != nil {
			_ = k.Close()
			return fmt.Errorf("set proxy policy %s: %w", path, err)
		}
		k.Close()
	}
	for _, path := range []string{
		`SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`,
		`SOFTWARE\Policies\Mozilla\Firefox\Proxy`,
	} {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
		if err != nil {
			return fmt.Errorf("create Firefox policy %s: %w", path, err)
		}
		switch filepath.Base(path) {
		case "DNSOverHTTPS":
			if err := k.SetDWordValue("Enabled", 0); err != nil {
				_ = k.Close()
				return fmt.Errorf("disable Firefox DoH: %w", err)
			}
			if err := k.SetDWordValue("Locked", 1); err != nil {
				_ = k.Close()
				return fmt.Errorf("lock Firefox DoH policy: %w", err)
			}
		case "Proxy":
			if err := k.SetStringValue("Mode", "system"); err != nil {
				_ = k.Close()
				return fmt.Errorf("set Firefox system proxy policy: %w", err)
			}
		}
		k.Close()
	}
	return nil
}

// RemoveBrowserDoHPoliciesHKCU cleanly removes Magen's per-user browser policies on uninstall.
func RemoveBrowserDoHPoliciesHKCU() {
	keys := []string{
		`SOFTWARE\Policies\Google\Chrome`,
		`SOFTWARE\Policies\Microsoft\Edge`,
		`SOFTWARE\Policies\BraveSoftware\Brave`,
		`SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`,
		`SOFTWARE\Policies\Mozilla\Firefox\Proxy`,
	}
	for _, path := range keys {
		k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.SET_VALUE)
		if err != nil {
			continue
		}
		for _, name := range []string{"DnsOverHttpsMode", "ProxyMode", "Enabled", "Locked", "Mode"} {
			_ = k.DeleteValue(name)
		}
		k.Close()
	}
}

// AcquireSingleInstance acquires a named Windows mutex to guarantee zero duplicate agents.
// Returns (releaseFn, alreadyRunning).
func AcquireSingleInstance(name string) (func(), bool) {
	ptr, err := syscall.UTF16PtrFromString(`Local\` + name)
	if err != nil {
		return func() {}, false
	}
	h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(ptr)))
	if h == 0 {
		return func() {}, false
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == errorAlreadyExists {
		_ = syscall.CloseHandle(syscall.Handle(h))
		return func() {}, true
	}
	return func() { _ = syscall.CloseHandle(syscall.Handle(h)) }, false
}

// IsAutostartInstalled reports whether HKCU Run contains MagenV1Core.
func IsAutostartInstalled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKey, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetStringValue(runValueName)
	return err == nil
}

// IsProcessRunning checks whether a Windows PID is still active.
func IsProcessRunning(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return false
	}
	defer procCloseHandle.Call(h)
	var code uint32
	r, _, _ := procGetExitCodeProcess.Call(h, uintptr(unsafe.Pointer(&code)))
	return r != 0 && code == stillActive
}

// CheckLocalCA inspects the Windows Trusted Root Certification Authorities store
// for any installed Magen local CA certificate.
func CheckLocalCA() CAStatus {
	rootName, err := syscall.UTF16PtrFromString("ROOT")
	if err != nil {
		return CAStatus{Installed: false, Detail: "שגיאה בבדיקת חנות התעודות"}
	}
	store, _, _ := procCertOpenSystemStoreW.Call(0, uintptr(unsafe.Pointer(rootName)))
	if store == 0 {
		return CAStatus{Installed: false, Detail: "לא ניתן לפתוח את חנות התעודות ROOT"}
	}
	defer procCertCloseStore.Call(store, 0)

	var prev uintptr
	var buf [256]uint16
	for {
		cert, _, _ := procCertEnumCerts.Call(store, prev)
		if cert == 0 {
			break
		}
		prev = cert
		n, _, _ := procCertGetNameStringW.Call(
			cert,
			uintptr(certNameSimpleType),
			0,
			0,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
		)
		if n > 1 {
			name := strings.ToLower(syscall.UTF16ToString(buf[:n-1]))
			if strings.Contains(name, "magen") {
				return CAStatus{
					Installed: true,
					Detail:    fmt.Sprintf("תעודת CA מקומית מותקנת (%s)", syscall.UTF16ToString(buf[:n-1])),
				}
			}
		}
	}
	return CAStatus{
		Installed: false,
		Detail:    "חסרה (חסימת אתרים פועלת גם בלעדיה; לסינון תמונות/וידאו בתוך HTTPS התקן את התעודה)",
	}
}

// SafeSearchHostsActive checks whether Windows hosts file enforces SafeSearch VIPs.
func SafeSearchHostsActive() bool {
	winDir := os.Getenv("SystemRoot")
	if winDir == "" {
		winDir = `C:\Windows`
	}
	hostsPath := filepath.Join(winDir, "System32", "drivers", "etc", "hosts")
	return CheckSafeSearchHosts(hostsPath)
}

// BrowserDoHHardened checks whether Chrome or Edge enterprise policy disables built-in DoH bypass.
func BrowserDoHHardened() bool {
	keys := []struct {
		root registry.Key
		path string
	}{
		{registry.LOCAL_MACHINE, `SOFTWARE\Policies\Google\Chrome`},
		{registry.CURRENT_USER, `SOFTWARE\Policies\Google\Chrome`},
		{registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Edge`},
		{registry.CURRENT_USER, `SOFTWARE\Policies\Microsoft\Edge`},
		{registry.LOCAL_MACHINE, `SOFTWARE\Policies\BraveSoftware\Brave`},
		{registry.CURRENT_USER, `SOFTWARE\Policies\BraveSoftware\Brave`},
	}
	hardened := map[string]bool{
		"chrome": false,
		"edge":   false,
		"brave":  false,
	}
	for _, entry := range keys {
		k, err := registry.OpenKey(entry.root, entry.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		doh, _, dohErr := k.GetStringValue("DnsOverHttpsMode")
		proxyMode, _, proxyErr := k.GetStringValue("ProxyMode")
		k.Close()
		if dohErr == nil && strings.EqualFold(doh, "off") && proxyErr == nil && strings.EqualFold(proxyMode, "system") {
			switch {
			case strings.Contains(entry.path, `\Google\Chrome`):
				hardened["chrome"] = true
			case strings.Contains(entry.path, `\Microsoft\Edge`):
				hardened["edge"] = true
			case strings.Contains(entry.path, `\BraveSoftware\Brave`):
				hardened["brave"] = true
			}
		}
	}
	firefoxHardened := false
	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		doh, dohErr := registry.OpenKey(root, `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`, registry.QUERY_VALUE)
		proxyMode, proxyErr := registry.OpenKey(root, `SOFTWARE\Policies\Mozilla\Firefox\Proxy`, registry.QUERY_VALUE)
		if dohErr != nil || proxyErr != nil {
			if doh != 0 {
				_ = doh.Close()
			}
			if proxyMode != 0 {
				_ = proxyMode.Close()
			}
			continue
		}
		enabled, _, enabledErr := doh.GetIntegerValue("Enabled")
		mode, _, modeErr := proxyMode.GetStringValue("Mode")
		_ = doh.Close()
		_ = proxyMode.Close()
		if enabledErr == nil && enabled == 0 && modeErr == nil && strings.EqualFold(mode, "system") {
			firefoxHardened = true
		}
	}
	return hardened["chrome"] && hardened["edge"] && hardened["brave"] && firefoxHardened
}
