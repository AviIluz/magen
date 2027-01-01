//go:build windows

package installer

import (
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
	uninstallKeyPath   = `Software\Microsoft\Windows\CurrentVersion\Uninstall\MagenV1Core`
	th32csSnapProcess  = 0x00000002
	processTerminate   = 0x0001
	invalidHandleValue = ^uintptr(0)
	maxPath            = 260

	createNoWindow = 0x08000000
	detachedProc   = 0x00000008

	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	mbIconInformation = 0x00000040
	mbIconWarning     = 0x00000030
	mbIconError       = 0x00000010
	mbSetForeground   = 0x00010000
	mbRTLReading      = 0x00100000
	mbRight           = 0x00080000
	idYes             = 6

	certNameSimpleDisplayType = 4
)

type processEntry32W struct {
	dwSize              uint32
	cntUsage            uint32
	th32ProcessID       uint32
	th32DefaultHeapID   uintptr
	th32ModuleID        uint32
	cntThreads          uint32
	th32ParentProcessID uint32
	pcPriClassBase      int32
	dwFlags             uint32
	szExeFile           [maxPath]uint16
}

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procCreateToolhelp32Snap = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW      = kernel32.NewProc("Process32FirstW")
	procProcess32NextW       = kernel32.NewProc("Process32NextW")
	procOpenProcess          = kernel32.NewProc("OpenProcess")
	procTerminateProcess     = kernel32.NewProc("TerminateProcess")
	procCloseHandle          = kernel32.NewProc("CloseHandle")

	user32          = syscall.NewLazyDLL("user32.dll")
	procMessageBoxW = user32.NewProc("MessageBoxW")

	crypt32                     = syscall.NewLazyDLL("crypt32.dll")
	procCertOpenSystemStoreW    = crypt32.NewProc("CertOpenSystemStoreW")
	procCertEnumCertsInStore    = crypt32.NewProc("CertEnumCertificatesInStore")
	procCertGetNameStringW      = crypt32.NewProc("CertGetNameStringW")
	procCertDuplicateCertCtx    = crypt32.NewProc("CertDuplicateCertificateContext")
	procCertDeleteCertFromStore = crypt32.NewProc("CertDeleteCertificateFromStore")
	procCertCloseStore          = crypt32.NewProc("CertCloseStore")
)

// KillProcessesByName terminates all running processes matching names (case-insensitive),
// excluding the current PID. Uses pure Win32 Toolhelp snapshot (no console flashing).
func KillProcessesByName(names []string) (int, error) {
	want := make(map[string]struct{}, len(names))
	for _, n := range names {
		want[strings.ToLower(n)] = struct{}{}
	}
	selfPID := uint32(os.Getpid())

	snap, _, err := procCreateToolhelp32Snap.Call(th32csSnapProcess, 0)
	if snap == invalidHandleValue || snap == 0 {
		return 0, fmt.Errorf("CreateToolhelp32Snapshot failed: %w", err)
	}
	defer procCloseHandle.Call(snap)

	var pe processEntry32W
	pe.dwSize = uint32(unsafe.Sizeof(pe))
	r, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&pe)))
	if r == 0 {
		return 0, nil
	}

	killed := 0
	for {
		exe := strings.ToLower(syscall.UTF16ToString(pe.szExeFile[:]))
		if _, match := want[exe]; match && pe.th32ProcessID != selfPID {
			h, _, _ := procOpenProcess.Call(processTerminate, 0, uintptr(pe.th32ProcessID))
			if h != 0 {
				tr, _, _ := procTerminateProcess.Call(h, 1)
				_ = syscall.CloseHandle(syscall.Handle(h))
				if tr != 0 {
					killed++
				}
			}
		}
		r, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&pe)))
		if r == 0 {
			break
		}
	}
	return killed, nil
}

// RegisterWindowsApp registers Magen in Windows Settings -> Apps / Programs and Features
// under HKCU (per-user, no UAC prompt needed).
func RegisterWindowsApp(installDir, displayVersion string, sizeKB uint32, installDate string) error {
	// Clean any legacy broken uninstall keys first!
	_ = UnregisterWindowsApp()

	k, _, err := registry.CreateKey(registry.CURRENT_USER, uninstallKeyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	mainExe := filepath.Join(installDir, "Magen.exe")
	pairs := map[string]string{
		"DisplayName":          "מגן — הגנת רשת",
		"DisplayVersion":       displayVersion,
		"Publisher":            "Magen Local",
		"DisplayIcon":          fmt.Sprintf("%s,0", mainExe),
		"InstallLocation":      installDir,
		"UninstallString":      fmt.Sprintf(`"%s" --uninstall`, mainExe),
		"QuietUninstallString": fmt.Sprintf(`"%s" --uninstall --silent`, mainExe),
		"InstallDate":          installDate,
	}
	for name, val := range pairs {
		if err := k.SetStringValue(name, val); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
	}
	_ = k.SetDWordValue("NoModify", 1)
	_ = k.SetDWordValue("NoRepair", 1)
	if sizeKB > 0 {
		_ = k.SetDWordValue("EstimatedSize", sizeKB)
	}
	return nil
}

// UnregisterWindowsApp removes current and all known legacy Magen Uninstall keys.
func UnregisterWindowsApp() error {
	for _, keyName := range []string{"MagenV1Core", "Magen", "MagenFilter", "MagenLocal", "MagenAgent"} {
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Uninstall\`+keyName)
	}
	return nil
}

// RemoveMagenLocalCA scans Windows ROOT and CA certificate stores and removes any
// certificate whose simple display name contains "magen".
func RemoveMagenLocalCA() (int, []string) {
	removed := 0
	var details []string
	var buf [256]uint16

	for _, storeName := range []string{"ROOT", "CA"} {
		sPtr, err := syscall.UTF16PtrFromString(storeName)
		if err != nil {
			continue
		}
		store, _, _ := procCertOpenSystemStoreW.Call(0, uintptr(unsafe.Pointer(sPtr)))
		if store == 0 {
			continue
		}

		// Collect matching certs first (deleting directly invalidates enumeration).
		var toDelete []uintptr
		var prev uintptr
		for {
			ctx, _, _ := procCertEnumCertsInStore.Call(store, prev)
			if ctx == 0 {
				break
			}
			prev = ctx
			n, _, _ := procCertGetNameStringW.Call(ctx, certNameSimpleDisplayType, 0, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
			if n > 1 {
				display := syscall.UTF16ToString(buf[:n-1])
				if strings.Contains(strings.ToLower(display), "magen") {
					dup, _, _ := procCertDuplicateCertCtx.Call(ctx)
					if dup != 0 {
						toDelete = append(toDelete, dup)
						details = append(details, fmt.Sprintf("%s:%s", storeName, display))
					}
				}
			}
		}

		for _, dup := range toDelete {
			r, _, _ := procCertDeleteCertFromStore.Call(dup)
			if r != 0 {
				removed++
			}
		}
		procCertCloseStore.Call(store, 0)
	}
	return removed, details
}

// RemoveBrowserPoliciesHKCU cleans up optional per-user DoH/Proxy policies if present.
func RemoveBrowserPoliciesHKCU() {
	keys := []string{
		`SOFTWARE\Policies\Google\Chrome`,
		`SOFTWARE\Policies\Microsoft\Edge`,
		`SOFTWARE\Policies\BraveSoftware\Brave`,
	}
	for _, p := range keys {
		k, err := registry.OpenKey(registry.CURRENT_USER, p, registry.SET_VALUE)
		if err != nil {
			continue
		}
		_ = k.DeleteValue("DnsOverHttpsMode")
		_ = k.DeleteValue("ProxyMode")
		k.Close()
	}
}

// ScheduleSelfDeleteDir removes installDir (including the running uninstall.exe)
// cleanly after a 2-second delay using a completely hidden cmd process.
func ScheduleSelfDeleteDir(installDir string) {
	_ = os.RemoveAll(installDir)
	if _, err := os.Stat(installDir); os.IsNotExist(err) {
		return
	}

	cmd := exec.Command("cmd.exe", "/c", fmt.Sprintf(`ping 127.0.0.1 -n 3 >nul & rd /s /q "%s"`, installDir))
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow | detachedProc,
	}
	_ = cmd.Start()
}

// ShowInfo displays a clean RTL Hebrew Windows info dialog.
func ShowInfo(title, message string) {
	showBox(title, message, mbOK|mbIconInformation)
}

// ShowError displays a clean RTL Hebrew Windows error dialog.
func ShowError(title, message string) {
	showBox(title, message, mbOK|mbIconError)
}

// AskYesNo displays a clean RTL Hebrew Yes/No confirmation dialog.
func AskYesNo(title, message string) bool {
	return showBox(title, message, mbYesNo|mbIconWarning) == idYes
}

func showBox(title, message string, flags uintptr) int {
	tPtr, _ := syscall.UTF16PtrFromString(title)
	mPtr, _ := syscall.UTF16PtrFromString(message)
	ret, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), flags|mbSetForeground|mbRTLReading|mbRight)
	return int(ret)
}

// DefaultInstallDir returns %LOCALAPPDATA%\Programs\Magen.
func DefaultInstallDir() string {
	if lad := os.Getenv("LOCALAPPDATA"); lad != "" {
		return filepath.Join(lad, "Programs", "Magen")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, "AppData", "Local", "Programs", "Magen")
	}
	return `C:\Magen`
}

// CreateStartMenuShortcut creates a clean Start Menu shortcut pointing to Magen's native window.
func CreateStartMenuShortcut(installDir string) error {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return nil
	}
	dir := filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	shortcut := filepath.Join(dir, "מגן — הגנת רשת.url")
	icon := filepath.Join(installDir, "Magen.exe")
	content := fmt.Sprintf("[InternetShortcut]\r\nURL=file:///%s\r\nIconFile=%s\r\nIconIndex=0\r\n",
		strings.ReplaceAll(icon, `\`, "/"), icon)
	return os.WriteFile(shortcut, []byte(content), 0o644)
}

// RemoveStartMenuShortcut deletes current and legacy Start Menu / Desktop shortcuts.
func RemoveStartMenuShortcut() {
	if appData := os.Getenv("APPDATA"); appData != "" {
		sm := filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs")
		for _, name := range []string{"מגן — הגנת רשת.url", "מגן.url", "Magen.url", "מגן — הגנת רשת.lnk", "Magen.lnk"} {
			_ = os.Remove(filepath.Join(sm, name))
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		desk := filepath.Join(home, "Desktop")
		for _, name := range []string{"מגן — הגנת רשת.url", "מגן.url", "Magen.url", "מגן.lnk", "Magen.lnk"} {
			_ = os.Remove(filepath.Join(desk, name))
		}
	}
}
