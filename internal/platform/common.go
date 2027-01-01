package platform

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ProxySnapshot stores the user's original system proxy settings so Magen can
// cleanly restore them on stop, fail-open recovery, or uninstall.
type ProxySnapshot struct {
	ProxyEnable   uint32 `json:"proxy_enable"`
	ProxyServer   string `json:"proxy_server"`
	ProxyOverride string `json:"proxy_override"`
	AutoConfigURL string `json:"auto_config_url,omitempty"`
	AutoDetect    uint32 `json:"auto_detect,omitempty"`
	HasAutoDetect bool   `json:"has_auto_detect,omitempty"`
	SavedByMagen  bool   `json:"saved_by_magen"`
	AppliedAddr   string `json:"applied_addr,omitempty"`
}

// ProxyManager defines OS-level system proxy operations.
type ProxyManager interface {
	Apply(proxyAddr string, backupPath string) error
	Restore(proxyAddr string, backupPath string) (string, error)
	Status(expectedAddr string) (enabled bool, currentServer string, err error)
}

// SaveSnapshot writes ProxySnapshot atomically to backupPath.
func SaveSnapshot(backupPath string, snap ProxySnapshot) error {
	if err := os.MkdirAll(filepath.Dir(backupPath), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmp := backupPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, backupPath)
}

// LoadSnapshot reads ProxySnapshot from backupPath if present.
func LoadSnapshot(backupPath string) (*ProxySnapshot, error) {
	data, err := os.ReadFile(backupPath)
	if err != nil {
		return nil, err
	}
	var snap ProxySnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

// PointsToAddr returns true if a Windows proxy string refers to addr.
func PointsToAddr(currentServer, addr string) bool {
	c := strings.ToLower(strings.TrimSpace(currentServer))
	a := strings.ToLower(strings.TrimSpace(addr))
	if c == "" || a == "" {
		return false
	}
	return c == a || strings.Contains(c, "="+a) || strings.Contains(c, a)
}

// WritePID saves a process ID to file.
func WritePID(path string, pid int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(fmt.Sprintf("%d", pid)), 0o600)
}

// ReadPID reads a saved PID from file.
func ReadPID(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var pid int
	if _, err := fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &pid); err != nil {
		return 0, err
	}
	return pid, nil
}

// CAStatus describes whether a local Magen Root CA is installed in the OS trust store.
type CAStatus struct {
	Installed bool   `json:"installed"`
	Detail    string `json:"detail"`
}

// CheckSafeSearchHosts checks whether OS hosts file enforces SafeSearch VIPs
// (for HTTPS SafeSearch without installing a MITM CA).
func CheckSafeSearchHosts(hostsPath string) bool {
	if hostsPath == "" {
		return false
	}
	data, err := os.ReadFile(hostsPath)
	if err != nil {
		return false
	}
	text := strings.ToLower(string(data))
	return strings.Contains(text, "magen-safesearch") ||
		(strings.Contains(text, "www.google.com") && strings.Contains(text, "216.239.38.120"))
}
