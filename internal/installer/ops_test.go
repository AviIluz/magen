package installer

import (
	"os"
	"path/filepath"
	"testing"

	"magen-v1-core/internal/config"
	"magen-v1-core/internal/logging"
	"magen-v1-core/internal/platform"
)

func TestInstallOverBrokenLeftoversAndCleanUninstall(t *testing.T) {
	installDir := filepath.Join(t.TempDir(), "Programs", "Magen")
	dataDir := filepath.Join(t.TempDir(), "Data")
	paths := config.ResolvePaths(dataDir)
	_ = paths.EnsureDirs()
	_ = os.MkdirAll(installDir, 0o755)

	// Simulate messy broken leftovers from an older failed install!
	_ = os.WriteFile(paths.ConfigPath, []byte("{corrupt-json!!!"), 0o600)
	_ = os.WriteFile(filepath.Join(paths.RuntimeDir, "worker.pid"), []byte("999999"), 0o600)
	_ = os.WriteFile(filepath.Join(installDir, "Magen.exe.old"), []byte("stale"), 0o644)
	_ = os.WriteFile(filepath.Join(installDir, "magen-agent.exe"), []byte("stale"), 0o644)
	_ = os.WriteFile(filepath.Join(installDir, "old-script.ps1"), []byte("stale"), 0o644)

	mgr := platform.NewProxyManager()
	_ = mgr.Apply("127.0.0.1:17890", paths.ProxyBackupPath)

	logger, err := logging.New(filepath.Join(paths.LogsDir, "setup.log"), 1024*1024, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	// 1. Install cleanly OVER broken leftovers!
	err = InstallOrUpgrade(InstallOptions{
		InstallDir: installDir,
		DataDir:    dataDir,
		Payloads:   []PayloadFile{{Name: "Magen.exe", Data: []byte("new-unified-magen")}},
		Silent:     true,
		NoLaunch:   true,
	}, logger)
	if err != nil {
		t.Fatalf("InstallOrUpgrade over broken leftovers failed: %v", err)
	}

	// Verify old leftovers were swept and corrupt config auto-recovered!
	for _, stale := range []string{"Magen.exe.old", "magen-agent.exe", "old-script.ps1"} {
		if _, err := os.Stat(filepath.Join(installDir, stale)); !os.IsNotExist(err) {
			t.Fatalf("expected leftover %s removed", stale)
		}
	}
	if _, err := os.Stat(filepath.Join(paths.RuntimeDir, "worker.pid")); !os.IsNotExist(err) {
		t.Fatalf("expected stale worker.pid removed")
	}
	store, err := config.LoadStore(paths.ConfigPath)
	if err != nil {
		t.Fatalf("expected recovered valid config.json, got %v", err)
	}
	if store.Get().Level != config.LevelMax {
		t.Fatalf("expected recovered default level LevelMax (5), got %d", store.Get().Level)
	}
	got, _ := os.ReadFile(filepath.Join(installDir, "Magen.exe"))
	if string(got) != "new-unified-magen" {
		t.Fatalf("expected new unified Magen.exe written, got %q", string(got))
	}

	// 2. Full clean uninstall with PurgeData=true (even when no engine is running!)
	if _, err := Uninstall(UninstallOptions{
		InstallDir: installDir,
		DataDir:    dataDir,
		PurgeData:  true,
		Silent:     true,
	}, logger); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if enabled, _, _ := mgr.Status("127.0.0.1:17890"); enabled {
		t.Fatalf("expected system proxy cleared after uninstall")
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Fatalf("expected install dir deleted after uninstall")
	}
	if _, err := os.Stat(dataDir); !os.IsNotExist(err) {
		t.Fatalf("expected data dir purged when PurgeData=true")
	}
}
