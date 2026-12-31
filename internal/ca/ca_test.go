package ca

import (
	"os"
	"testing"
)

func TestGenerateInstallVerifyMintAndRemoveCA(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir)

	var events []string
	logFn := func(ev, details string) { events = append(events, ev) }

	// Before install: not generated/installed
	st0 := mgr.VerifyStatus()
	if st0.Generated || st0.Verified {
		t.Fatalf("expected clean state, got %+v", st0)
	}

	// Install & verify exact SHA-256 fingerprint
	st, err := mgr.InstallAndVerify(logFn)
	if err != nil {
		t.Fatalf("InstallAndVerify: %v", err)
	}
	if !st.Generated || !st.Installed || !st.Verified || len(st.Fingerprint) != 64 {
		t.Fatalf("expected verified CA with SHA-256 fingerprint, got %+v", st)
	}

	// Mint leaf certificate for HTTPS host
	leaf, err := mgr.MintLeafCertificate("example.com")
	if err != nil || leaf == nil || len(leaf.Certificate) != 2 {
		t.Fatalf("MintLeafCertificate failed: %v", err)
	}

	// Remove cleanly & verify removed from store + disk
	removed, err := mgr.RemoveAll(logFn)
	if err != nil || removed != 1 {
		t.Fatalf("RemoveAll: removed=%d err=%v", removed, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected CA dir removed after RemoveAll")
	}
	if mgr.VerifyStatus().Verified {
		t.Fatalf("expected CA no longer verified after removal")
	}
}
