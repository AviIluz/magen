package ca

import (
	"os"
	"testing"
)

func TestGenerateInstallVerifyMintAndRemoveCA(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir)
	ci := os.Getenv("CI") != ""

	var events []string
	logFn := func(ev, details string) { events = append(events, ev) }

	// Before install: not generated/installed
	st0 := mgr.VerifyStatus()
	if st0.Generated || st0.Verified {
		t.Fatalf("expected clean state, got %+v", st0)
	}

	// Avoid the interactive Windows trust prompt in headless CI while retaining
	// coverage for CA generation and leaf certificate minting.
	var st Status
	var err error
	if ci {
		st, _, err = mgr.GenerateOrLoad()
	} else {
		st, err = mgr.InstallAndVerify(logFn)
	}
	if err != nil {
		t.Fatalf("generate/install CA: %v", err)
	}
	if !st.Generated || len(st.Fingerprint) != 64 {
		t.Fatalf("expected generated CA with SHA-256 fingerprint, got %+v", st)
	}
	if !ci && (!st.Installed || !st.Verified) {
		t.Fatalf("expected verified CA, got %+v", st)
	}

	// Mint leaf certificate for HTTPS host
	leaf, err := mgr.MintLeafCertificate("example.com")
	if err != nil || leaf == nil || len(leaf.Certificate) != 2 {
		t.Fatalf("MintLeafCertificate failed: %v", err)
	}

	// Remove cleanly & verify removed from store + disk
	removed, err := mgr.RemoveAll(logFn)
	wantRemoved := 1
	if ci {
		wantRemoved = 0
	}
	if err != nil || removed != wantRemoved {
		t.Fatalf("RemoveAll: removed=%d want=%d err=%v", removed, wantRemoved, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected CA dir removed after RemoveAll")
	}
	if mgr.VerifyStatus().Verified {
		t.Fatalf("expected CA no longer verified after removal")
	}
}
