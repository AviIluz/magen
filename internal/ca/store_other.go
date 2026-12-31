//go:build !windows

package ca

import (
	"strings"
	"sync"
)

var (
	stubMu    sync.Mutex
	stubTrust = make(map[string]bool)
)

func InstallCertToUserRootOS(derCert []byte) error {
	stubMu.Lock()
	defer stubMu.Unlock()
	stubTrust[ComputeFingerprint(derCert)] = true
	return nil
}

func IsFingerprintTrustedOS(targetFP string) bool {
	stubMu.Lock()
	defer stubMu.Unlock()
	return stubTrust[strings.ToUpper(strings.TrimSpace(targetFP))]
}

func RemoveCertFromUserStoresOS(targetFP string) (int, []string) {
	stubMu.Lock()
	defer stubMu.Unlock()
	want := strings.ToUpper(strings.TrimSpace(targetFP))
	if want != "" && stubTrust[want] {
		delete(stubTrust, want)
		return 1, []string{"ROOT:sha256:" + shortFP(want)}
	}
	count := len(stubTrust)
	stubTrust = make(map[string]bool)
	return count, nil
}
