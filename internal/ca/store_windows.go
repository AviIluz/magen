//go:build windows

package ca

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	certNameSimpleDisplayType = 4
)

var (
	crypt32                = syscall.NewLazyDLL("crypt32.dll")
	procCertGetNameStringW = crypt32.NewProc("CertGetNameStringW")
)

func openUserStore(storeName string) (windows.Handle, error) {
	namePtr, err := windows.UTF16PtrFromString(storeName)
	if err != nil {
		return 0, err
	}
	h, err := windows.CertOpenStore(
		windows.CERT_STORE_PROV_SYSTEM,
		0,
		0,
		windows.CERT_SYSTEM_STORE_CURRENT_USER,
		uintptr(unsafe.Pointer(namePtr)),
	)
	if err != nil {
		return 0, fmt.Errorf("CertOpenStore(%s): %w", storeName, err)
	}
	return h, nil
}

// InstallCertToUserRootOS adds derCert to CurrentUser\ROOT using Windows CryptoAPI,
// which displays Windows' standard visible trust confirmation dialog (no console flash).
func InstallCertToUserRootOS(derCert []byte) error {
	if len(derCert) == 0 {
		return fmt.Errorf("empty certificate DER")
	}
	store, err := openUserStore("ROOT")
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)

	ctx, err := windows.CertCreateCertificateContext(
		windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING,
		&derCert[0],
		uint32(len(derCert)),
	)
	if err != nil {
		return fmt.Errorf("CertCreateCertificateContext: %w", err)
	}
	defer windows.CertFreeCertificateContext(ctx)

	if err := windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_REPLACE_EXISTING, nil); err != nil {
		return fmt.Errorf("המשתמש ביטל או התקנת התעודה נכשלה: %w", err)
	}
	return nil
}

// IsFingerprintTrustedOS verifies by exact SHA-256 hash that the cert exists in CurrentUser\ROOT.
func IsFingerprintTrustedOS(targetFP string) bool {
	want := strings.ToUpper(strings.TrimSpace(targetFP))
	if want == "" {
		return false
	}
	store, err := openUserStore("ROOT")
	if err != nil {
		return false
	}
	defer windows.CertCloseStore(store, 0)

	var prev *windows.CertContext
	for {
		ctx, err := windows.CertEnumCertificatesInStore(store, prev)
		if err != nil || ctx == nil {
			break
		}
		prev = ctx
		if ctx.EncodedCert == nil || ctx.Length == 0 {
			continue
		}
		raw := unsafe.Slice(ctx.EncodedCert, ctx.Length)
		if ComputeFingerprint(raw) == want {
			_ = windows.CertFreeCertificateContext(ctx)
			return true
		}
	}
	return false
}

// RemoveCertFromUserStoresOS removes certificates matching targetFP OR containing "magen"
// in CurrentUser\ROOT and CurrentUser\CA.
func RemoveCertFromUserStoresOS(targetFP string) (int, []string) {
	want := strings.ToUpper(strings.TrimSpace(targetFP))
	removed := 0
	var details []string
	var buf [256]uint16

	for _, name := range []string{"ROOT", "CA"} {
		store, err := openUserStore(name)
		if err != nil {
			continue
		}
		var toDelete []*windows.CertContext
		var prev *windows.CertContext
		for {
			ctx, err := windows.CertEnumCertificatesInStore(store, prev)
			if err != nil || ctx == nil {
				break
			}
			prev = ctx
			match := false
			label := ""
			if want != "" && ctx.EncodedCert != nil && ctx.Length > 0 {
				raw := unsafe.Slice(ctx.EncodedCert, ctx.Length)
				if ComputeFingerprint(raw) == want {
					match = true
					label = "sha256:" + shortFP(want)
				}
			}
			if !match {
				n, _, _ := procCertGetNameStringW.Call(
					uintptr(unsafe.Pointer(ctx)),
					certNameSimpleDisplayType,
					0,
					0,
					uintptr(unsafe.Pointer(&buf[0])),
					uintptr(len(buf)),
				)
				if n > 1 {
					display := syscall.UTF16ToString(buf[:n-1])
					if strings.Contains(strings.ToLower(display), "magen") {
						match = true
						label = display
					}
				}
			}
			if match {
				if dup := windows.CertDuplicateCertificateContext(ctx); dup != nil {
					toDelete = append(toDelete, dup)
					details = append(details, name+":"+label)
				}
			}
		}
		for _, dup := range toDelete {
			if err := windows.CertDeleteCertificateFromStore(dup); err == nil {
				removed++
			}
		}
		_ = windows.CertCloseStore(store, 0)
	}
	return removed, details
}
