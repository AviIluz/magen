package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	CommonName = "Magen Local CA"
	CertFile   = "magen-ca.crt"
	KeyFile    = "magen-ca.key"
)

// Status describes verified CA certificate state on disk and in the OS trust store.
type Status struct {
	Generated   bool   `json:"generated"`
	Installed   bool   `json:"installed"`
	Verified    bool   `json:"verified"`
	Fingerprint string `json:"fingerprint,omitempty"`
	CertPath    string `json:"cert_path,omitempty"`
	Detail      string `json:"detail"`
	Error       string `json:"error,omitempty"`
}

// Manager manages the local Magen Root CA, OS trust installation/removal,
// and fast cached leaf certificate minting for HTTPS filtering.
type Manager struct {
	mu      sync.Mutex
	dir     string
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	der     []byte
	fpHex   string
	leafMap map[string]*tls.Certificate
}

// NewManager creates a CA Manager rooted at caDir (typically %LOCALAPPDATA%\Magen\ca).
func NewManager(caDir string) *Manager {
	return &Manager{
		dir:     caDir,
		leafMap: make(map[string]*tls.Certificate, 256),
	}
}

func (m *Manager) CertPath() string { return filepath.Join(m.dir, CertFile) }
func (m *Manager) KeyPath() string  { return filepath.Join(m.dir, KeyFile) }

// EnsureLoaded loads an existing local CA or returns nil if not yet generated.
func (m *Manager) EnsureLoaded() (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cert != nil && m.key != nil {
		return true, nil
	}
	return m.loadLocked()
}

func (m *Manager) loadLocked() (bool, error) {
	certPEM, err := os.ReadFile(m.CertPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	keyPEM, err := os.ReadFile(m.KeyPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	cBlock, _ := pem.Decode(certPEM)
	if cBlock == nil {
		return false, errors.New("קובץ תעודת CA פגום (PEM)")
	}
	cert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return false, fmt.Errorf("parse CA cert: %w", err)
	}
	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return false, errors.New("קובץ מפתח CA פגום (PEM)")
	}
	parsedKey, err := x509.ParsePKCS8PrivateKey(kBlock.Bytes)
	if err != nil {
		ecKey, ecErr := x509.ParseECPrivateKey(kBlock.Bytes)
		if ecErr != nil {
			return false, fmt.Errorf("parse CA key: %w", err)
		}
		parsedKey = ecKey
	}
	ecKey, ok := parsedKey.(*ecdsa.PrivateKey)
	if !ok {
		return false, errors.New("סוג מפתח CA אינו נתמך")
	}
	m.cert = cert
	m.key = ecKey
	m.der = cert.Raw
	m.fpHex = ComputeFingerprint(cert.Raw)
	return true, nil
}

// GenerateOrLoad loads an existing local CA or generates a fresh ECDSA P-256 Root CA.
func (m *Manager) GenerateOrLoad() (Status, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if loaded, err := m.loadLocked(); err == nil && loaded {
		return Status{
			Generated:   true,
			Fingerprint: m.fpHex,
			CertPath:    m.CertPath(),
			Detail:      "תעודת CA מקומית נטענה מהדיסק",
		}, false, nil
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return Status{}, false, fmt.Errorf("create CA dir: %w", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Status{}, false, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return Status{}, false, fmt.Errorf("generate serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   CommonName,
			Organization: []string{"Magen Local Filter"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return Status{}, false, fmt.Errorf("create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Status{}, false, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return Status{}, false, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(m.CertPath(), certPEM, 0o644); err != nil {
		return Status{}, false, fmt.Errorf("save CA cert: %w", err)
	}
	if err := os.WriteFile(m.KeyPath(), keyPEM, 0o600); err != nil {
		return Status{}, false, fmt.Errorf("save CA key: %w", err)
	}

	m.cert = cert
	m.key = priv
	m.der = der
	m.fpHex = ComputeFingerprint(der)
	m.leafMap = make(map[string]*tls.Certificate, 256)

	return Status{
		Generated:   true,
		Fingerprint: m.fpHex,
		CertPath:    m.CertPath(),
		Detail:      "תעודת CA מקומית חדשה נוצרה בהצלחה",
	}, true, nil
}

// Fingerprint returns the uppercase SHA-256 hex thumbprint of the loaded CA certificate.
func (m *Manager) Fingerprint() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.fpHex
}

// DER returns the raw DER bytes of the loaded CA certificate.
func (m *Manager) DER() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.der) == 0 {
		return nil
	}
	cp := make([]byte, len(m.der))
	copy(cp, m.der)
	return cp
}

// VerifyStatus checks both disk presence AND real OS trust store fingerprint match.
func (m *Manager) VerifyStatus() Status {
	loaded, err := m.EnsureLoaded()
	if err != nil {
		return Status{Generated: false, Installed: false, Verified: false, Error: err.Error(), Detail: "שגיאה בטעינת תעודת CA מהדיסק"}
	}
	if !loaded {
		return Status{Generated: false, Installed: false, Verified: false, Detail: "תעודת אבטחה עדיין לא נוצרה (חסימת אתרים פועלת גם בלי תעודה)"}
	}
	fp := m.Fingerprint()
	found := IsFingerprintTrustedOS(fp)
	if found {
		return Status{
			Generated:   true,
			Installed:   true,
			Verified:    true,
			Fingerprint: fp,
			CertPath:    m.CertPath(),
			Detail:      fmt.Sprintf("מותקנת ומאומתת במאגר האמון (טביעת אצבע: %s…)", shortFP(fp)),
		}
	}
	return Status{
		Generated:   true,
		Installed:   false,
		Verified:    false,
		Fingerprint: fp,
		CertPath:    m.CertPath(),
		Detail:      fmt.Sprintf("נוצרה אך טרם אושרה במאגר האמון של Windows (טביעת אצבע: %s…)", shortFP(fp)),
	}
}

// InstallAndVerify generates/loads CA, installs into CurrentUser\ROOT (visible Windows trust prompt),
// and verifies the exact SHA-256 fingerprint is present in the store before reporting Verified=true.
func (m *Manager) InstallAndVerify(logFn func(event, details string)) (Status, error) {
	st, created, err := m.GenerateOrLoad()
	if err != nil {
		if logFn != nil {
			logFn("ca_generate_failed", err.Error())
		}
		return Status{Error: err.Error(), Detail: "יצירת תעודת CA נכשלה"}, err
	}
	if logFn != nil {
		if created {
			logFn("ca_generated", fmt.Sprintf("fingerprint=%s path=%s", st.Fingerprint, st.CertPath))
		} else {
			logFn("ca_loaded", fmt.Sprintf("fingerprint=%s path=%s", st.Fingerprint, st.CertPath))
		}
	}

	if IsFingerprintTrustedOS(st.Fingerprint) {
		if logFn != nil {
			logFn("ca_fingerprint_verified", fmt.Sprintf("already trusted fingerprint=%s", st.Fingerprint))
		}
		return m.VerifyStatus(), nil
	}

	if logFn != nil {
		logFn("ca_install_started", fmt.Sprintf("store=CurrentUser\\ROOT fingerprint=%s", st.Fingerprint))
	}
	if err := InstallCertToUserRootOS(m.DER()); err != nil {
		if logFn != nil {
			logFn("ca_install_declined_or_failed", err.Error())
		}
		res := m.VerifyStatus()
		res.Error = err.Error()
		return res, err
	}

	// Re-read store and strictly verify exact SHA-256 thumbprint!
	verified := m.VerifyStatus()
	if !verified.Verified {
		msg := "התעודה לא נמצאה במאגר האמון לאחר ההתקנה (ייתכן שהחלון בוטל)"
		if logFn != nil {
			logFn("ca_fingerprint_missing", fmt.Sprintf("fingerprint=%s", st.Fingerprint))
		}
		verified.Error = msg
		return verified, errors.New(msg)
	}
	if logFn != nil {
		logFn("ca_fingerprint_verified", fmt.Sprintf("fingerprint=%s", st.Fingerprint))
	}
	return verified, nil
}

// RemoveAll removes any Magen CA certificate from the OS trust store and deletes disk files.
func (m *Manager) RemoveAll(logFn func(event, details string)) (int, error) {
	m.mu.Lock()
	fp := m.fpHex
	m.cert = nil
	m.key = nil
	m.der = nil
	m.fpHex = ""
	m.leafMap = make(map[string]*tls.Certificate)
	m.mu.Unlock()

	removed, details := RemoveCertFromUserStoresOS(fp)
	if logFn != nil {
		if removed > 0 {
			logFn("ca_removed", fmt.Sprintf("count=%d details=%s", removed, strings.Join(details, ",")))
		} else {
			logFn("ca_remove_none", "no matching Magen CA found in trust store")
		}
	}
	if err := os.RemoveAll(m.dir); err != nil {
		return removed, err
	}
	return removed, nil
}

// MintLeafCertificate returns a cached ECDSA leaf certificate for host signed by Magen Local CA.
func (m *Manager) MintLeafCertificate(host string) (*tls.Certificate, error) {
	cleanHost := strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(cleanHost); err == nil {
		cleanHost = h
	}
	cleanHost = strings.Trim(cleanHost, "[]")
	if cleanHost == "" {
		return nil, errors.New("empty host")
	}

	m.mu.Lock()
	if m.cert == nil || m.key == nil {
		if loaded, err := m.loadLocked(); err != nil || !loaded {
			m.mu.Unlock()
			return nil, errors.New("CA not loaded")
		}
	}
	if cached, ok := m.leafMap[cleanHost]; ok {
		m.mu.Unlock()
		return cached, nil
	}
	parentCert := m.cert
	parentKey := m.key
	m.mu.Unlock()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cleanHost},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.AddDate(0, 3, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(cleanHost); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{cleanHost}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &leafKey.PublicKey, parentKey)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, parentCert.Raw},
		PrivateKey:  leafKey,
	}

	m.mu.Lock()
	if len(m.leafMap) > 1024 {
		m.leafMap = make(map[string]*tls.Certificate, 256)
	}
	m.leafMap[cleanHost] = tlsCert
	m.mu.Unlock()
	return tlsCert, nil
}

// ComputeFingerprint returns the uppercase SHA-256 hex digest of a DER certificate.
func ComputeFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func shortFP(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}
