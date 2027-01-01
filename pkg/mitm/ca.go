package mitm

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const defaultLeafCacheCap = 512

// RootCA holds a loaded or freshly generated ECDSA P-256 Root CA and a thread-safe LRU cache
// of dynamically signed leaf TLS certificates.
type RootCA struct {
	cert        *x509.Certificate
	key         *ecdsa.PrivateKey
	certPEM     []byte
	fingerprint string

	mu      sync.Mutex
	cap     int
	entries map[string]*list.Element
	order   *list.List
}

type leafEntry struct {
	host    string
	tlsCert *tls.Certificate
	expires time.Time
}

// GenerateCA creates a new ECDSA P-256 Root CA valid for 5 years. If certPath and keyPath are
// non-empty, both PEM files are written (creating parent directories if needed).
func GenerateCA(certPath, keyPath, commonName string) (*RootCA, error) {
	if strings.TrimSpace(commonName) == "" {
		commonName = "Kwik Local MITM Root CA"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("mitm: generate CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("mitm: generate CA serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"Kwik Proxy"}},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("mitm: create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("mitm: parse CA cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("mitm: marshal CA key: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if certPath != "" {
		if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
			return nil, fmt.Errorf("mitm: mkdir cert dir: %w", err)
		}
		if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
			return nil, fmt.Errorf("mitm: write CA cert: %w", err)
		}
	}
	if keyPath != "" {
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
			return nil, fmt.Errorf("mitm: mkdir key dir: %w", err)
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			return nil, fmt.Errorf("mitm: write CA key: %w", err)
		}
	}
	return newRootCA(cert, priv, certPEM), nil
}

// LoadCA loads an existing PEM-encoded Root CA certificate and private key from disk.
func LoadCA(certPath, keyPath string) (*RootCA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("mitm: load CA keypair: %w", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("mitm: parse CA cert: %w", err)
	}
	priv, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("mitm: unsupported CA private key type %T (expected ECDSA)", pair.PrivateKey)
	}
	return newRootCA(cert, priv, certPEM), nil
}

// LoadOrGenerateCA loads a CA if both files exist; otherwise generates an ephemeral (or persisted) CA.
func LoadOrGenerateCA(certPath, keyPath string, autoGen bool) (*RootCA, error) {
	if certPath != "" && keyPath != "" {
		if _, err1 := os.Stat(certPath); err1 == nil {
			if _, err2 := os.Stat(keyPath); err2 == nil {
				return LoadCA(certPath, keyPath)
			}
		}
		if !autoGen {
			return nil, fmt.Errorf("mitm: CA files not found (%s, %s) and auto_generate_ca is false", certPath, keyPath)
		}
		return GenerateCA(certPath, keyPath, "Kwik Local MITM Root CA")
	}
	if !autoGen {
		return nil, fmt.Errorf("mitm: ca_cert and ca_key are required when auto_generate_ca is false")
	}
	return GenerateCA("", "", "Kwik Local MITM Root CA")
}

func newRootCA(cert *x509.Certificate, key *ecdsa.PrivateKey, certPEM []byte) *RootCA {
	sum := sha256.Sum256(cert.Raw)
	return &RootCA{
		cert:        cert,
		key:         key,
		certPEM:     append([]byte(nil), certPEM...),
		fingerprint: hex.EncodeToString(sum[:]),
		cap:         defaultLeafCacheCap,
		entries:     make(map[string]*list.Element, 64),
		order:       list.New(),
	}
}

// CertPEM returns a copy of the Root CA certificate in PEM format.
func (ca *RootCA) CertPEM() []byte {
	return append([]byte(nil), ca.certPEM...)
}

// Fingerprint returns the hex-encoded SHA-256 fingerprint of the Root CA certificate.
func (ca *RootCA) Fingerprint() string {
	return ca.fingerprint
}

// GetLeafCert returns a cached or freshly signed leaf TLS certificate valid for host (DNS name or IP).
func (ca *RootCA) GetLeafCert(host string) (*tls.Certificate, error) {
	host = strings.TrimSpace(strings.TrimSuffix(host, "."))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" {
		host = "localhost"
	}

	now := time.Now()
	ca.mu.Lock()
	if el, ok := ca.entries[host]; ok {
		ent := el.Value.(*leafEntry)
		if now.Before(ent.expires.Add(-24 * time.Hour)) {
			ca.order.MoveToFront(el)
			ca.mu.Unlock()
			return ent.tlsCert, nil
		}
		ca.order.Remove(el)
		delete(ca.entries, host)
	}
	ca.mu.Unlock()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	expires := now.Add(30 * 24 * time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     expires,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &priv.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  priv,
	}

	ca.mu.Lock()
	if el, ok := ca.entries[host]; ok {
		ca.order.MoveToFront(el)
		el.Value.(*leafEntry).tlsCert = tlsCert
		el.Value.(*leafEntry).expires = expires
	} else {
		el := ca.order.PushFront(&leafEntry{host: host, tlsCert: tlsCert, expires: expires})
		ca.entries[host] = el
		for ca.order.Len() > ca.cap {
			back := ca.order.Back()
			if back == nil {
				break
			}
			ca.order.Remove(back)
			delete(ca.entries, back.Value.(*leafEntry).host)
		}
	}
	ca.mu.Unlock()
	return tlsCert, nil
}
