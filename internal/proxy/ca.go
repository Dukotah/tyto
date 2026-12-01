package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

// The interception CA.
//
// Breaking TLS requires a certificate the browser will accept for the target
// host. tyto mints one per host from a CA it generates for the engagement. Two
// deliberate choices:
//
//   - The CA is generated fresh and lives in memory unless the operator asks for
//     it on disk (`--ca-out`). There is no shipped, shared private key that
//     would let anyone holding the tyto binary impersonate any site to a machine
//     that trusted it once. A CA expires after 30 days.
//   - A host is only ever intercepted if it is in the engagement scope AND the
//     operator installed the CA themselves. Out-of-scope TLS is relayed blind
//     (see Proxy.relay): tyto will not decrypt traffic it is not authorized to
//     record, even by accident.

// CA is an in-memory certificate authority that mints short-lived leaf
// certificates for intercepted hosts. It is safe for concurrent use.
type CA struct {
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// NewCA generates a fresh interception CA. commonName is what the operator will
// see in their browser's certificate dialog.
func NewCA(commonName string) (*CA, error) {
	if commonName == "" {
		commonName = "tyto interception CA"
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"tyto (authorized engagement)"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("self-sign CA: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA: %w", err)
	}
	return &CA{cert: parsed, der: der, key: key, leaves: make(map[string]*tls.Certificate)}, nil
}

// CertPEM returns the CA certificate in PEM form, for the operator to trust in
// the browser that will drive the proxy. The private key is never exported.
func (c *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})
}

// WriteCert writes CertPEM to path with 0o644 (it is a public certificate).
func (c *CA) WriteCert(path string) error {
	return os.WriteFile(path, c.CertPEM(), 0o644) //nolint:gosec // a CA certificate is public by design
}

// NotAfter is when the CA stops being accepted, so the CLI can say so.
func (c *CA) NotAfter() time.Time { return c.cert.NotAfter }

// LeafFor returns (and caches) a leaf certificate valid for host. An IP host
// gets an IP SAN; a name gets a DNS SAN. Browsers reject a certificate with no
// SAN, so this is not optional.
func (c *CA) LeafFor(host string) (*tls.Certificate, error) {
	if host == "" {
		return nil, fmt.Errorf("leaf certificate: empty host")
	}
	c.mu.Lock()
	if leaf, ok := c.leaves[host]; ok {
		c.mu.Unlock()
		return leaf, nil
	}
	c.mu.Unlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, fmt.Errorf("sign leaf for %s: %w", host, err)
	}
	leaf := &tls.Certificate{Certificate: [][]byte{der, c.der}, PrivateKey: key}
	c.mu.Lock()
	c.leaves[host] = leaf
	c.mu.Unlock()
	return leaf, nil
}

func randSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("serial number: %w", err)
	}
	return n, nil
}
