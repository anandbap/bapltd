// Package dbcert is the certificate authority for short-lived database logins. A database that trusts
// this CA lets a holder log in as the role named in the certificate, so there is no database password
// to store or leak. It is a separate CA: nothing else in BAP trusts it.
package dbcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// Action is what a grant rule names to allow a database login.
	Action = "db.connect"

	DefaultTTL = 5 * time.Minute
	MaxTTL     = 15 * time.Minute
	MinTTL     = 30 * time.Second

	// clockSkew backdates certificates so a database whose clock is a little behind accepts them.
	clockSkew = time.Minute

	certFile = "db-ca.crt"
	keyFile  = "db-ca.key"
)

var (
	databaseName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	roleName     = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
)

// Target is one database role: postgres://<database server name>/<role>.
type Target struct {
	Database string
	Role     string
}

// ParseTarget reads a resource such as postgres://bankdb/finance_reader. Wildcards and the
// database's own administrative roles are refused whatever the grant rules say.
func ParseTarget(resource string) (Target, error) {
	rest, ok := strings.CutPrefix(resource, "postgres://")
	database, role, found := strings.Cut(rest, "/")
	if !ok || !found || !databaseName.MatchString(database) || !roleName.MatchString(role) {
		return Target{}, errors.New("resource must be postgres://<database>/<role>")
	}
	if role == "postgres" || strings.HasPrefix(role, "pg_") {
		return Target{}, fmt.Errorf("role %q is administrative: no certificate is issued for it", role)
	}
	return Target{Database: database, Role: role}, nil
}

// Authority signs database login certificates.
type Authority struct {
	cert    *x509.Certificate
	certPEM []byte
	key     *ecdsa.PrivateKey
}

// CertificatePEM is the CA certificate a database is configured to trust. It is public.
func (a *Authority) CertificatePEM() []byte { return a.certPEM }

// Open loads the CA kept in dir. With create set, a directory that holds no CA gets a new one.
func Open(dir string, create bool) (*Authority, error) {
	certPath, keyPath := filepath.Join(dir, certFile), filepath.Join(dir, keyFile)
	certPEM, certErr := os.ReadFile(certPath)
	keyPEM, keyErr := os.ReadFile(keyPath)
	if create && errors.Is(certErr, fs.ErrNotExist) && errors.Is(keyErr, fs.ErrNotExist) {
		return generate(dir)
	}
	if err := errors.Join(certErr, keyErr); err != nil {
		return nil, fmt.Errorf("database CA: %w", err)
	}
	certBlock, _ := pem.Decode(certPEM)
	keyBlock, _ := pem.Decode(keyPEM)
	if certBlock == nil || keyBlock == nil {
		return nil, errors.New("database CA: files are not PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("database CA certificate: %w", err)
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, errors.New("database CA key is not an EC private key")
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("database CA: key does not match certificate")
	}
	return &Authority{cert: cert, certPEM: certPEM, key: key}, nil
}

func generate(dir string) (*Authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "BAP Database Login CA"},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, keyFile), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, certFile), certPEM, 0o644); err != nil {
		return nil, err
	}
	return &Authority{cert: cert, certPEM: certPEM, key: key}, nil
}

// Issued is one signed login certificate.
type Issued struct {
	CertificatePEM []byte
	Serial         string
	ExpiresAt      time.Time
}

// Issue signs a login certificate for the target. Only the public key is taken from the signing
// request, whose signature shows the caller holds the private key; whatever names it asks for are
// ignored. A ttl of zero means DefaultTTL.
func (a *Authority) Issue(csrPEM []byte, target Target, identity string, ttl time.Duration) (Issued, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return Issued{}, errors.New("csr must be a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return Issued{}, errors.New("csr is not a validly signed certificate request")
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return Issued{}, errors.New("csr key must be ECDSA P-256")
	}
	switch {
	case ttl == 0:
		ttl = DefaultTTL
	case ttl < MinTTL:
		ttl = MinTTL
	case ttl > MaxTTL:
		ttl = MaxTTL
	}
	serial, err := newSerial()
	if err != nil {
		return Issued{}, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial,
		// The database maps CN to the role, and OU binds the certificate to one database server.
		Subject:               pkix.Name{CommonName: target.Role, OrganizationalUnit: []string{target.Database}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	if u, err := url.Parse(identity); err == nil && identity != "" {
		template.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, pub, a.key)
	if err != nil {
		return Issued{}, err
	}
	return Issued{
		CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Serial:         serial.Text(16),
		ExpiresAt:      template.NotAfter.UTC(),
	}, nil
}

func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}
