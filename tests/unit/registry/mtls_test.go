package registry_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skpm/v2/internal/config"
	"github.com/domehahn/skpm/v2/internal/installer"
	"github.com/domehahn/skpm/v2/internal/lockfile"
	"github.com/domehahn/skpm/v2/internal/registry"
	"github.com/stretchr/testify/require"
)

// A registry that requires an mTLS client identity (SkillForge with scoped read/publish identities, ADP-E06-R007): skpm presents exactly
// the configured identity for resolve/pull and for lockfile-URL downloads, verifies the server against the configured CA only, and never
// falls back to an unauthenticated client.

type pki struct {
	dir        string
	caFile     string
	ca         *x509.Certificate
	caKey      *ecdsa.PrivateKey
	serverCert tls.Certificate
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	p := &pki{dir: t.TempDir()}
	p.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test registry CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &p.caKey.PublicKey, p.caKey)
	require.NoError(t, err)
	p.ca, _ = x509.ParseCertificate(der)
	p.caFile = p.write(t, "ca.crt", "CERTIFICATE", der)
	certPEM, keyPEM := p.leaf(t, "registry", x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")})
	p.serverCert, err = tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	return p
}

func (p *pki) write(t *testing.T, name, typ string, der []byte) string {
	path := filepath.Join(p.dir, name)
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600))
	return path
}

func (p *pki) leaf(t *testing.T, cn string, usage x509.ExtKeyUsage, ips []net.IP) ([]byte, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: ips}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.caKey)
	require.NoError(t, err)
	kder, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

func (p *pki) client(t *testing.T, cn string) (string, string) {
	c, k := p.leaf(t, cn, x509.ExtKeyUsageClientAuth, nil)
	cf, kf := filepath.Join(p.dir, cn+".crt"), filepath.Join(p.dir, cn+".key")
	require.NoError(t, os.WriteFile(cf, c, 0o600))
	require.NoError(t, os.WriteFile(kf, k, 0o600))
	return cf, kf
}

// mtlsRegistry serves capabilities and a download only to a client certificate of the test CA and records the identity it saw.
func mtlsRegistry(t *testing.T, p *pki, seen *[]string) *httptest.Server {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seen = append(*seen, r.TLS.PeerCertificates[0].Subject.CommonName)
		switch r.URL.Path {
		case "/api/v1/capabilities":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"download":true,"resolve":true}`))
		case "/dl/skill.tgz":
			_, _ = w.Write([]byte("package-bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
	pool := x509.NewCertPool()
	pool.AddCert(p.ca)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{p.serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestSkillForgeRegistryPresentsTheConfiguredClientIdentity(t *testing.T) {
	p := newPKI(t)
	var seen []string
	srv := mtlsRegistry(t, p, &seen)
	cert, key := p.client(t, "registry-read")
	cfg := &config.Config{Registries: map[string]config.RegistryConfig{"sf": {Type: "skillforge", URL: srv.URL,
		TLS: config.TLSConfig{CAFile: p.caFile, CertFile: cert, KeyFile: key}}}}
	reg, err := registry.New("sf", cfg)
	require.NoError(t, err)
	caps, err := reg.Capabilities(context.Background())
	require.NoError(t, err)
	require.True(t, caps.Download)
	require.Equal(t, []string{"registry-read"}, seen)
}

func TestARegistryRequiringMTLSRefusesSkpmWithoutTheIdentity(t *testing.T) {
	p := newPKI(t)
	var seen []string
	srv := mtlsRegistry(t, p, &seen)
	cfg := &config.Config{Registries: map[string]config.RegistryConfig{"sf": {Type: "skillforge", URL: srv.URL, TLS: config.TLSConfig{CAFile: p.caFile}}}}
	reg, err := registry.New("sf", cfg)
	require.NoError(t, err)
	_, err = reg.Capabilities(context.Background())
	require.Error(t, err)
	require.Empty(t, seen, "no request may reach the handler without a client certificate")
}

func TestTheServerIsVerifiedAgainstTheConfiguredCAOnly(t *testing.T) {
	p, other := newPKI(t), newPKI(t)
	var seen []string
	srv := mtlsRegistry(t, p, &seen)
	cert, key := p.client(t, "registry-read")
	cfg := &config.Config{Registries: map[string]config.RegistryConfig{"sf": {Type: "skillforge", URL: srv.URL,
		TLS: config.TLSConfig{CAFile: other.caFile, CertFile: cert, KeyFile: key, InsecureSkipVerify: true}}}}
	reg, err := registry.New("sf", cfg)
	require.NoError(t, err)
	_, err = reg.Capabilities(context.Background())
	require.Error(t, err, "a server certificate of another CA is refused, insecure_skip_verify is never honoured")
	require.Empty(t, seen)
}

func TestInvalidTLSMaterialIsAConfigurationError(t *testing.T) {
	p := newPKI(t)
	cert, key := p.client(t, "registry-read")
	empty := filepath.Join(t.TempDir(), "empty.pem")
	require.NoError(t, os.WriteFile(empty, []byte("not pem"), 0o600))
	for name, rc := range map[string]config.RegistryConfig{
		"cert without key": {Type: "skillforge", URL: "https://127.0.0.1:1", TLS: config.TLSConfig{CertFile: cert}},
		"key without cert": {Type: "skillforge", URL: "https://127.0.0.1:1", TLS: config.TLSConfig{KeyFile: key}},
		"cert over http":   {Type: "skillforge", URL: "http://127.0.0.1:1", TLS: config.TLSConfig{CertFile: cert, KeyFile: key}},
		"ca not pem":       {Type: "generic-http", URL: "https://127.0.0.1:1", TLS: config.TLSConfig{CAFile: empty}},
		"key mismatch":     {Type: "skillforge", URL: "https://127.0.0.1:1", TLS: config.TLSConfig{CertFile: cert, KeyFile: p.caFile}},
	} {
		_, err := registry.New("sf", &config.Config{Registries: map[string]config.RegistryConfig{"sf": rc}})
		require.Error(t, err, name)
		require.True(t, strings.Contains(err.Error(), `registry "sf"`), name)
	}
}

func TestLockfileDownloadsUseTheSourceRegistrysIdentity(t *testing.T) {
	p := newPKI(t)
	var seen []string
	srv := mtlsRegistry(t, p, &seen)
	cert, key := p.client(t, "registry-read")
	hc, err := registry.ClientFor("sf", config.RegistryConfig{URL: srv.URL, TLS: config.TLSConfig{CAFile: p.caFile, CertFile: cert, KeyFile: key}})
	require.NoError(t, err)
	sl := lockfile.SkillLock{Name: "s", Version: "1.0.0", Source: "sf", DownloadURL: srv.URL + "/dl/skill.tgz"}
	art := &registry.ResolvedArtifact{Name: "s", Version: "1.0.0", DownloadURL: sl.DownloadURL}
	var buf bytes.Buffer
	require.NoError(t, installer.BuildRegistryFromLock(sl, hc).Download(context.Background(), art, &buf))
	require.Equal(t, "package-bytes", buf.String())
	require.Equal(t, []string{"registry-read"}, seen)
	// without the source's client the default client has no identity: refused before the handler
	require.Error(t, installer.BuildRegistryFromLock(sl, nil).Download(context.Background(), art, &bytes.Buffer{}))
	require.Equal(t, []string{"registry-read"}, seen)
}
