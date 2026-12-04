package effector

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeSelfSigned writes a self-signed pair for cn to dir/tls.crt and dir/tls.key.
func writeSelfSigned(t *testing.T, dir, cn string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"localhost"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	kder, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600))
}

// servedCN returns the common name of the certificate a new connection to addr is served.
func servedCN(t *testing.T, addr string) string {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // reads the served certificate only
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	return conn.ConnectionState().PeerCertificates[0].Subject.CommonName
}

// TestReceiver_RenewedCertificateIsServed: rewriting the certificate files (as cert-manager
// renews a mounted secret) changes what new connections are served, without a restart; a
// pair that doesn't load keeps the last good one.
func TestReceiver_RenewedCertificateIsServed(t *testing.T) {
	dir := t.TempDir()
	writeSelfSigned(t, dir, "old-cert")
	rc := &Receiver{Deliveries: &fakeDeliveries{}, Verifier: &Verifier{}}
	require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0", TLSCert: filepath.Join(dir, "tls.crt"), TLSKey: filepath.Join(dir, "tls.key")}))
	t.Cleanup(func() { rc.Shutdown(t.Context()) })
	addr := rc.Addr().String()
	assert.Equal(t, "old-cert", servedCN(t, addr))

	writeSelfSigned(t, dir, "renewed-cert")
	assert.Equal(t, "renewed-cert", servedCN(t, addr), "the renewed certificate is served")

	// A half-written renewal: the key no longer matches the certificate.
	keyPEM, err := os.ReadFile(filepath.Join(dir, "tls.key"))
	require.NoError(t, err)
	writeSelfSigned(t, dir, "half-written")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "tls.key"), keyPEM, 0o600))
	assert.Equal(t, "renewed-cert", servedCN(t, addr), "the last good pair is kept")

	// Fixed by the next write: picked up.
	writeSelfSigned(t, dir, "fixed")
	assert.Equal(t, "fixed", servedCN(t, addr))

	// A renewal the agent can't read yet, then a permission fix that changes neither the
	// files' modification time nor their size: picked up by the retry.
	if os.Geteuid() == 0 {
		t.Log("skipping the permission case: root reads unreadable files")
		return
	}
	keyFile := filepath.Join(dir, "tls.key")
	writeSelfSigned(t, dir, "unreadable")
	require.NoError(t, os.Chmod(keyFile, 0o000))
	assert.Equal(t, "fixed", servedCN(t, addr), "the last good pair is kept while the key can't be read")
	require.NoError(t, os.Chmod(keyFile, 0o600))
	deadline := time.Now().Add(5 * time.Second)
	for servedCN(t, addr) != "unreadable" {
		require.True(t, time.Now().Before(deadline), "the pair fixed by chmod is not served")
		time.Sleep(50 * time.Millisecond)
	}
}
