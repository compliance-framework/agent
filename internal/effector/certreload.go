package effector

import (
	"crypto/tls"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/hashicorp/go-hclog"
)

// certReloader serves the listener's certificate and reloads the pair when either file
// changes (modification time or size), so a certificate renewed in place (cert-manager
// rewriting a mounted secret) is served without a restart. Each handshake checks the files;
// when a reload fails (a half-written pair, an unreadable file) the last good pair is kept,
// and the load is tried again at the next change or, if none comes, every
// certRetryInterval: a permission or ownership fix changes neither stamp field.
type certReloader struct {
	certFile, keyFile string
	logger            hclog.Logger

	mu     sync.Mutex
	cert   *tls.Certificate
	stamp  string    // the files' state at the last load attempt
	failed bool      // the last load attempt failed
	tried  time.Time // when it was made
}

// certRetryInterval is how often a failed load is tried again while the files are unchanged.
const certRetryInterval = time.Second

// newCertReloader loads the pair; an error here stops the listener from starting.
func newCertReloader(certFile, keyFile string, logger hclog.Logger) (*certReloader, error) {
	c := &certReloader{certFile: certFile, keyFile: keyFile, logger: logger, stamp: filesStamp(certFile, keyFile)}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	c.cert = &cert
	return c, nil
}

// GetCertificate is the listener's tls.Config.GetCertificate.
func (c *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	stamp := filesStamp(c.certFile, c.keyFile)
	changed := stamp != c.stamp
	if !changed && (!c.failed || time.Since(c.tried) < certRetryInterval) {
		return c.cert, nil
	}
	c.stamp, c.tried = stamp, time.Now()
	cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
	if err != nil {
		if changed || !c.failed {
			c.logger.Warn("Reloading the listener's TLS certificate failed; serving the previous one", "error", err)
		}
		c.failed = true
		return c.cert, nil
	}
	c.cert, c.failed = &cert, false
	c.logger.Info("Reloaded the listener's TLS certificate")
	return c.cert, nil
}

// filesStamp describes the files' modification times and sizes (following symlinks, as a
// mounted secret uses them), or why they can't be read.
func filesStamp(files ...string) string {
	var stamp string
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil {
			stamp += fmt.Sprintf("%s:%v;", f, err)
			continue
		}
		stamp += fmt.Sprintf("%s:%d:%d;", f, fi.ModTime().UnixNano(), fi.Size())
	}
	return stamp
}
