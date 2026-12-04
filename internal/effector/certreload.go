package effector

import (
	"crypto/tls"
	"fmt"
	"os"
	"sync"

	"github.com/hashicorp/go-hclog"
)

// certReloader serves the listener's certificate and reloads the pair when either file
// changes (modification time or size), so a certificate renewed in place (cert-manager
// rewriting a mounted secret) is served without a restart. Each handshake checks the files;
// when a reload fails (a half-written pair, say) the last good pair is kept, and the next
// change is tried again.
type certReloader struct {
	certFile, keyFile string
	logger            hclog.Logger

	mu    sync.Mutex
	cert  *tls.Certificate
	stamp string // the files' state at the last load attempt
}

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
	if stamp := filesStamp(c.certFile, c.keyFile); stamp != c.stamp {
		c.stamp = stamp
		cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
		if err != nil {
			c.logger.Warn("Reloading the listener's TLS certificate failed; serving the previous one", "error", err)
		} else {
			c.cert = &cert
			c.logger.Info("Reloaded the listener's TLS certificate")
		}
	}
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
