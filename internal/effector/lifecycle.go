package effector

import (
	"context"
	"fmt"
	"time"
)

// startServices starts what runs next to the plugins: the listener, which keeps running
// through configuration changes (the effector block is locked).
func (r *Runtime) startServices(cfg *Config) error {
	if !r.opts.SkipListenerForTests {
		rc := &Receiver{Deliveries: r, Verifier: r.verifier, Logger: r.logger.Named("listener")}
		if err := rc.Start(cfg); err != nil {
			return fmt.Errorf("effector listener on %s: %w", cfg.Listen, err)
		}
		r.receiver = rc
	}
	return nil
}

// stopServices stops the listener.
func (r *Runtime) stopServices(ctx context.Context) {
	if r.receiver != nil {
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		r.receiver.Shutdown(sctx)
		cancel()
		r.receiver = nil
	}
}
