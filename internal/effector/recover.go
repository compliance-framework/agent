package effector

import (
	"fmt"
	"runtime/debug"

	"github.com/hashicorp/go-hclog"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// recovered is called with every panic recoverPanic recovers from, once it is logged. The
// package's tests make it panic again, so a recover never hides a bug from them.
var recovered = func(any) {}

// recoverPanic, deferred at the top of a helper RPC, a plugin call or a long-lived
// goroutine, logs a panic with its stack instead of letting it end the agent and its
// collectors, and sets *err, when err isn't nil, to an Internal error for the RPC's caller.
func recoverPanic(logger hclog.Logger, where string, err *error) {
	v := recover()
	if v == nil {
		return
	}
	logger.Error("Recovered from a panic in the effector runtime; this is a bug, please report it",
		"in", where, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
	if err != nil {
		*err = status.Error(codes.Internal, "internal error")
	}
	recovered(v)
}
