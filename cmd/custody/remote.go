package main

import (
	"context"
	"flag"
	"time"

	"github.com/angadv12/custody/internal/signer"
)

// remoteTimeout bounds one daemon call. a hook that never answers would hang the
// host, and the host may then run the tool anyway
const remoteTimeout = 30 * time.Second

type remote struct{ socket, token *string }

func remoteFlags(fs *flag.FlagSet) remote {
	// the environment is read later and not used as a default, because -h prints
	// defaults and a token must not end up in a terminal log
	return remote{
		socket: fs.String("socket", "", "signing daemon socket, or CUSTODY_SOCKET"),
		token:  fs.String("token", "", "bearer token for the daemon, or CUSTODY_TOKEN"),
	}
}

// client returns nil when no daemon is configured and keys are local
func (r remote) client() *signer.Client {
	socket := *r.socket
	if socket == "" {
		socket = envOr("CUSTODY_SOCKET", "")
	}
	if socket == "" {
		return nil
	}
	token := *r.token
	if token == "" {
		token = envOr("CUSTODY_TOKEN", "")
	}
	return signer.NewClient(socket, token)
}

func remoteContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), remoteTimeout)
}
