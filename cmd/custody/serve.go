package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/angadv12/custody/internal/policy"
	"github.com/angadv12/custody/internal/signer"
	"github.com/angadv12/custody/internal/workspace"
)

const shutdownGrace = 10 * time.Second

// cmdServe runs the signing daemon until it is told to stop
func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dir := dirFlag(fs)
	keysDir := fs.String("keys-dir", "", "private keys and token hashes, somewhere agents cannot reach (required)")
	socket := fs.String("socket", envOr("CUSTODY_SOCKET", ""), "unix socket to serve on (required)")
	root := fs.String("workspace-root", ".", "project directory; targets outside it are denied")
	witness := fs.String("witness", "", "keep a copy of the latest checkpoint here")
	policyPath := policyFlag(fs)
	auto := fs.Uint64("auto-checkpoint", 0, "checkpoint each time this many entries are recorded, 0 for never")
	bootstrap := fs.Bool("bootstrap", false, "create the workspace if needed and print the supervisor's token")
	caps := fs.String("caps", "fs.write,tool.*", "capabilities held by the root supervisor, for --bootstrap")
	if extra, err := parsePositional(fs, args); err != nil {
		return err
	} else if extra != "" {
		return fmt.Errorf("serve: unexpected argument %q", extra)
	}
	if *keysDir == "" || *socket == "" {
		return errors.New("serve needs --keys-dir and --socket")
	}

	cfg, err := loadPolicy(*policyPath, *root)
	if err != nil {
		return err
	}
	denied, err := deniedKeyPaths(*keysDir, *root)
	if err != nil {
		return err
	}
	cfg.DeniedPaths = append(cfg.DeniedPaths, denied...)
	engine, err := policy.New(cfg)
	if err != nil {
		return err
	}
	srv, err := signer.NewServer(signer.Config{
		WorkspaceDir: *dir, KeysDir: *keysDir, WorkspaceRoot: *root, SocketPath: *socket,
		WitnessPath: *witness, AutoCheckpointEvery: *auto, Policy: engine,
	})
	if err != nil {
		return err
	}
	needed, err := needsBootstrap(*dir, *keysDir)
	if err != nil {
		return err
	}
	if needed && !*bootstrap {
		return fmt.Errorf("%s has no supervisor token yet: pass --bootstrap to create one", *dir)
	}

	// signals are caught before the socket exists, so nothing can stop the
	// daemon without the socket being removed
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// the socket comes first. the token is shown once, so it must not be minted
	// by a daemon that then turns out to be unable to serve
	if err := srv.Start(); err != nil {
		return err
	}
	if needed {
		token, sg, err := srv.Bootstrap(splitList(*caps))
		if err != nil {
			return errors.Join(err, shutdown(srv))
		}
		fmt.Printf("root_key=%s\nbootstrap_token=%s\n", sg.Grant.PublicKey, token)
	} else if *bootstrap {
		fmt.Fprintln(os.Stderr, "custody: already bootstrapped, the supervisor's token is unchanged")
	}
	fmt.Printf("serving %s\n", *socket)

	<-ctx.Done()
	stop() // a second signal ends the process without waiting
	if err := shutdown(srv); err != nil {
		return err
	}
	fmt.Println("stopped")
	return nil
}

func shutdown(srv *signer.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	return srv.Shutdown(ctx)
}

// needsBootstrap reports whether nobody can speak for the supervisor yet, either
// because there is no workspace or because custody init made one and init issues
// no tokens. bootstrapping any later would cut off whoever holds the token
func needsBootstrap(dir, keysDir string) (bool, error) {
	grants, err := workspace.Open(dir).IDs.All()
	if err != nil {
		return false, err
	}
	if len(grants) == 0 {
		return true, nil
	}
	_, err = os.Stat(filepath.Join(keysDir, "tokens.json"))
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	return false, err
}

// deniedKeyPaths names the keys directory in every form a target could take
func deniedKeyPaths(keysDir, root string) ([]string, error) {
	abs, err := filepath.Abs(keysDir)
	if err != nil {
		return nil, err
	}
	real, err := physical(keysDir)
	if err != nil {
		return nil, err
	}
	paths := withRelative([]string{abs, real}, root)
	for i, p := range paths {
		paths[i] = literalGlob(p)
	}
	return paths, nil
}
