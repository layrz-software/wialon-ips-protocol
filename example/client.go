package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// client is one device session against a Wialon IPS endpoint.
type client struct {
	cfg    *clientConfig
	conn   net.Conn
	reader *frameReader
	// image holds the -image file (nil when not given) and imageName its base name.
	image     []byte
	imageName string
	// pending holds the server commands that arrived while waiting for an
	// acknowledgement; the stay phase handles them.
	pending []wialonips.Packet
}

// nackError is a negative acknowledgement from the server. The session is
// still usable after it, except for the login and image steps.
type nackError struct{ text string }

// Error implements error.
func (e *nackError) Error() string { return "server answered with a failure: " + e.text }

// runClientCommand parses the client arguments and runs the session until it
// ends or SIGINT/SIGTERM arrives. A non-nil error makes the process exit 1.
func runClientCommand(args []string) error {
	cfg, err := parseClientFlags(args, os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runClient(ctx, cfg)
}

// runClient connects, runs the configured steps in order, stays connected for
// cfg.stay handling server commands, and reports every failed step.
func runClient(ctx context.Context, cfg *clientConfig) error {
	c := &client{cfg: cfg}
	if cfg.image != "" {
		data, err := os.ReadFile(cfg.image) //nolint:gosec // the path is a command-line flag chosen by the operator
		if err != nil {
			return fmt.Errorf("reading image: %w", err)
		}
		c.image, c.imageName = data, filepath.Base(cfg.image)
	}

	dialer := net.Dialer{Timeout: cfg.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", cfg.addr)
	if err != nil {
		return fmt.Errorf("connecting: %w", err)
	}
	defer func() { _ = conn.Close() }()
	log.Printf("connected to %s as %q (IPS %s)", conn.RemoteAddr(), cfg.id, cfg.version) //nolint:gosec // values come from the operator's own command line
	c.conn, c.reader = conn, newFrameReader(conn)

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close() // unblocks any pending read
		case <-done:
		}
	}()

	failed, completed := c.runSteps(ctx)
	if completed && ctx.Err() == nil {
		if err := c.stay(ctx); err != nil {
			log.Printf("stay: FAILED: %v", err)
			failed = append(failed, "stay")
		}
	}
	switch {
	case len(failed) > 0:
		return fmt.Errorf("failed steps: %v", failed)
	case !completed:
		return errors.New("steps did not finish")
	}
	log.Print("all steps succeeded")
	return nil
}
