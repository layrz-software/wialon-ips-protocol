// Command example is a TCP server that speaks Wialon IPS like a real Wialon
// server: it authorizes devices, decodes every packet, logs the raw frames and
// the decoded result, and replies with the acknowledgements (or the negative
// acknowledgements) a Wialon server would send, so a retranslator keeps sending.
//
// It also has a device client mode that connects to a Wialon IPS endpoint and
// sends every kind of packet, waiting for the acknowledgements.
//
// Usage:
//
//	go run . [serve] -port 25533 [-host 127.0.0.1] [-raw frames.hex]
//	go run . client -addr host:port -id UNIT_ID [-image photo.jpg] [-text msg]
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

// run dispatches on the optional subcommand: "client" runs the device client,
// "serve" (the default, also when the first argument is a flag) runs the server.
func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "client":
			return runClientCommand(args[1:])
		case "serve":
			args = args[1:]
		}
	}
	return runServe(args)
}

// runServe parses the serve flags and serves until SIGINT or SIGTERM.
func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	host := fs.String("host", "", "address to listen on (default: all interfaces)")
	port := fs.Int("port", 25533, "TCP port to listen on")
	rawPath := fs.String("raw", "", "append every raw frame (hex, one per line) to this file")
	_ = fs.Parse(args)

	var raw *rawLog
	if *rawPath != "" {
		var err error
		if raw, err = openRawLog(*rawPath); err != nil {
			return err
		}
		defer func() { _ = raw.Close() }()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, net.JoinHostPort(*host, strconv.Itoa(*port)), raw)
}

// serve listens on addr and handles every connection in its own goroutine. It
// returns when ctx is cancelled, after closing the listener and all open
// connections.
func serve(ctx context.Context, addr string, raw *rawLog) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("listening on %s (Ctrl-C to stop)", ln.Addr())

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		conns = map[net.Conn]struct{}{}
	)

	go func() {
		<-ctx.Done()
		log.Print("shutting down")
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			return err
		}
		mu.Lock()
		conns[conn] = struct{}{}
		mu.Unlock()

		wg.Add(1)
		go func() {
			defer wg.Done()
			handle(conn, raw)
			mu.Lock()
			delete(conns, conn)
			mu.Unlock()
		}()
	}
}
