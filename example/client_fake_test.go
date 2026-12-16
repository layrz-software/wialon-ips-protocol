package main

import (
	"bufio"
	"net"
	"sync"
	"testing"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// fakeServer is an in-process Wialon IPS server built from Decode and Acks. It
// records every packet it receives and can be told to misbehave.
type fakeServer struct {
	ln net.Listener

	// loginCode replaces the AL code when set.
	loginCode wialonips.Code
	// nackBlock makes the server answer snapshot block 1 with "AI 1;0" when true.
	nackBlock bool
	// silent makes the server read but never reply.
	silent bool
	// pushAtPing sends a driver message and QI after the n-th ping (0: never).
	pushAtPing int

	mu    sync.Mutex
	got   []wialonips.Packet
	pings int
	wg    sync.WaitGroup
}

// newFakeServer listens on a free localhost port and serves one connection at
// a time until the test ends.
func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeServer{ln: ln}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.serve(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

// addr returns the listening address.
func (s *fakeServer) addr() string { return s.ln.Addr().String() }

// packets returns a copy of the packets received so far.
func (s *fakeServer) packets() []wialonips.Packet {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]wialonips.Packet(nil), s.got...)
}

// serve handles one connection.
func (s *fakeServer) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 4096), wialonips.DefaultMaxFrame)
	sc.Split(wialonips.NewFramer(wialonips.DefaultMaxFrame).SplitFunc())

	version := wialonips.VersionAuto
	for sc.Scan() {
		p, err := wialonips.Decode(sc.Bytes(), wialonips.WithVersion(version))
		var replies []wialonips.Packet
		if err != nil {
			if nak := wialonips.Reject(err); nak != nil {
				replies = append(replies, nak)
			}
		} else {
			replies = s.react(p, &version)
		}
		if s.silent {
			continue
		}
		var out []byte
		for _, r := range replies {
			frame, err := wialonips.Encode(r)
			if err != nil {
				return
			}
			out = append(out, frame...)
		}
		// One write for all replies: the last image block and the final
		// acknowledgement reach the client in the same read.
		if len(out) > 0 {
			if _, err := conn.Write(out); err != nil {
				return
			}
		}
	}
}

// react records p and returns the replies, applying the configured misbehaviour.
func (s *fakeServer) react(p wialonips.Packet, version *wialonips.Version) []wialonips.Packet {
	s.mu.Lock()
	s.got = append(s.got, p)
	if _, ok := p.(*wialonips.Ping); ok {
		s.pings++
	}
	push := s.pushAtPing > 0 && s.pings == s.pushAtPing
	if push {
		s.pushAtPing = 0
	}
	s.mu.Unlock()

	replies := wialonips.Acks(p)
	switch p := p.(type) {
	case *wialonips.Login:
		*version = p.Version
		if s.loginCode != "" {
			replies = []wialonips.Packet{wialonips.NewLoginAck(s.loginCode)}
		}
	case *wialonips.Snapshot:
		if s.nackBlock && p.Index == 1 {
			replies = []wialonips.Packet{wialonips.NewSnapshotAck(1, wialonips.ReplyError)}
		}
	case *wialonips.Ping:
		if push {
			replies = append(replies, &wialonips.DriverMessage{Text: "call the office"}, &wialonips.QuerySnapshot{})
		}
	}
	return replies
}
