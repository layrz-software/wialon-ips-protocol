package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// testImage is 120 bytes: three blocks of 50, 50 and 20 bytes.
var testImage = bytes.Repeat([]byte("\xff\xd8;\r\n#"), 20)

// runAgainst runs the client against s with the given extra arguments and
// returns its error. A short stay and ping period keep the tests fast.
func runAgainst(t *testing.T, s *fakeServer, args ...string) error {
	t.Helper()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	base := []string{"-addr", s.addr(), "-id", "unit-1", "-pass", "secret", "-stay", "0", "-timeout", "2s", "-block", "50"}
	cfg, err := parseClientFlags(append(base, args...), io.Discard)
	if err != nil {
		t.Fatalf("parseClientFlags: %v", err)
	}
	cfg.pingEvery = 40 * time.Millisecond
	return runClient(context.Background(), cfg)
}

// writeImage stores testImage in a temp file and returns its path.
func writeImage(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "photo.jpg")
	if err := os.WriteFile(path, testImage, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// types lists the wire type of each packet.
func types(ps []wialonips.Packet) []wialonips.Type {
	out := make([]wialonips.Type, len(ps))
	for i, p := range ps {
		out[i] = p.Type()
	}
	return out
}

func TestClientFullScenario(t *testing.T) {
	for version, wantVersion := range map[string]wialonips.Version{"2.0": wialonips.Version20, "1.1": wialonips.Version11} {
		t.Run("IPS "+version, func(t *testing.T) {
			s := newFakeServer(t)
			if err := runAgainst(t, s, "-version", version, "-image", writeImage(t), "-text", "hello driver"); err != nil {
				t.Fatalf("client failed: %v", err)
			}

			got := s.packets()
			want := []wialonips.Type{"L", "SD", "D", "B", "P", "M", "I", "I", "I"}
			if !reflect.DeepEqual(types(got), want) {
				t.Fatalf("received %v, want %v", types(got), want)
			}

			login := got[0].(*wialonips.Login)
			if login.ID != "unit-1" || login.Password != "secret" || login.Version != wantVersion {
				t.Errorf("login = %+v", login)
			}
			d := got[2].(*wialonips.Data)
			if d.HDOP.Value != 0.9 || d.Inputs.Value != 1 || !d.Outputs.Valid || !reflect.DeepEqual(d.ADC, []float64{12.5, 3.3}) || len(d.Params) != 3 {
				t.Errorf("data = %+v", d)
			}
			if p, ok := d.Param("test_text"); !ok || p.Text != "hello from wialonips" {
				t.Errorf("test_text = %+v", p)
			}
			box := got[3].(*wialonips.BlackBox)
			if len(box.Records) != 3 {
				t.Fatalf("black box has %d records", len(box.Records))
			}
			for i, kind := range []string{"D", "D", "SD"} {
				if string(box.Records[i].Type()) != kind {
					t.Errorf("record %d is %s, want %s", i, box.Records[i].Type(), kind)
				}
			}
			if m := got[5].(*wialonips.DriverMessage); m.Text != "hello driver" {
				t.Errorf("message = %q", m.Text)
			}
			var img []byte
			for i, p := range got[6:] {
				b := p.(*wialonips.Snapshot)
				if b.Index != i || b.Count != 2 || b.Name != "photo.jpg" {
					t.Errorf("block %d = %d/%d %q", i, b.Index, b.Count, b.Name)
				}
				img = append(img, b.Data...)
			}
			if !bytes.Equal(img, testImage) {
				t.Error("server did not receive the original image")
			}
		})
	}
}

func TestClientSkipsAndSelectsSteps(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []wialonips.Type
	}{
		{"image and message skipped", nil, []wialonips.Type{"L", "SD", "D", "B", "P"}},
		{"only login and ping", []string{"-steps", "login,ping"}, []wialonips.Type{"L", "P"}},
		{"custom order", []string{"-steps", "login, D ,sd"}, []wialonips.Type{"L", "D", "SD"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newFakeServer(t)
			if err := runAgainst(t, s, tc.args...); err != nil {
				t.Fatal(err)
			}
			if got := types(s.packets()); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("received %v, want %v", got, tc.want)
			}
		})
	}
}

func TestClientLoginRejected(t *testing.T) {
	s := newFakeServer(t)
	s.loginCode = wialonips.LoginBadPassword
	err := runAgainst(t, s)
	if err == nil || !strings.Contains(err.Error(), "login") {
		t.Fatalf("error = %v, want a login failure", err)
	}
	if got := types(s.packets()); !reflect.DeepEqual(got, []wialonips.Type{"L"}) {
		t.Errorf("client kept going after a rejected login: %v", got)
	}
}

func TestClientImageAbortsOnFailureCode(t *testing.T) {
	s := newFakeServer(t)
	s.nackBlock = true
	err := runAgainst(t, s, "-image", writeImage(t), "-steps", "login,image")
	if err == nil || !strings.Contains(err.Error(), "image") {
		t.Fatalf("error = %v, want an image failure", err)
	}
	if got := types(s.packets()); !reflect.DeepEqual(got, []wialonips.Type{"L", "I", "I"}) {
		t.Errorf("received %v, want the transfer to stop after block 1", got)
	}
}

func TestClientReplyTimeout(t *testing.T) {
	s := newFakeServer(t)
	s.silent = true
	err := runAgainst(t, s, "-timeout", "100ms", "-steps", "login")
	if err == nil || !strings.Contains(err.Error(), "login") {
		t.Fatalf("error = %v, want a timeout while logging in", err)
	}
}

func TestClientStayHandlesServerCommands(t *testing.T) {
	s := newFakeServer(t)
	s.pushAtPing = 2 // the step ping is #1, the first keep-alive is #2
	err := runAgainst(t, s, "-image", writeImage(t), "-steps", "login,ping", "-stay", "600ms")
	if err != nil {
		t.Fatal(err)
	}
	got := types(s.packets())
	if got[0] != "L" || got[1] != "P" {
		t.Fatalf("received %v", got)
	}
	count := map[wialonips.Type]int{}
	for _, ty := range got {
		count[ty]++
	}
	if count["P"] < 3 {
		t.Errorf("only %d pings, want keep-alives during the stay", count["P"])
	}
	if count["AM"] != 1 {
		t.Errorf("driver message acknowledged %d times, want 1", count["AM"])
	}
	if count["I"] != 3 {
		t.Errorf("answered QI with %d blocks, want 3", count["I"])
	}
}

func TestClientStayQueryWithoutImage(t *testing.T) {
	s := newFakeServer(t)
	s.pushAtPing = 2
	if err := runAgainst(t, s, "-steps", "login,ping", "-stay", "400ms"); err != nil {
		t.Fatal(err)
	}
	for _, ty := range types(s.packets()) {
		if ty == "I" {
			t.Error("sent an image although -image was not given")
		}
	}
}

func TestClientConnectionRefused(t *testing.T) {
	s := newFakeServer(t)
	_ = s.ln.Close() // nothing listens any more
	if err := runAgainst(t, s); err == nil {
		t.Error("expected a connection error")
	}
}

func TestClientInterrupted(t *testing.T) {
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	s := newFakeServer(t)
	cfg, err := parseClientFlags([]string{"-addr", s.addr(), "-id", "u", "-stay", "1m", "-steps", "login"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(150*time.Millisecond, cancel)
	if err := runClient(ctx, cfg); err != nil {
		t.Errorf("interrupt during the stay should end cleanly, got %v", err)
	}
}

func TestParseClientFlags(t *testing.T) {
	bad := [][]string{
		{},
		{"-addr", "h:1"},
		{"-id", "x"},
		{"-addr", "h:1", "-id", "x", "-version", "3.0"},
		{"-addr", "h:1", "-id", "x", "-steps", "login,bogus"},
		{"-addr", "h:1", "-id", "x", "-steps", ","},
		{"-addr", "h:1", "-id", "x", "-block", "0"},
		{"-addr", "h:1", "-id", "x", "-timeout", "0s"},
		{"-addr", "h:1", "-id", "x", "-nope"},
	}
	for _, args := range bad {
		if _, err := parseClientFlags(args, io.Discard); err == nil {
			t.Errorf("parseClientFlags(%v) succeeded", args)
		}
	}
	if _, err := parseClientFlags([]string{"-h"}, io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("-h error = %v", err)
	}

	cfg, err := parseClientFlags([]string{"-addr", "h:1", "-id", "x"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.version != wialonips.Version20 || cfg.block != wialonips.DefaultSnapshotBlockSize || cfg.stay != time.Minute ||
		cfg.timeout != 15*time.Second || cfg.lat != 8.9824 || cfg.lon != -79.5199 || len(cfg.steps) != 7 {
		t.Errorf("defaults = %+v", cfg)
	}
}

func TestSummarize(t *testing.T) {
	tests := []struct{ name, frame, want string }{
		{"text", "#P#\r\n", `"#P#\r\n"`},
		{"binary part hidden", "#I#3;0;0;t;d;n\r\nABC", `"#I#3;0;0;t;d;n\r\n" <3 bytes>`},
		{"compressed", "\xff\x01\x00x", "<4 bytes compressed>"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := summarize([]byte(tc.frame)); got != tc.want {
				t.Errorf("summarize = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestDescribeReply(t *testing.T) {
	tests := []struct {
		p    wialonips.Packet
		ok   bool
		want string
	}{
		{wialonips.NewLoginAck(wialonips.LoginOK), true, "unit authorized"},
		{wialonips.NewLoginAck(wialonips.LoginBadPassword), false, "password"},
		{wialonips.NewLoginAck("77"), false, "unknown code"},
		{wialonips.NewShortDataAck(wialonips.ShortDataBadTime), false, "time"},
		{wialonips.NewDataAck(wialonips.DataBadADC), false, "ADC"},
		{wialonips.NewBlackBoxAck(3), true, "records=3"},
		{&wialonips.BlackBoxAck{BadCRC: true}, false, "checksum"},
		{&wialonips.PingAck{}, true, "AP"},
		{wialonips.NewDriverMessageAck(wialonips.ReplyOK), true, "received"},
		{wialonips.NewSnapshotAck(wialonips.BlockNone, wialonips.ReplyOK), true, "final"},
		{wialonips.NewSnapshotAck(wialonips.BlockNA, wialonips.ReplyError), false, "NA"},
		{wialonips.NewSnapshotAck(2, wialonips.ReplyOK), true, "block=2"},
		{&wialonips.QuerySnapshot{}, false, ""},
	}
	for _, tc := range tests {
		text, ok := describeReply(tc.p)
		if ok != tc.ok || !strings.Contains(text, tc.want) {
			t.Errorf("describeReply(%T) = %q, %v; want %q, %v", tc.p, text, ok, tc.want, tc.ok)
		}
	}
}
