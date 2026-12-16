package main

import (
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"sync"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// rawLog appends raw frames, hex-encoded one per line, to a file so that real
// traffic can be turned into fixtures. A nil *rawLog discards everything.
type rawLog struct {
	mu sync.Mutex
	f  *os.File
}

// openRawLog opens (creating if needed) path for appending.
func openRawLog(path string) (*rawLog, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // the path is a command-line flag chosen by the operator
	if err != nil {
		return nil, err
	}
	return &rawLog{f: f}, nil
}

// Write appends one frame.
func (r *rawLog) Write(frame []byte) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.f.WriteString(strings.ToUpper(hex.EncodeToString(frame)) + "\n")
	return err
}

// Close closes the file.
func (r *rawLog) Close() error {
	if r == nil {
		return nil
	}
	return r.f.Close()
}

// describeFrame renders a raw frame for the log: the text part with %q and the
// binary or compressed part as hex.
func describeFrame(frame []byte) string {
	if wialonips.IsCompressed(frame) {
		s := "compressed hex=" + hex.EncodeToString(frame)
		if inner, err := wialonips.Decompress(frame, wialonips.DefaultMaxFrame); err == nil {
			s += "\n  inflated: " + quote(inner)
		}
		return s
	}
	if i := strings.Index(string(frame), "\r\n"); i >= 0 && i+2 < len(frame) {
		return quote(frame[:i+2]) + " bin hex=" + hex.EncodeToString(frame[i+2:])
	}
	return quote(frame)
}

// quote renders b as a Go-quoted string.
func quote(b []byte) string { return strconv.Quote(string(b)) }
