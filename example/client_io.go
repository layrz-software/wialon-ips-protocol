package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// frameReader reads whole frames from a connection through a Framer. Bytes
// that belong to the next frame stay buffered, so several frames arriving in
// one read are returned one by one, and a read timeout loses nothing.
type frameReader struct {
	conn   net.Conn
	framer *wialonips.Framer
	buf    []byte
	tmp    []byte
}

// newFrameReader returns a frameReader for conn.
func newFrameReader(conn net.Conn) *frameReader {
	return &frameReader{
		conn:   conn,
		framer: wialonips.NewFramer(wialonips.DefaultMaxFrame),
		tmp:    make([]byte, 32*1024),
	}
}

// next returns the next whole frame, waiting at most timeout for more bytes
// whenever the buffered ones do not complete a frame. A timeout is reported as
// an error matching os.ErrDeadlineExceeded.
func (r *frameReader) next(timeout time.Duration) ([]byte, error) {
	for {
		adv, tok, err := r.framer.Split(r.buf, false)
		if err != nil {
			return nil, fmt.Errorf("framing: %w", err)
		}
		if tok != nil {
			frame := append([]byte(nil), tok...)
			r.buf = r.buf[adv:]
			return frame, nil
		}
		if err := r.conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return nil, err
		}
		n, err := r.conn.Read(r.tmp)
		r.buf = append(r.buf, r.tmp[:n]...)
		if err != nil && n == 0 {
			return nil, err
		}
	}
}

// isTimeout reports whether err is a read deadline expiring.
func isTimeout(err error) bool { return errors.Is(err, os.ErrDeadlineExceeded) }

// summarize renders a raw frame for the log with %q, replacing any binary
// part by its size so that images and firmware are not dumped.
func summarize(frame []byte) string {
	if wialonips.IsCompressed(frame) {
		return fmt.Sprintf("<%d bytes compressed>", len(frame))
	}
	if i := strings.Index(string(frame), "\r\n"); i >= 0 && i+2 < len(frame) {
		return fmt.Sprintf("%s <%d bytes>", strconv.Quote(string(frame[:i+2])), len(frame)-i-2)
	}
	return strconv.Quote(string(frame))
}

// send encodes p for the session version, logs the raw frame and writes it.
func (c *client) send(p wialonips.Packet) error {
	frame, err := wialonips.Encode(p, wialonips.WithVersion(c.cfg.version))
	if err != nil {
		return fmt.Errorf("encoding %T: %w", p, err)
	}
	log.Printf("-> %s", summarize(frame))
	if err := c.conn.SetWriteDeadline(time.Now().Add(c.cfg.timeout)); err != nil {
		return err
	}
	if _, err := c.conn.Write(frame); err != nil {
		return fmt.Errorf("sending %T: %w", p, err)
	}
	return nil
}

// readFrame reads and logs the next raw frame, waiting at most d.
func (c *client) readFrame(d time.Duration) ([]byte, error) {
	frame, err := c.reader.next(d)
	if err != nil {
		return nil, err
	}
	log.Printf("<- %s", summarize(frame))
	return frame, nil
}

// decode decodes and logs a received frame.
func (c *client) decode(frame []byte) (wialonips.Packet, error) {
	p, err := wialonips.Decode(frame, wialonips.WithVersion(c.cfg.version))
	if err != nil {
		log.Printf("   decode error: %v", err)
		return nil, err
	}
	if text, ok := describeReply(p); text != "" {
		verdict := "success"
		if !ok {
			verdict = "FAILURE"
		}
		log.Printf("   decoded: %s => %s", text, verdict)
	} else {
		printPacket("server", p)
	}
	return p, nil
}

// recv reads and decodes the next frame using the per-reply timeout.
func (c *client) recv() (wialonips.Packet, error) {
	frame, err := c.readFrame(c.cfg.timeout)
	if err != nil {
		return nil, err
	}
	return c.decode(frame)
}

// await returns the next received packet of type T. Any other packet that
// arrives meanwhile is a server command: it is queued for the stay phase.
func await[T wialonips.Packet](c *client) (T, error) {
	var zero T
	for {
		p, err := c.recv()
		if err != nil {
			return zero, fmt.Errorf("waiting for %T: %w", zero, err)
		}
		if t, ok := p.(T); ok {
			return t, nil
		}
		log.Printf("   unexpected %T while waiting for %T: queued", p, zero)
		c.pending = append(c.pending, p)
	}
}

// exchange sends p and waits for the reply of type T.
func exchange[T wialonips.Packet](c *client, p wialonips.Packet) (T, error) {
	if err := c.send(p); err != nil {
		var zero T
		return zero, err
	}
	return await[T](c)
}
