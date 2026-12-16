package wialonips

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"
)

// crlf terminates every text packet.
var crlf = []byte("\r\n")

// Framer splits a TCP byte stream into whole frames. A frame is either a text
// line ("#TYPE#...\r\n") followed by the binary part declared in its header
// (snapshot, firmware, configuration, DDD block and video packets), a custom
// message line, or a compressed container (0xFF, length, zlib data) which
// Decode inflates transparently.
type Framer struct {
	maxFrame int
	badData  []byte
}

// NewFramer returns a Framer rejecting frames larger than maxFrame bytes
// (binary part included). A bufio.Scanner using it needs sc.Buffer with a
// maximum of at least maxFrame.
func NewFramer(maxFrame int) *Framer {
	return &Framer{maxFrame: maxFrame}
}

// Split implements bufio.SplitFunc. It waits for more data while a frame is
// incomplete, and fails with ErrFrameTooLarge for an oversized one,
// ErrBadLength for an unreadable length and ErrTruncated for a stream that
// ends mid-frame. Returned tokens are whole frames, ready for Decode.
func (f *Framer) Split(data []byte, atEOF bool) (int, []byte, error) {
	if len(data) == 0 {
		return 0, nil, nil
	}
	if data[0] == containerHead {
		return f.splitContainer(data, atEOF)
	}
	end := bytes.Index(data, crlf)
	if end < 0 {
		if len(data) >= f.maxFrame {
			return 0, nil, f.fail(data, fmt.Errorf("%w: no terminator within %d bytes", ErrFrameTooLarge, f.maxFrame))
		}
		return f.more(data, atEOF, "line without \\r\\n")
	}
	total := int64(end + 2)
	if data[0] == '#' {
		n, err := binarySize(string(data[:end]))
		if err != nil {
			return 0, nil, f.fail(data, err)
		}
		total += n
	}
	if total > int64(f.maxFrame) {
		return 0, nil, f.fail(data, fmt.Errorf("%w: %d bytes, max %d", ErrFrameTooLarge, total, f.maxFrame))
	}
	if int64(len(data)) < total {
		return f.more(data, atEOF, fmt.Sprintf("have %d of %d bytes", len(data), total))
	}
	return int(total), data[:total], nil
}

// splitContainer frames a compressed container.
func (f *Framer) splitContainer(data []byte, atEOF bool) (int, []byte, error) {
	if len(data) < 3 {
		return f.more(data, atEOF, "container header")
	}
	n := int(data[1]) | int(data[2])<<8
	if n == 0 {
		return 0, nil, f.fail(data, fmt.Errorf("%w: empty compressed container", ErrBadLength))
	}
	total := n + 3
	if total > f.maxFrame {
		return 0, nil, f.fail(data, fmt.Errorf("%w: %d bytes, max %d", ErrFrameTooLarge, total, f.maxFrame))
	}
	if len(data) < total {
		return f.more(data, atEOF, fmt.Sprintf("have %d of %d bytes", len(data), total))
	}
	return total, data[:total], nil
}

// more asks for more data, or fails with ErrTruncated at end of stream.
func (f *Framer) more(data []byte, atEOF bool, what string) (int, []byte, error) {
	if atEOF {
		return 0, nil, f.fail(data, fmt.Errorf("%w: %s", ErrTruncated, what))
	}
	return 0, nil, nil
}

// SplitFunc returns Split as a bufio.SplitFunc.
func (f *Framer) SplitFunc() bufio.SplitFunc { return f.Split }

// BadData returns the buffered bytes that caused the last framing error.
func (f *Framer) BadData() []byte { return f.badData }

func (f *Framer) fail(data []byte, err error) error {
	f.badData = data
	return err
}

// splitHeader splits a header line ("#TYPE#body", no CRLF) into the type and
// the body.
func splitHeader(line string) (Type, string, bool) {
	if len(line) < 3 || line[0] != '#' {
		return "", "", false
	}
	i := strings.IndexByte(line[1:], '#')
	if i < 1 || i > 3 {
		return "", "", false
	}
	return Type(line[1 : 1+i]), line[i+2:], true
}

// binarySize returns the size of the binary part declared by a header line,
// 0 for packets without one or whose type is unknown (Decode reports those).
func binarySize(line string) (int64, error) {
	t, body, ok := splitHeader(line)
	if !ok {
		return 0, nil
	}
	info, known := typeTable[t]
	if !known || info.binIdx < 0 {
		return 0, nil
	}
	fields := strings.Split(body, ";")
	if info.binIdx >= len(fields) {
		return 0, fmt.Errorf("%w: %s header has no size field", ErrBadLength, t)
	}
	n, err := parseUint(fields[info.binIdx])
	if err != nil {
		return 0, fmt.Errorf("%w: %s binary size: %w", ErrBadLength, t, err)
	}
	return int64(n), nil
}
