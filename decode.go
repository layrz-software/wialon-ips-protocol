package wialonips

import (
	"bytes"
	"fmt"
	"strings"
)

// Decode decodes one frame, as produced by Framer, into a Packet. The result
// is a pointer to the concrete packet type (*Login, *Data, ...). Compressed
// containers are inflated transparently, and a text packet without its
// trailing "\r\n" is accepted (as found inside containers). A line that does
// not start with '#' is a *CustomMessage.
//
// Once the packet type is known every failure is a *DecodeError, which Reject
// turns into the negative acknowledgement to send. A failed checksum matches
// ErrBadCRC. Decode never panics on malformed input.
func Decode(frame []byte, opts ...Option) (Packet, error) {
	o := newOptions(opts)
	if IsCompressed(frame) {
		inner, err := Decompress(frame, o.maxSize)
		if err != nil {
			return nil, err
		}
		if IsCompressed(inner) {
			return nil, fmt.Errorf("%w: nested compressed container", ErrBadStructure)
		}
		frame = inner
	}
	return decodeText(frame, o)
}

// dec carries the state of one decode.
type dec struct {
	o     options
	block BlockIndex
}

// decodeText decodes an uncompressed packet.
func decodeText(b []byte, o options) (Packet, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: empty frame", ErrTruncated)
	}
	header, bin := b, []byte(nil)
	if i := bytes.Index(b, crlf); i >= 0 {
		header, bin = b[:i], b[i+2:]
	}
	line := string(header)
	if strings.ContainsAny(line, "\r\n") {
		return nil, fmt.Errorf("%w: stray CR or LF in packet", ErrBadStructure)
	}
	if line == "" {
		return nil, fmt.Errorf("%w: empty line", ErrBadStructure)
	}
	if line[0] != '#' {
		if len(bin) > 0 {
			return nil, fmt.Errorf("%w: data after custom message", ErrTrailingData)
		}
		return &CustomMessage{Text: line}, nil
	}
	t, body, ok := splitHeader(line)
	if !ok {
		return nil, fmt.Errorf("%w: malformed packet header %q", ErrBadStructure, truncate(line))
	}
	info, known := typeTable[t]
	if !known {
		return nil, fmt.Errorf("%w: %q", ErrUnknownType, string(t))
	}
	d := &dec{o: o, block: BlockNA}
	p, err := d.decode(t, info, body, bin)
	if err != nil {
		return nil, newDecodeError(t, d.block, err)
	}
	return p, nil
}

// truncate shortens s for error messages.
func truncate(s string) string {
	if len(s) > 32 {
		return s[:32] + "..."
	}
	return s
}

// decode dispatches on the packet type.
func (d *dec) decode(t Type, info typeInfo, body string, bin []byte) (Packet, error) {
	if info.binIdx < 0 && len(bin) > 0 {
		return nil, fmt.Errorf("%w: %d bytes after %s packet", ErrTrailingData, len(bin), t)
	}
	if info.binIdx >= 0 {
		d.peekBlock(t, body)
	}
	switch t {
	case TypeLogin:
		return d.login(body)
	case TypeShortData:
		return d.shortData(body)
	case TypeData:
		return d.data(body)
	case TypeBlackBox:
		return d.blackBox(body)
	case TypeDriverMessage:
		return d.driverMessage(body)
	case TypePing:
		return emptyBody(body, &Ping{})
	case TypeQuerySnapshot:
		return emptyBody(body, &QuerySnapshot{})
	case TypePingAck:
		return emptyBody(body, &PingAck{})
	case TypeSnapshot, TypeUploadFirmware, TypeUploadConfig, TypeDDDBlock:
		return d.binary(t, body, bin)
	case TypeDDDInfo:
		return d.dddInfo(body)
	case TypeLiveStream, TypePlayback, TypeVideoFile:
		return d.video(t, info, body, bin)
	}
	if isAck(t) {
		return d.ack(t, body)
	}
	return d.command(t, body)
}

// emptyBody returns p when body is empty.
func emptyBody(body string, p Packet) (Packet, error) {
	if body != "" {
		return nil, fmt.Errorf("%w: %s packet takes no fields", ErrBadStructure, p.Type())
	}
	return p, nil
}

// allow checks a detected version against the WithVersion option.
func (d *dec) allow(v Version) error {
	if d.o.version != VersionAuto && d.o.version != v {
		return fmt.Errorf("%w: packet is IPS %s, expected %s", ErrBadStructure, v, d.o.version)
	}
	return nil
}

// fields splits a header into ';' fields and detects the version by field
// count: n11 fields is IPS 1.1 and n20 fields (the last being the CRC) is IPS
// 2.0; -1 means the packet does not exist in that version. The CRC is checked
// against the text before it (crcText) or against bin (crcBin) and removed.
func (d *dec) fields(body string, n11, n20 int, mode crcMode, bin []byte) ([]string, Version, error) {
	f := strings.Split(body, ";")
	var v Version
	switch len(f) {
	case n11:
		v = Version11
	case n20:
		v = Version20
	default:
		if d.o.version == Version11 && n11 < 0 || d.o.version == Version20 && n20 < 0 {
			return nil, 0, fmt.Errorf("%w: packet does not exist in IPS %s", ErrUnsupportedVersion, d.o.version)
		}
		return nil, 0, fmt.Errorf("%w: %d fields", ErrBadStructure, len(f))
	}
	if err := d.allow(v); err != nil {
		return nil, 0, err
	}
	if v == Version11 {
		return f, v, nil
	}
	crc := f[len(f)-1]
	f = f[:len(f)-1]
	covered := bin
	if mode == crcText {
		covered = []byte(body[:len(body)-len(crc)])
	}
	return f, v, checkCRC(crc, covered)
}

// peekBlock records the block index of a binary packet before its checksum
// is verified, so that a negative acknowledgement can name the block.
func (d *dec) peekBlock(t Type, body string) {
	idx := 1
	if t == TypeDDDBlock {
		idx = 2
	} else if t != TypeSnapshot {
		return
	}
	if f := strings.Split(body, ";"); idx < len(f) {
		if n, err := parseUint(f[idx]); err == nil {
			d.block = BlockIndex(n)
		}
	}
}
