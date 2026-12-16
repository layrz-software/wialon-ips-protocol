package wialonips

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// Encode serializes p into a frame: "#TYPE#body\r\n" followed by the binary
// part for the packets that have one. The default version is 2.0 (checksums
// included); use WithVersion(Version11) for IPS 1.1, or set Login.Version.
// WithCompression wraps the frame in a compressed container.
//
// A custom message is encoded as its bare text line. Encode returns an error
// matching ErrInvalidPacket when p cannot be represented on the wire (a
// delimiter inside a text field, a value out of range, ...), and
// ErrUnsupportedVersion for the IPS 2.0-only packets T and IT in version 1.1.
func Encode(p Packet, opts ...Option) ([]byte, error) {
	o := newOptions(opts)
	p, err := asPtr(p)
	if err != nil {
		return nil, err
	}
	v := o.wireVersion()
	if l, ok := p.(*Login); ok && l.Version != VersionAuto {
		v = l.Version
	}
	if v != Version11 && v != Version20 {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedVersion, v)
	}
	w, err := build(p, v)
	if err != nil {
		return nil, err
	}
	frame := w.frame()
	if o.compress {
		return compressFrame(frame, p.Type())
	}
	return frame, nil
}

// asPtr turns a Packet value into a pointer so that one type switch handles both.
func asPtr(p Packet) (Packet, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: nil packet", ErrInvalidPacket)
	}
	rv := reflect.ValueOf(p)
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil, fmt.Errorf("%w: nil %s pointer", ErrInvalidPacket, rv.Type().Elem().Name())
		}
		return p, nil
	}
	n := reflect.New(rv.Type())
	n.Elem().Set(rv)
	return n.Interface().(Packet), nil
}

// wire is a packet before framing.
type wire struct {
	typ  Type
	body string
	bin  []byte
}

// frame renders "#TYPE#body\r\n" plus the binary part, or the bare line for a custom message.
func (w wire) frame() []byte {
	var b bytes.Buffer
	if w.typ != TypeCustom {
		b.WriteString("#" + string(w.typ) + "#")
	}
	b.WriteString(w.body)
	b.Write(crlf)
	b.Write(w.bin)
	return b.Bytes()
}

// plainText builds a wire whose body is the ';'-joined fields, no checksum.
func plainText(t Type, f ...string) (wire, error) {
	for _, s := range f {
		if strings.ContainsAny(s, ";\r\n") {
			return wire{}, fmt.Errorf("%w: field %q contains a delimiter", ErrInvalidPacket, s)
		}
	}
	return wire{typ: t, body: strings.Join(f, ";")}, nil
}

// checked builds a text-CRC wire: IPS 2.0 appends ";CRC" computed over the
// fields and the ';' that follows them.
func checked(t Type, v Version, f ...string) (wire, error) {
	w, err := plainText(t, f...)
	if err != nil || v == Version11 {
		return w, err
	}
	w.body += ";" + FormatCRC16([]byte(w.body+";"))
	return w, nil
}

// binaryWire builds a packet with a binary part: IPS 2.0 appends the CRC of the
// binary data to the header fields.
func binaryWire(t Type, v Version, data []byte, f ...string) (wire, error) {
	if v == Version20 {
		f = append(f, FormatCRC16(data))
	}
	w, err := plainText(t, f...)
	w.bin = data
	return w, err
}

// code validates an acknowledgement code for encoding.
func encCode(c Code) (string, error) {
	if c == "" || strings.ContainsAny(string(c), ";\r\n") {
		return "", fmt.Errorf("%w: code %q", ErrInvalidPacket, string(c))
	}
	return string(c), nil
}

// nonNeg validates a count or index.
func nonNeg(what string, n int) (string, error) {
	if n < 0 {
		return "", fmt.Errorf("%w: negative %s %d", ErrInvalidPacket, what, n)
	}
	return fmt.Sprint(n), nil
}

// nonNegs renders several counts, naming each in errors.
func nonNegs(what string, ns ...int) ([]string, error) {
	out := make([]string, len(ns))
	for i, n := range ns {
		s, err := nonNeg(what, n)
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

// secTime renders a mandatory time as DDMMYY and HHMMSS fields.
func secTime(t time.Time) ([]string, error) {
	if err := checkTime(t); err != nil {
		return nil, err
	}
	d, c := fmtSeconds(t)
	return []string{d, c}, nil
}

// seconds renders a duration as whole seconds.
func seconds(d time.Duration) (string, error) { return nonNeg("duration", int(d/time.Second)) }

// compressFrame wraps a frame in a container, dropping the "\r\n" of
// packets without a binary part (it may be omitted inside a container).
func compressFrame(frame []byte, t Type) ([]byte, error) {
	if info, ok := typeTable[t]; !ok || info.binIdx < 0 {
		frame = bytes.TrimSuffix(frame, crlf)
	}
	return Compress(frame)
}
