package wialonips

import (
	"bytes"
	"fmt"
	"strings"
)

// Datagram is one UDP message: the device identity followed by a packet.
// UDP only carries data from the device to the server.
//
// IPS 2.0 datagrams look like "2.0;IMEI#PT#MsgCRC\r\n" and IPS 1.1 ones like
// "imei#PT#msg\r\n". A datagram may also be a compressed container.
type Datagram struct {
	// Version is the protocol version of the datagram. Decode detects it;
	// Encode falls back to the WithVersion option (default 2.0).
	Version Version
	// ID is the IMEI, ID or serial number of the device.
	ID string
	// Packet is the carried packet.
	Packet Packet
}

// DecodeDatagram decodes one UDP datagram. The prefix selects the version, so
// the packet is decoded as that version.
func DecodeDatagram(b []byte, opts ...Option) (*Datagram, error) {
	o := newOptions(opts)
	if IsCompressed(b) {
		inner, err := Decompress(b, o.maxSize)
		if err != nil {
			return nil, err
		}
		b = inner
	}
	i := bytes.IndexByte(b, '#')
	if i <= 0 {
		return nil, fmt.Errorf("%w: datagram without device prefix", ErrBadStructure)
	}
	prefix := string(b[:i])
	if strings.ContainsAny(prefix, "\r\n") {
		return nil, fmt.Errorf("%w: stray CR or LF in datagram prefix", ErrBadStructure)
	}
	d := &Datagram{Version: Version11, ID: prefix}
	if ver, id, ok := strings.Cut(prefix, ";"); ok {
		if ver != "2.0" {
			return nil, fmt.Errorf("%w: datagram version %q", ErrUnsupportedVersion, ver)
		}
		d.Version, d.ID = Version20, id
	}
	if d.ID == "" {
		return nil, fmt.Errorf("%w: empty device id", ErrBadValue)
	}
	if o.version != VersionAuto && o.version != d.Version {
		return nil, fmt.Errorf("%w: datagram is IPS %s, expected %s", ErrBadStructure, d.Version, o.version)
	}
	o.version = d.Version
	p, err := decodeText(b[i:], o)
	if err != nil {
		return nil, err
	}
	d.Packet = p
	return d, nil
}

// EncodeDatagram serializes a datagram. WithCompression wraps it in a
// compressed container.
func EncodeDatagram(d Datagram, opts ...Option) ([]byte, error) {
	o := newOptions(opts)
	v := d.Version
	if v == VersionAuto {
		v = o.wireVersion()
	}
	if d.ID == "" || strings.ContainsAny(d.ID, ";#\r\n") {
		return nil, fmt.Errorf("%w: device id %q", ErrInvalidPacket, d.ID)
	}
	if d.Packet == nil {
		return nil, fmt.Errorf("%w: nil packet", ErrInvalidPacket)
	}
	frame, err := Encode(d.Packet, WithVersion(v))
	if err != nil {
		return nil, err
	}
	prefix := d.ID
	if v == Version20 {
		prefix = "2.0;" + prefix
	}
	out := append([]byte(prefix), frame...)
	if o.compress {
		return compressFrame(out, d.Packet.Type())
	}
	return out, nil
}
