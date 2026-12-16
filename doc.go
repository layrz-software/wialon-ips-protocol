// Package wialonips implements the Wialon IPS protocol (Gurtam): stream
// framing, packet decoding and packet encoding for IPS 2.0 (documented in the
// "Wialon IPS v.2.2" manual, with CRC16 checksums) and IPS 1.1 (no
// checksums). It depends only on the standard library and works for both
// sides of the link: a server decodes device packets and encodes
// acknowledgements, a device simulator does the opposite.
//
// # Receiving
//
// Wrap a TCP connection in a bufio.Scanner that uses Framer.SplitFunc, decode
// every token with Decode and answer with Acks (or Reject when decoding
// fails):
//
//	sc := bufio.NewScanner(conn)
//	sc.Buffer(make([]byte, 0, 4096), wialonips.DefaultMaxFrame)
//	sc.Split(wialonips.NewFramer(wialonips.DefaultMaxFrame).SplitFunc())
//	for sc.Scan() {
//		var replies []wialonips.Packet
//		p, err := wialonips.Decode(sc.Bytes())
//		if err != nil {
//			if nak := wialonips.Reject(err); nak != nil {
//				replies = append(replies, nak)
//			}
//		} else {
//			replies = wialonips.Acks(p)
//		}
//		for _, r := range replies {
//			frame, _ := wialonips.Encode(r)
//			conn.Write(frame)
//		}
//	}
//
// # Sending
//
// Build a packet (for example &Login{ID: "353976013445485"}) and pass it to
// Encode. Encoding defaults to IPS 2.0; WithVersion(Version11) selects IPS
// 1.1 and WithCompression wraps the result in a compressed container.
// SnapshotBlocks splits an image into the I packets that carry it.
//
// # Versions
//
// The login packet announces the version: "#L#2.0;imei;password;CRC" for 2.0
// and "#L#imei;password" for 1.1; Login.Version reports it. SD, D and B
// packets differ by field count, so VersionAuto (the default) decodes both.
// Only M is ambiguous; pass WithVersion with the version of the session when
// messages may contain ';'.
//
// # Wire format
//
//	packet = "#" type "#" body "\r\n" [binary]
//
// Missing values travel as NA and are modelled with Opt (and a zero Time).
// Checksums are CRC-16/ARC rendered as four uppercase hex digits: over the
// text before the checksum field (including its separator) for L, SD, D, B, M
// and IT, over the binary part only for I, US, UC and T. Packets with a
// binary part (I, US, UC, T, LV, PB, VF) declare its size in the header line,
// which the Framer uses to read exactly that many bytes.
//
// A compressed container is 0xFF, a little-endian uint16 length and a
// zlib stream holding exactly one packet. The Framer yields the container
// untouched and Decode inflates it (bounded by WithMaxSize), so callers
// never handle compression themselves.
//
// # Errors
//
// Every malformed-input error wraps ErrBadData; ErrBadCRC identifies a
// checksum mismatch. Failures after the packet type is known are a
// *DecodeError that Reject converts into the right negative acknowledgement.
package wialonips
