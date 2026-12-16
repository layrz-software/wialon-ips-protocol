package main

import (
	"bufio"
	"encoding/hex"
	"log"
	"net"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// handle serves one connection until the peer disconnects or the stream
// cannot be framed. Every frame is logged raw before decoding. A packet that
// fails to decode is answered with the negative acknowledgement a Wialon
// server would send and the connection stays open; only a framing error
// closes it. The protocol version is taken from the login packet.
func handle(conn net.Conn, raw *rawLog) {
	defer func() { _ = conn.Close() }()

	remote := conn.RemoteAddr().String()
	log.Printf("[%s] connected", remote)
	defer log.Printf("[%s] disconnected", remote)

	framer := wialonips.NewFramer(wialonips.DefaultMaxFrame)
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 4096), wialonips.DefaultMaxFrame)
	sc.Split(framer.SplitFunc())

	version := wialonips.VersionAuto
	for sc.Scan() {
		frame := sc.Bytes()
		log.Printf("[%s] raw: %s", remote, describeFrame(frame))
		if err := raw.Write(frame); err != nil {
			log.Printf("[%s] raw log: %v", remote, err)
		}

		p, err := wialonips.Decode(frame, wialonips.WithVersion(version))
		var replies []wialonips.Packet
		if err != nil {
			log.Printf("[%s] decode error: %v", remote, err)
			if nak := wialonips.Reject(err); nak != nil {
				replies = []wialonips.Packet{nak}
			}
		} else {
			printPacket(remote, p)
			if l, ok := p.(*wialonips.Login); ok {
				version = l.Version
				log.Printf("[%s] session uses IPS %s", remote, version)
			}
			replies = wialonips.Acks(p)
		}
		if !reply(conn, remote, replies) {
			return
		}
	}
	if err := sc.Err(); err != nil {
		log.Printf("[%s] framing error: %v\n  data: %s", remote, err, hex.EncodeToString(framer.BadData()))
	}
}

// reply writes each packet and logs it; it reports false when the connection is broken.
func reply(conn net.Conn, remote string, replies []wialonips.Packet) bool {
	for _, r := range replies {
		out, err := wialonips.Encode(r)
		if err != nil {
			log.Printf("[%s] cannot encode reply %T: %v", remote, r, err)
			continue
		}
		if _, err := conn.Write(out); err != nil {
			log.Printf("[%s] write failed: %v", remote, err)
			return false
		}
		log.Printf("[%s] reply: %q", remote, out)
	}
	return true
}
