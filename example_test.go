package wialonips_test

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

func ExampleDecode() {
	p, err := wialonips.Decode([]byte("#L#2.0;imei;NA;A932\r\n"))
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	l := p.(*wialonips.Login)
	fmt.Printf("version=%s id=%s password=%q\n", l.Version, l.ID, l.Password)
	// Output:
	// version=2.0 id=imei password=""
}

func ExampleDecode_compressed() {
	frame, _ := hex.DecodeString("FF1B00780153F65136D233B0CECC4DCDB4F673B476B4343602002FF404E6")
	p, _ := wialonips.Decode(frame)
	fmt.Println(p.Type(), p.(*wialonips.Login).ID)
	// Output:
	// L imei
}

func ExampleDecode_checksumError() {
	_, err := wialonips.Decode([]byte("#L#2.0;imei;NA;0000\r\n"))
	fmt.Println(errors.Is(err, wialonips.ErrBadCRC))
	reply, _ := wialonips.Encode(wialonips.Reject(err))
	fmt.Printf("%q\n", reply)
	// Output:
	// true
	// "#AL#10\r\n"
}

func ExampleEncode() {
	d := &wialonips.Data{
		Navigation: wialonips.Navigation{
			Lat: wialonips.Some(8.9824), Lon: wialonips.Some(-79.5199),
			Speed: wialonips.Some(42), Sats: wialonips.Some(9),
		},
		Params: []wialonips.Param{wialonips.IntParam("SOS", 1)},
	}
	frame, err := wialonips.Encode(d)
	fmt.Printf("%q %v\n", frame, err)
	// Output:
	// "#D#NA;NA;0858.94400;N;07931.19400;W;42;NA;NA;9;NA;NA;NA;;NA;SOS:1:1;7C26\r\n" <nil>
}

func ExampleNewFramer() {
	login, _ := wialonips.Encode(&wialonips.Login{ID: "imei"})
	ping, _ := wialonips.Encode(&wialonips.Ping{})
	stream := bytes.Join([][]byte{login, ping}, nil)

	sc := bufio.NewScanner(bytes.NewReader(stream))
	sc.Buffer(make([]byte, 0, 4096), wialonips.DefaultMaxFrame)
	sc.Split(wialonips.NewFramer(wialonips.DefaultMaxFrame).SplitFunc())
	for sc.Scan() {
		p, err := wialonips.Decode(sc.Bytes())
		if err != nil {
			fmt.Println("error:", err)
			return
		}
		for _, ack := range wialonips.Acks(p) {
			reply, _ := wialonips.Encode(ack)
			fmt.Printf("%s -> %q\n", p.Type(), reply)
		}
	}
	// Output:
	// L -> "#AL#1\r\n"
	// P -> "#AP#\r\n"
}

func ExampleDecodeDatagram() {
	b, _ := wialonips.EncodeDatagram(wialonips.Datagram{ID: "imei", Packet: &wialonips.Ping{}})
	d, err := wialonips.DecodeDatagram(b)
	fmt.Printf("%q %s %s %v\n", b, d.ID, d.Packet.Type(), err)
	// Output:
	// "2.0;imei#P#\r\n" imei P <nil>
}
