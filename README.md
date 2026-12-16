# Wialon IPS Protocol

[![Go Reference](https://pkg.go.dev/badge/github.com/layrz-software/wialon-ips-protocol.svg)](https://pkg.go.dev/github.com/layrz-software/wialon-ips-protocol)

## Description

A stdlib-only Go encoder, decoder and TCP stream framer for the Wialon IPS protocol (Gurtam): IPS 2.0 as documented in the "Wialon IPS v.2.2" manual (with CRC16 checksums) and IPS 1.1. It covers every packet of the manual: login, short data, extended data, black box, ping, driver messages, snapshots, firmware and configuration upload, DDD tachograph files, the video commands and packets, custom messages, UDP datagrams and compressed containers. It works on both sides of the link, so it serves a server and a device simulator alike.

## Requirements

Go 1.27.5 or higher. There are no third-party dependencies.

## Usage

### Install

```sh
go get github.com/layrz-software/wialon-ips-protocol
```

The module requires Go 1.27.5 or newer. The package name is `wialonips`:

```go
import wialonips "github.com/layrz-software/wialon-ips-protocol"
```

### Quick start

#### Receive packets from a TCP stream

```go
sc := bufio.NewScanner(conn)
sc.Buffer(make([]byte, 0, 4096), wialonips.DefaultMaxFrame)
sc.Split(wialonips.NewFramer(wialonips.DefaultMaxFrame).SplitFunc())

for sc.Scan() {
	var replies []wialonips.Packet
	p, err := wialonips.Decode(sc.Bytes())
	if err != nil {
		// err matches wialonips.ErrBadData; ErrBadCRC for a checksum mismatch.
		if nak := wialonips.Reject(err); nak != nil {
			replies = append(replies, nak) // e.g. #AL#10 or #ASD#13
		}
	} else {
		switch p := p.(type) {
		case *wialonips.Data:
			log.Printf("lat=%v lon=%v sos=%v", p.Lat.Value, p.Lon.Value, p.SOS())
		case *wialonips.Login:
			log.Printf("device %s speaks IPS %s", p.ID, p.Version)
		}
		replies = wialonips.Acks(p) // #AL#1, #ASD#1, #AD#1, #AB#n, #AP#, ...
	}
	for _, r := range replies {
		frame, err := wialonips.Encode(r)
		if err != nil {
			return err
		}
		if _, err := conn.Write(frame); err != nil {
			return err
		}
	}
}
```

#### Send packets (device simulator)

```go
login, _ := wialonips.Encode(&wialonips.Login{ID: "353976013445485", Password: "secret"})

frame, err := wialonips.Encode(&wialonips.Data{
	Navigation: wialonips.Navigation{
		Time:  time.Now(),
		Lat:   wialonips.Some(8.9824),
		Lon:   wialonips.Some(-79.5199),
		Speed: wialonips.Some(42),
		Sats:  wialonips.Some(9),
	},
	HDOP:   wialonips.Some(1.1),
	ADC:    []float64{14.77, 0.02},
	Params: []wialonips.Param{wialonips.IntParam("SOS", 1), wialonips.StringParam("text", "help")},
})
```

Use `wialonips.WithVersion(wialonips.Version11)` for IPS 1.1 and `wialonips.WithCompression()` to wrap the packet in a compressed container.

#### Send an image

`SnapshotBlocks` splits an image into I packets (blocks of up to `DefaultSnapshotBlockSize`, 50 KB). Send them in order and wait for `#AI#<ind>;1` after each one; the last block is also answered with the final `#AI#1`.

```go
img, _ := os.ReadFile("photo.jpg")
blocks, err := wialonips.SnapshotBlocks("photo.jpg", time.Now(), img, wialonips.DefaultSnapshotBlockSize)
if err != nil {
	log.Fatal(err)
}
for _, b := range blocks {
	frame, _ := wialonips.Encode(b)
	conn.Write(frame)
	// read and decode the *wialonips.SnapshotAck before sending the next block
}
```

#### Missing values

Fields that the device sends as `NA` are the zero value: `Opt[T]{Valid: false}` for numbers and coordinates, a zero `time.Time` for date and time (the server then uses its own clock), an empty string for the password, the iButton and the parameters. A literal password `NA` cannot be represented.

A runnable TCP server that logs every raw frame and replies like a Wialon server, and a device client that talks to a real Wialon IPS port, are in [`example/`](example/).

### API overview

| Identifier | Purpose |
|------------|---------|
| `NewFramer(max)`, `Framer.Split`, `Framer.SplitFunc`, `Framer.BadData` | Split a byte stream into whole frames (`bufio.SplitFunc`), reading the binary part declared by the header and compressed containers |
| `Decode(frame, opts...)` | Decode a frame (compressed or not) into a `Packet` |
| `Encode(p, opts...)` | Serialize a packet; values and pointers are accepted |
| `DecodeDatagram`, `EncodeDatagram`, `Datagram` | UDP datagrams (`2.0;IMEI#PT#...` and `imei#PT#...`) |
| `SnapshotBlocks`, `DefaultSnapshotBlockSize` | Split an image into `Snapshot` (I) blocks |
| `Acks(p)`, `Reject(err)`, `New...Ack` | Server side: positive and negative acknowledgements |
| `WithVersion`, `WithMaxSize`, `WithCompression` | Options |
| `Login`, `ShortData`, `Data`, `BlackBox`, `Ping`, `DriverMessage`, `CustomMessage`, `Snapshot`, `QuerySnapshot`, `QueryDDD`, `DDDInfo`, `DDDBlock`, `UploadFirmware`, `UploadConfig` | Packets |
| `QueryLiveStream`, `LiveStream`, `QueryPlayback`, `Playback`, `StopVideo`, `StopVideoReply`, `QueryVideoFile`, `VideoFile`, `QueryTimeline`, `Timeline` | Video packets |
| `LoginAck`, `ShortDataAck`, `DataAck`, `BlackBoxAck`, `PingAck`, `DriverMessageAck`, `SnapshotAck`, `DDDInfoAck`, `DDDBlockAck` and the `Code` constants | Acknowledgements |
| `Navigation`, `Opt`, `Some`, `Param`, `IntParam`, `FloatParam`, `StringParam` | Data model |
| `CRC16`, `FormatCRC16`, `Compress`, `Decompress`, `IsCompressed` | Checksum and compression primitives |
| `ErrBadData`, `ErrBadCRC` and the other `Err...` sentinels, `DecodeError` | Typed errors |

### Wire format

```
#PT#msgCRC\r\n
```

| Part | Meaning |
|------|---------|
| `#` | Start byte |
| `PT` | Packet type (`L`, `AL`, `SD`, `ASD`, `D`, `AD`, `B`, `AB`, `P`, `AP`, `M`, `AM`, `I`, `AI`, `US`, `UC`, `QI`, `QT`, `IT`, `AIT`, `T`, `AT`, `QLV`, `LV`, `QPB`, `PB`, `QVS`, `VS`, `QVF`, `VF`, `QTM`, `TM`) |
| `msg` | `;`-separated fields; `NA` means no data |
| `CRC` | IPS 2.0 only: CRC16 as four uppercase hex digits, last field |
| `\r\n` | End of the packet |

| Packet | CRC16 covers |
|--------|--------------|
| `L`, `SD`, `D`, `M`, `IT` | Everything between `#PT#` and the CRC field, including the `;` before it |
| `B` | The records and the trailing `\|` |
| `I`, `US`, `UC`, `T` | Only the binary part that follows the header line |

The CRC is CRC-16/ARC (reflected polynomial `0xA001`, initial value 0, no final xor). The login packet carries the version: `#L#2.0;imei;password;CRC` for 2.0 and `#L#imei;password` for 1.1. Date is `DDMMYY`, time `HHMMSS` (2.0 also accepts `HHMMSS.nnnnnnnnn`), coordinates are NMEA `DDMM.MMMM;N` and `DDDMM.MMMM;E` converted to decimal degrees.

Packets with a binary part (`I`, `US`, `UC`, `T`, `LV`, `PB`, `VF`) declare its size in the header line; the `Framer` reads exactly that many bytes after the `\r\n`.

A compressed container is `0xFF`, the little-endian `uint16` length of the data and a zlib stream with exactly one packet (its `\r\n` may be omitted). The `Framer` yields the container as is and `Decode` inflates it, refusing output larger than `WithMaxSize` (default 1 MiB). Servers never compress replies.

### Error handling

Every malformed-input error wraps `ErrBadData`:

```go
p, err := wialonips.Decode(frame)
switch {
case err == nil:
	// use p
case errors.Is(err, wialonips.ErrBadCRC):
	// checksum mismatch: reply with wialonips.Reject(err)
case errors.Is(err, wialonips.ErrBadData):
	// any other malformed input
}
```

The sentinels are `ErrTruncated`, `ErrBadLength`, `ErrFrameTooLarge`, `ErrBadCRC`, `ErrBadCompression`, `ErrUnknownType`, `ErrBadStructure`, `ErrBadValue`, `ErrTrailingData` and `ErrUnsupportedVersion`. Once the packet type is known the error is a `*DecodeError` carrying the type, and `Reject` turns it into the matching negative acknowledgement (AL 10, ASD 13, AD 16, empty AB, AM/AIT/AI/AT 01 for checksums; the field-specific ASD/AD codes 0 and 10-15; -1 or 0 for other structure errors). `Encode` returns `ErrInvalidPacket` (also matching `ErrBadData`) for packets that cannot be serialized. After a framing error, `Framer.BadData` returns the offending bytes, handy for saving a fixture.

### Notes on the specification

- IPS 2.0 and 1.1 are told apart by field count, which is unambiguous for L, SD, D, B, I, US and UC. Only `M` is ambiguous: with `VersionAuto` a trailing four-hex-digit field is taken as a checksum; pass `WithVersion` when the session version is known.
- `T` and `IT` exist only in IPS 2.0; encoding them as 1.1 fails with `ErrUnsupportedVersion`.
- The manual limits parameter names to 38 characters (and mentions 40 in the AD 15.1 description). Decoding and encoding do not enforce it; `Param.Problem` returns the AD 15.1 or 15.2 code the server should answer.
- The annex of the manual computes the longitude example without dividing the minutes by 60; this library uses the correct formula (`degrees + minutes/60`).
- Real Wialon output diverges from the manual in places, so decoding is lenient: `Navigation.Alt` is a decimal (`Opt[float64]`, `81.200000` is accepted) and speed, course and satellites accept decimals too, truncated toward zero. Encoding stays spec-shaped (integers, except for a fractional `Alt`).
- Parameters with the name `SOS` (integer, 1 is an alarm) and `text` (string, chat with drivers) have a special meaning in Wialon; see `Data.SOS` and `Data.DriverText`.

## Documentation

The API reference is available on [pkg.go.dev](https://pkg.go.dev/github.com/layrz-software/wialon-ips-protocol).

The protocol specifications are the official Gurtam documents:

- Wialon IPS v2.2: <https://wialon.com/hw/files/Wialon%20IPS%20v.2.2%20%28EN%29.pdf>
- Wialon IPS v1.1: <https://extapi.wialon.com/hw/cfg/Wialon%20IPS_en.pdf>

## Who are we? / Want to work with us?

**Layrz, Inc.** is leading the next industrial revolution. We build Layrz, a modular, plug & play IoT platform that helps companies and industries monitor, automate and control their operations in real time, from sensors and alerts to decisions, across Latin America, the United States and Europe.

Want to build with us? Contact us at [sales@layrz.com](mailto:sales@layrz.com) or via WhatsApp at [+(507)-6979-3073](https://wa.me/50769793073?text=From%20wialon-ips-protocol%20repository.%20Hello).

## License

This project is under MIT License, for more information, check out the `LICENSE`

Copyright © 2026 Layrz, Inc.
