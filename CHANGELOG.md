# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project adheres to [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-16

### Added

- `Framer`: `bufio.SplitFunc` that splits a TCP stream into whole frames: text
  lines, packets followed by a binary part (I, US, UC, T, LV, PB, VF) and
  compressed containers, with a configurable maximum frame size.
- `Decode` and `Encode` for every packet of Wialon IPS 2.0 (manual v2.2) and
  1.1: L, SD, D, B, P, M, I, US, UC, QI, QT, IT, T, custom messages, the video
  commands and packets (QLV, LV, QPB, PB, QVS, VS, QVF, VF, QTM, TM) and all
  the server acknowledgements (AL, ASD, AD, AB, AP, AM, AI, AIT, AT) with typed
  codes.
- CRC16 checksums (`CRC16`, `FormatCRC16`) verified on decode and written on
  encode, with `ErrBadCRC` and `Reject` to build the right negative reply.
- Compressed containers (`Compress`, `Decompress`, `WithCompression`),
  transparently inflated by `Decode` with a decompression-bomb limit.
- UDP datagrams (`DecodeDatagram`, `EncodeDatagram`).
- Server helpers: `Acks`, `Reject` and the `New...Ack` constructors.
- `SnapshotBlocks` and `DefaultSnapshotBlockSize` to split an image into `Snapshot`
  (I) blocks ready to send.
- Typed errors that all match `ErrBadData` under `errors.Is`.
- Golden tests from the manuals, round-trip tests, a `FuzzDecode` fuzz target
  and an example TCP server and device client under `example/`.
- Anonymised fixtures from real Wialon CMS retranslator traffic (IPS 1.1).

### Notes

- Decoding is lenient where real Wialon output diverges from the manual:
  `Navigation.Alt` is a decimal (`Opt[float64]`, e.g. `81.200000`), and speed,
  course and satellites accept a plain integer or a decimal such as
  `12.000000`, truncated toward zero. Anything non-numeric, NaN, Inf or out of
  range is still rejected. Encoding stays spec-shaped: `Alt` is written as an
  integer when it has no fraction and in its shortest exact decimal form
  otherwise.
