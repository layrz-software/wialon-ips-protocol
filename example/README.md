# Example TCP server and device client

This example has two modes: a server (`serve`, the default) and a device
client (`client`). The server that behaves like a real Wialon server so a device (or a
Wialon IPS retranslator) keeps sending. It uses only the standard library and
the parent module (through a `replace` directive), and it is its own Go module
so it does not affect the library's tests, coverage or lint.

## Server mode

### Run

```sh
cd example
go run . -port 25533        # same as: go run . serve -port 25533
```

| Flag    | Default | Description                                                      |
|---------|---------|------------------------------------------------------------------|
| `-port` | `25533` | TCP port to listen on.                                           |
| `-host` | (all)   | Address to listen on, e.g. `127.0.0.1`.                          |
| `-raw`  | (off)   | Append every raw frame, hex-encoded one per line, to this file.  |

Stop it with Ctrl-C or SIGTERM: the listener and all open connections are
closed and the raw file is flushed.

## What it does

For every connection it logs connect and disconnect. For every frame it logs,
before decoding, the remote address and the raw frame: the text part with Go
`%q` quoting, plus hex for any binary part, and for compressed containers the
hex and the inflated text. Then it logs the decoded packet (or the decode
error) and the reply it sends.

Replies are what Wialon sends: `#AL#1` on a valid login, `#ASD#1`, `#AD#1`,
`#AB#<records>`, `#AP#`, `#AM#1`, `#AI#<ind>;1` (plus the final `#AI#1` on the
last block), `#AIT#1` and `#AT#<ind>;1`. A packet that fails to decode gets the
matching negative acknowledgement (`#AL#10` or `#ASD#13`/`#AD#16` for a bad
checksum, `#ASD#-1`/`#AD#-1` for a bad structure, `#ASD#10`... for a bad
field) and the connection stays open. Only a framing error (oversized,
truncated or unreadable frame) closes the connection.

The protocol version is taken from the login packet of each connection
(`#L#2.0;...` is IPS 2.0, `#L#imei;password` is IPS 1.1) and used to decode the
rest of the session.

## Capture real traffic

```sh
go run . -port 25533 -raw captured.hex
```

Each line of `captured.hex` is one raw frame, so a line can be copied to
`testdata/<name>.hex` of the library as a fixture.

## Quick local check with nc

Send the login example of the specification and look at the reply, which must
be `#AL#1`:

```sh
printf '#L#2.0;imei;NA;A932\r\n' | nc -w 1 localhost 25533
```

`-w 1` makes `nc` exit after one second idle, because the server keeps the
connection open. A corrupted checksum is answered with `#AL#10`:

```sh
printf '#L#2.0;imei;NA;0000\r\n' | nc -w 1 localhost 25533
```

A compressed login (the example of the manual):

```sh
echo FF1B00780153F65136D233B0CECC4DCDB4F673B476B4343602002FF404E6 | xxd -r -p | nc -w 1 localhost 25533
```

## Point a Wialon IPS retranslator at it

In Wialon, create a retranslator with protocol "Wialon IPS", set the server
address to the host running this example and port `25533`, and select the
units to send. Make sure the port is reachable from the Wialon server
(firewall, port forwarding or a tunnel).

## Client mode (device simulator)

The client plays a device: it connects to a Wialon IPS endpoint, logs in, sends
the packets of the chosen steps one by one, waits for the matching
acknowledgement after each (AL, ASD, AD, AB, AP, AM, AI), then stays connected
answering the server.

```sh
go run . client -addr HOST:PORT -id UNIT_ID [flags]
make client ADDR=HOST:PORT ID=UNIT_ID [IMAGE=photo.jpg]
```

Against Wialon Hosting (create a unit with the "Wialon IPS" device type, copy
its unique ID and use the IPS host and port that Wialon shows for it):

```sh
go run . client -addr hosting-ips.example.com:20332 -id 123456789012345 \
  -image photo.jpg -text "Go to the dock" -stay 90s
```

| Flag       | Default                                      | Description                                                       |
|------------|----------------------------------------------|-------------------------------------------------------------------|
| `-addr`    | (required)                                   | Wialon IPS endpoint `host:port`.                                  |
| `-id`      | (required)                                   | Unit unique ID / IMEI.                                            |
| `-pass`    | (empty)                                      | Unit password; empty is sent as `NA`.                             |
| `-version` | `2.0`                                        | Protocol version, `2.0` or `1.1`.                                 |
| `-lat` `-lon` | `8.9824` `-79.5199`                       | Position in degrees.                                              |
| `-alt` `-speed` `-course` `-sats` | `20` `0` `0` `8`      | Altitude (m), speed (km/h), course (deg) and satellites.          |
| `-image`   | (none)                                       | Image file sent as snapshot (I) blocks.                           |
| `-block`   | `51200`                                      | Snapshot block size in bytes (`DefaultSnapshotBlockSize`).        |
| `-text`    | (none)                                       | Driver message sent in the `message` step.                        |
| `-steps`   | `login,sd,d,blackbox,ping,message,image`     | Steps to run, in order.                                           |
| `-stay`    | `60s`                                        | Stay connected this long afterwards, pinging every 30s.           |
| `-timeout` | `15s`                                        | Per-reply read timeout.                                           |

### Steps

| Step       | Sends                                                                                     | Expects             |
|------------|-------------------------------------------------------------------------------------------|---------------------|
| `login`    | `L` with the unit ID and password. A rejected login stops the run and prints the meaning. | `AL#1`              |
| `sd`       | `SD` with the current UTC time and the position.                                          | `ASD#1`             |
| `d`        | `D` with HDOP 0.9, inputs 1, outputs 0, ADC `[12.5, 3.3]` and the params `test_int:1:42`, `test_float:2:3.14`, `test_text:3:hello from wialonips`. | `AD#1` |
| `blackbox` | `B` with 3 records (2 `D`, 1 `SD`) timestamped now-3m, now-2m and now-1m.                 | `AB#3`              |
| `ping`     | `P`.                                                                                      | `AP#`               |
| `message`  | `M` with `-text` (skipped, with a note, when `-text` is not given).                       | `AM#1`              |
| `image`    | the `-image` file as `I` blocks (skipped, with a note, when `-image` is not given).       | `AI#<ind>;1` per block, then `AI#1` |

Every frame sent (`->`) and received (`<-`) is logged with `%q`; binary parts
are shown as `<N bytes>`. After each reply the decoded acknowledgement is
logged with its meaning and whether it counts as success. A failure code does
not stop the run, except for the login and for an image block (code `0`), which
abort it; I/O errors and reply timeouts abort too.

### Stay phase

After the steps the client stays connected for `-stay`, sending `P` every 30s
and handling what the server sends: `M` driver messages are logged and
acknowledged with `AM#1`; `QI` (query snapshot) is answered with the `-image`
blocks, or only logged when no image was given; any other command (`US`, `UC`,
`QT`, video...) is decoded, logged and reported as not handled. Use `-stay 0` to
disconnect right after the steps.

### Exit status and Ctrl-C

The exit status is 0 when every step succeeded and 1 otherwise (and when the
connection is lost during the stay). SIGINT or SIGTERM closes the connection:
during the stay that is a normal end (exit 0), during the steps the run is
reported as unfinished (exit 1).

### Self-test

`go test ./...` runs the client against an in-process fake server built from
`Decode` and `Acks`, covering all the steps, a 3-block image, rejected logins,
reply timeouts and the stay phase.
