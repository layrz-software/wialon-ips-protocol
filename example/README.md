# Example TCP server

A Wialon IPS server that behaves like a real Wialon server so a device (or a
Wialon IPS retranslator) keeps sending. It uses only the standard library and
the parent module (through a `replace` directive), and it is its own Go module
so it does not affect the library's tests, coverage or lint.

## Run

```sh
cd example
go run . -port 25533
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
