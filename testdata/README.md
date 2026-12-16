# Test fixtures

Each `.hex` file holds one frame as a hex string (text packets include their
trailing `\r\n`).

| File | Origin |
|------|--------|
| `login_v20.hex` | `#L#2.0;imei;NA;A932` login packet from the Wialon IPS v2.2 manual (Compressed L Packet Example) |
| `data_v20.hex` | The D packet from the Compressed D Packet Example of the v2.2 manual (checksum `4BC3`) |
| `compressed_login_v20.hex` | Compressed container of the L packet, copied from the v2.2 manual |
| `compressed_data_v20.hex` | Compressed container of the D packet, copied from the v2.2 manual |
| `login_v11.hex` | `#L#imei;password` from the Wialon IPS v1.1 manual |
| `compressed_login_v11.hex` | Compressed container of the v1.1 login, copied from the v1.1 manual |
| `sd_v11.hex`, `d_v11.hex`, `b_v11.hex` | Synthetic IPS 1.1 packets built from the field layout of the v1.1 manual (coordinates from the manual's 5544.6025;N / 03739.6834;E example) |
| `sd_v20.hex`, `b_v20.hex`, `message_v20.hex` | Synthetic IPS 2.0 packets; checksums computed with the algorithm of the v2.2 manual and cross-checked against the two manual examples above |
| `ping.hex` | `#P#\r\n` |

Nothing here comes from real device traffic yet; real captures taken with
`example -raw` can be added to this directory.
