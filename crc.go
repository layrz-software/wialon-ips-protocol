package wialonips

import (
	"fmt"
	"strings"
)

// crcTable is the table of the C example in the specification (CRC-16/ARC:
// reflected polynomial 0xA001).
var crcTable = func() (t [256]uint16) {
	for i := range t {
		c := uint16(i)
		for range 8 {
			if c&1 != 0 {
				c = c>>1 ^ 0xA001
			} else {
				c >>= 1
			}
		}
		t[i] = c
	}
	return t
}()

// CRC16 computes the checksum used by IPS 2.0 over data.
func CRC16(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc = crc>>8 ^ crcTable[byte(crc)^b]
	}
	return crc
}

// FormatCRC16 renders the checksum of data as it appears on the wire: four
// uppercase hexadecimal ASCII characters, most significant byte first.
func FormatCRC16(data []byte) string { return fmt.Sprintf("%04X", CRC16(data)) }

// checkCRC verifies that field is the checksum of data.
func checkCRC(field string, data []byte) error {
	if len(field) != 4 || !isHex(field) {
		return fmt.Errorf("%w: checksum field %q is not 4 hex digits", ErrBadStructure, field)
	}
	if want := FormatCRC16(data); !strings.EqualFold(field, want) {
		return fmt.Errorf("%w: got %s, want %s", ErrBadCRC, field, want)
	}
	return nil
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}
