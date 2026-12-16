package wialonips

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
)

// containerHead is the first byte of a compressed container.
const containerHead = 0xFF

// maxContainerData is the largest compressed payload (the length is a uint16).
const maxContainerData = 0xFFFF

// IsCompressed reports whether frame is a compressed container (starts with 0xFF).
func IsCompressed(frame []byte) bool { return len(frame) > 0 && frame[0] == containerHead }

// Compress wraps one packet (a text frame, with or without its trailing
// "\r\n") into a compressed container: 0xFF, the little-endian length of the
// data and the zlib-wrapped DEFLATE stream.
func Compress(packet []byte) ([]byte, error) {
	var buf bytes.Buffer
	buf.Write([]byte{containerHead, 0, 0})
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(packet); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadCompression, err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadCompression, err)
	}
	out := buf.Bytes()
	n := len(out) - 3
	if n > maxContainerData {
		return nil, fmt.Errorf("%w: compressed data is %d bytes, max %d", ErrFrameTooLarge, n, maxContainerData)
	}
	binary.LittleEndian.PutUint16(out[1:], uint16(n))
	return out, nil
}

// Decompress inflates a compressed container and returns the packet inside.
// The container length must match the data exactly and the inflated packet
// may not exceed maxSize bytes (ErrFrameTooLarge).
func Decompress(frame []byte, maxSize int) ([]byte, error) {
	if len(frame) < 3 {
		return nil, fmt.Errorf("%w: container header has %d bytes", ErrTruncated, len(frame))
	}
	if frame[0] != containerHead {
		return nil, fmt.Errorf("%w: container does not start with 0xFF", ErrBadStructure)
	}
	n := int(binary.LittleEndian.Uint16(frame[1:]))
	if n == 0 || n != len(frame)-3 {
		return nil, fmt.Errorf("%w: container declares %d bytes, has %d", ErrBadLength, n, len(frame)-3)
	}
	zr, err := zlib.NewReader(bytes.NewReader(frame[3:]))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadCompression, err)
	}
	defer func() { _ = zr.Close() }()
	out, err := io.ReadAll(io.LimitReader(zr, int64(maxSize)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadCompression, err)
	}
	if len(out) > maxSize {
		return nil, fmt.Errorf("%w: inflated packet exceeds %d bytes", ErrFrameTooLarge, maxSize)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: empty container", ErrBadStructure)
	}
	return out, nil
}
