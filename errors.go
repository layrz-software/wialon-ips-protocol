package wialonips

import (
	"errors"
	"fmt"
	"strings"
)

// protoError is a sentinel protocol error. Every protoError matches ErrBadData
// under errors.Is, so callers can test for "any malformed input" with one check.
type protoError string

// Error implements error.
func (e protoError) Error() string { return "wialonips: " + string(e) }

// Is reports whether target is the generic ErrBadData sentinel.
func (e protoError) Is(target error) bool { return target == ErrBadData }

// Sentinel errors returned (wrapped) by the framer, Decode and Encode.
// All of them satisfy errors.Is(err, ErrBadData).
var (
	// ErrBadData matches every malformed-input error of this package.
	ErrBadData error = protoError("bad data")
	// ErrTruncated means the input ended before a packet was complete.
	ErrTruncated error = protoError("truncated data")
	// ErrBadLength means a declared length (container, binary size) is invalid
	// or disagrees with the data.
	ErrBadLength error = protoError("invalid length")
	// ErrFrameTooLarge means a frame (or a decompressed packet) exceeds the maximum size.
	ErrFrameTooLarge error = protoError("frame too large")
	// ErrBadCRC means the CRC16 checksum does not match the packet. Reply with
	// the packet's checksum error code (see Reject).
	ErrBadCRC error = protoError("checksum mismatch")
	// ErrBadCompression means a compressed container could not be inflated.
	ErrBadCompression error = protoError("invalid compressed container")
	// ErrUnknownType means the packet type is not part of the protocol.
	ErrUnknownType error = protoError("unknown packet type")
	// ErrBadStructure means the packet has the wrong shape (field count,
	// delimiters, terminator).
	ErrBadStructure error = protoError("invalid packet structure")
	// ErrBadValue means a field holds a value that does not parse.
	ErrBadValue error = protoError("invalid field value")
	// ErrTrailingData means unexpected bytes follow a packet that has no binary part.
	ErrTrailingData error = protoError("trailing data")
	// ErrUnsupportedVersion means the protocol version is unknown or the packet
	// does not exist in the requested version.
	ErrUnsupportedVersion error = protoError("unsupported protocol version")
	// ErrInvalidPacket means a Packet cannot be encoded (forbidden characters,
	// values out of range, ...).
	ErrInvalidPacket error = protoError("invalid packet")
)

// fieldKind classifies which group of fields failed to parse, so that Reject
// can pick the matching ASD/AD error code.
type fieldKind uint8

const (
	fieldNone fieldKind = iota
	fieldTime
	fieldCoords
	fieldMotion
	fieldSats
	fieldIO
	fieldADC
	fieldParams
)

// fieldErr tags err with the field group it came from.
type fieldErr struct {
	kind fieldKind
	err  error
}

func (e *fieldErr) Error() string { return e.err.Error() }
func (e *fieldErr) Unwrap() error { return e.err }

// tag wraps err with kind (nil stays nil).
func tag(kind fieldKind, err error) error {
	if err == nil {
		return nil
	}
	return &fieldErr{kind: kind, err: err}
}

// DecodeError is returned by Decode when the packet type could be identified.
// It wraps the underlying sentinel, so errors.Is keeps working, and carries
// what a server needs to build a negative acknowledgement (see Reject).
type DecodeError struct {
	// Type is the packet type that failed to decode.
	Type Type
	// Block is the block index of a snapshot or DDD block packet when it was
	// readable, BlockNA otherwise.
	Block BlockIndex
	// Err is the underlying error.
	Err error

	kind fieldKind
}

// Error implements error.
func (e *DecodeError) Error() string {
	return fmt.Sprintf("wialonips: decoding %q packet: %s", string(e.Type), strings.TrimPrefix(e.Err.Error(), "wialonips: "))
}

// Unwrap returns the underlying error.
func (e *DecodeError) Unwrap() error { return e.Err }

// newDecodeError wraps err for packet type t.
func newDecodeError(t Type, block BlockIndex, err error) *DecodeError {
	de := &DecodeError{Type: t, Block: block, Err: err}
	var fe *fieldErr
	if errors.As(err, &fe) {
		de.kind = fe.kind
	}
	return de
}
