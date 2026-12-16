package wialonips

import "errors"

// NewLoginAck returns an AL packet with the given code.
func NewLoginAck(c Code) *LoginAck { return &LoginAck{Code: c} }

// NewShortDataAck returns an ASD packet with the given code.
func NewShortDataAck(c Code) *ShortDataAck { return &ShortDataAck{Code: c} }

// NewDataAck returns an AD packet with the given code.
func NewDataAck(c Code) *DataAck { return &DataAck{Code: c} }

// NewBlackBoxAck returns an AB packet reporting n registered records.
func NewBlackBoxAck(n int) *BlackBoxAck { return &BlackBoxAck{Count: n} }

// NewDriverMessageAck returns an AM packet with the given code.
func NewDriverMessageAck(c Code) *DriverMessageAck { return &DriverMessageAck{Code: c} }

// NewSnapshotAck returns an AI packet for a block.
func NewSnapshotAck(b BlockIndex, c Code) *SnapshotAck { return &SnapshotAck{Block: b, Code: c} }

// NewDDDInfoAck returns an AIT packet with the given code.
func NewDDDInfoAck(c Code) *DDDInfoAck { return &DDDInfoAck{Code: c} }

// NewDDDBlockAck returns an AT packet for a block.
func NewDDDBlockAck(b BlockIndex, c Code) *DDDBlockAck { return &DDDBlockAck{Block: b, Code: c} }

// Acks returns the positive acknowledgements a server sends for a device
// packet, in order, or nil when the packet needs none (or is not a device
// packet). Server logic (unknown unit, wrong password, ...) is the caller's:
// replace the login ack with a LoginAck carrying LoginRejected or
// LoginBadPassword when needed. A snapshot block gets AI "ind;1", and the last
// block (Index == Count) additionally gets the final "#AI#1". DDD blocks get
// AT "ind;1"; the caller sends the final "#AT#1" once Count blocks arrived.
func Acks(p Packet) []Packet {
	switch p := p.(type) {
	case *Login, Login:
		return []Packet{NewLoginAck(LoginOK)}
	case *ShortData, ShortData:
		return []Packet{NewShortDataAck(ShortDataOK)}
	case *Data, Data:
		return []Packet{NewDataAck(DataOK)}
	case *BlackBox:
		return []Packet{NewBlackBoxAck(len(p.Records))}
	case BlackBox:
		return []Packet{NewBlackBoxAck(len(p.Records))}
	case *Ping, Ping:
		return []Packet{&PingAck{}}
	case *DriverMessage, DriverMessage:
		return []Packet{NewDriverMessageAck(ReplyOK)}
	case *Snapshot:
		return snapshotAcks(p)
	case Snapshot:
		return snapshotAcks(&p)
	case *DDDInfo, DDDInfo:
		return []Packet{NewDDDInfoAck(ReplyOK)}
	case *DDDBlock:
		return []Packet{NewDDDBlockAck(BlockIndex(p.Index), ReplyOK)}
	case DDDBlock:
		return []Packet{NewDDDBlockAck(BlockIndex(p.Index), ReplyOK)}
	}
	return nil
}

func snapshotAcks(s *Snapshot) []Packet {
	acks := []Packet{NewSnapshotAck(BlockIndex(s.Index), ReplyOK)}
	if s.Index == s.Count {
		acks = append(acks, NewSnapshotAck(BlockNone, ReplyOK))
	}
	return acks
}

// Reject returns the negative acknowledgement a server should send for a
// packet that failed to decode, or nil when the error carries no packet type
// or the protocol defines no response (for example US and UC).
//
// A checksum error maps to the packet's checksum code (AL 10, ASD 13, AD 16,
// empty AB, AM/AIT/AI/AT 01), a bad field to the matching ASD/AD code (time 0,
// coordinates 10, speed/course/altitude 11, satellites/HDOP 12, inputs/outputs
// 13, ADC 14, parameters 15) and any other failure to the structure error
// code (AL 0, ASD/AD -1, AB 0, AM 0, AI/AT "NA;0", AIT 0).
func Reject(err error) Packet {
	var de *DecodeError
	if !errors.As(err, &de) {
		return nil
	}
	crc := errors.Is(de.Err, ErrBadCRC)
	switch de.Type {
	case TypeLogin:
		return NewLoginAck(pick(crc, LoginBadCRC, LoginRejected))
	case TypeShortData:
		return NewShortDataAck(pick(crc, ShortDataBadCRC, fieldCode(de.kind, ShortDataBadStructure)))
	case TypeData:
		return NewDataAck(pick(crc, DataBadCRC, fieldCode(de.kind, DataBadStructure)))
	case TypeBlackBox:
		return &BlackBoxAck{BadCRC: crc}
	case TypeDriverMessage:
		return NewDriverMessageAck(pick(crc, ReplyBadCRC, ReplyError))
	case TypeSnapshot:
		return NewSnapshotAck(de.Block, pick(crc, ReplyBadCRC, ReplyError))
	case TypeDDDBlock:
		return NewDDDBlockAck(de.Block, pick(crc, ReplyBadCRC, ReplyError))
	case TypeDDDInfo:
		return NewDDDInfoAck(pick(crc, ReplyBadCRC, ReplyError))
	}
	return nil
}

func pick(cond bool, yes, no Code) Code {
	if cond {
		return yes
	}
	return no
}

// fieldCode maps a failed field group to the shared ASD/AD error codes.
func fieldCode(k fieldKind, fallback Code) Code {
	switch k {
	case fieldTime:
		return "0"
	case fieldCoords:
		return "10"
	case fieldMotion:
		return "11"
	case fieldSats:
		return "12"
	case fieldIO:
		return pick(fallback == DataBadStructure, DataBadIO, fallback)
	case fieldADC:
		return pick(fallback == DataBadStructure, DataBadADC, fallback)
	case fieldParams:
		return pick(fallback == DataBadStructure, DataBadParams, fallback)
	}
	return fallback
}
