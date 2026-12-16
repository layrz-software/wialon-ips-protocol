package wialonips

// Code is an acknowledgement code as it appears on the wire. It is a string
// because "01" and "1" are different codes, and unknown codes survive a round trip.
type Code string

// AL codes (response to the login packet).
const (
	LoginOK          Code = "1"  // Unit successfully authorized.
	LoginRejected    Code = "0"  // Wrong version, unknown unit or bad structure.
	LoginBadPassword Code = "01" // Password verification error.
	LoginBadCRC      Code = "10" // Checksum verification error.
)

// ASD codes (response to the short data packet).
const (
	ShortDataBadStructure Code = "-1" // Incorrect packet structure.
	ShortDataBadTime      Code = "0"  // Incorrect time.
	ShortDataOK           Code = "1"  // Packet successfully registered.
	ShortDataBadCoords    Code = "10" // Error receiving coordinates.
	ShortDataBadMotion    Code = "11" // Error receiving speed, course or altitude.
	ShortDataBadSats      Code = "12" // Error receiving the number of satellites.
	ShortDataBadCRC       Code = "13" // Checksum verification error.
)

// AD codes (response to the extended data packet).
const (
	DataBadStructure     Code = "-1"   // Incorrect packet structure.
	DataBadTime          Code = "0"    // Incorrect time.
	DataOK               Code = "1"    // Packet successfully registered.
	DataBadCoords        Code = "10"   // Error receiving coordinates.
	DataBadMotion        Code = "11"   // Error receiving speed, course or altitude.
	DataBadSatsHDOP      Code = "12"   // Error receiving the number of satellites or HDOP.
	DataBadIO            Code = "13"   // Error receiving inputs or outputs.
	DataBadADC           Code = "14"   // Error receiving ADC.
	DataBadParams        Code = "15"   // Error receiving additional parameters.
	DataParamNameTooLong Code = "15.1" // Parameter name too long; it is not registered.
	DataParamNameSpace   Code = "15.2" // Parameter name contains a space; it is not registered.
	DataBadCRC           Code = "16"   // Checksum verification error.
)

// Reply codes shared by AM, AI, AIT and AT.
const (
	ReplyOK     Code = "1"  // Packet received.
	ReplyError  Code = "0"  // Error receiving the packet.
	ReplyBadCRC Code = "01" // Checksum verification error.
)

// VS codes (the device's response to QVS).
const (
	VideoStopBadStructure   Code = "-1" // Packet structure error.
	VideoStopOK             Code = "1"  // Video transmission successfully stopped.
	VideoStopNoChannel      Code = "10" // The requested channel does not exist.
	VideoStopAlreadyStopped Code = "11" // The requested channel is already stopped.
	VideoStopNoSession      Code = "12" // No active session for the date/time or stream type.
	VideoStopUnknown        Code = "13" // Unknown error.
)

// LoginAck is the AL packet.
type LoginAck struct{ Code Code }

// ShortDataAck is the ASD packet.
type ShortDataAck struct{ Code Code }

// DataAck is the AD packet.
type DataAck struct{ Code Code }

// BlackBoxAck is the AB packet.
type BlackBoxAck struct {
	// Count is the number of successfully registered records.
	Count int
	// BadCRC reports a checksum error: the packet is sent with an empty
	// value and Count is ignored.
	BadCRC bool
}

// PingAck is the AP packet.
type PingAck struct{}

// DriverMessageAck is the AM packet.
type DriverMessageAck struct{ Code Code }

// SnapshotAck is the AI packet. Block is the index of the acknowledged block,
// BlockNone for the final "image saved" acknowledgement and BlockNA when the
// index is unknown.
type SnapshotAck struct {
	Block BlockIndex
	Code  Code
}

// DDDInfoAck is the AIT packet.
type DDDInfoAck struct{ Code Code }

// DDDBlockAck is the AT packet. Block is as in SnapshotAck.
type DDDBlockAck struct {
	Block BlockIndex
	Code  Code
}

// Type returns TypeLoginAck.
func (LoginAck) Type() Type { return TypeLoginAck }

// Type returns TypeShortDataAck.
func (ShortDataAck) Type() Type { return TypeShortDataAck }

// Type returns TypeDataAck.
func (DataAck) Type() Type { return TypeDataAck }

// Type returns TypeBlackBoxAck.
func (BlackBoxAck) Type() Type { return TypeBlackBoxAck }

// Type returns TypePingAck.
func (PingAck) Type() Type { return TypePingAck }

// Type returns TypeDriverMessageAck.
func (DriverMessageAck) Type() Type { return TypeDriverMessageAck }

// Type returns TypeSnapshotAck.
func (SnapshotAck) Type() Type { return TypeSnapshotAck }

// Type returns TypeDDDInfoAck.
func (DDDInfoAck) Type() Type { return TypeDDDInfoAck }

// Type returns TypeDDDBlockAck.
func (DDDBlockAck) Type() Type { return TypeDDDBlockAck }

func (LoginAck) isPacket()         {}
func (ShortDataAck) isPacket()     {}
func (DataAck) isPacket()          {}
func (BlackBoxAck) isPacket()      {}
func (PingAck) isPacket()          {}
func (DriverMessageAck) isPacket() {}
func (SnapshotAck) isPacket()      {}
func (DDDInfoAck) isPacket()       {}
func (DDDBlockAck) isPacket()      {}
