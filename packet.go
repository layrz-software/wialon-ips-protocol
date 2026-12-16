package wialonips

import "time"

// Type is the packet type that appears between the two '#' of a frame.
type Type string

// Packet types (Wialon IPS v2.2, "Packet Types" table).
const (
	TypeLogin            Type = "L"   // Login, device to server.
	TypeLoginAck         Type = "AL"  // Response to L.
	TypeShortData        Type = "SD"  // Short data, device to server.
	TypeShortDataAck     Type = "ASD" // Response to SD.
	TypeData             Type = "D"   // Extended data, device to server.
	TypeDataAck          Type = "AD"  // Response to D.
	TypeBlackBox         Type = "B"   // Black box, device to server.
	TypeBlackBoxAck      Type = "AB"  // Response to B.
	TypeQueryLiveStream  Type = "QLV" // Request live stream, server to device.
	TypeLiveStream       Type = "LV"  // Live stream data, device to video server.
	TypeQueryPlayback    Type = "QPB" // Request playback, server to device.
	TypePlayback         Type = "PB"  // Playback data, device to video server.
	TypeStopVideo        Type = "QVS" // Stop video transmission, server to device.
	TypeStopVideoReply   Type = "VS"  // Response to QVS, device to video server.
	TypeQueryVideoFile   Type = "QVF" // Request video file, server to device.
	TypeVideoFile        Type = "VF"  // Video file data, device to video server.
	TypeQueryTimeline    Type = "QTM" // Request timeline, server to device.
	TypeTimeline         Type = "TM"  // Timeline, device to server.
	TypePing             Type = "P"   // Ping, device to server.
	TypePingAck          Type = "AP"  // Response to P.
	TypeUploadFirmware   Type = "US"  // Upload firmware, server to device.
	TypeUploadConfig     Type = "UC"  // Upload configuration, server to device.
	TypeDriverMessage    Type = "M"   // Message to/from the driver, both directions.
	TypeDriverMessageAck Type = "AM"  // Response to M.
	TypeQuerySnapshot    Type = "QI"  // Query snapshot, server to device.
	TypeSnapshot         Type = "I"   // Snapshot block, device to server.
	TypeSnapshotAck      Type = "AI"  // Response to I.
	TypeQueryDDD         Type = "QT"  // Query DDD file, server to device.
	TypeDDDInfo          Type = "IT"  // DDD file information, device to server.
	TypeDDDInfoAck       Type = "AIT" // Response to IT.
	TypeDDDBlock         Type = "T"   // DDD file block, device to server.
	TypeDDDBlockAck      Type = "AT"  // Response to T.
	// TypeCustom is not a wire type: a custom message is a bare text line
	// without the '#TYPE#' prefix.
	TypeCustom Type = ""
)

// crcMode says where the CRC16 of a packet type lives in IPS 2.0.
type crcMode uint8

const (
	crcNone crcMode = iota // no checksum
	crcText                // last ';' field (or '|' for B), over the text before it
	crcBin                 // last header field, over the binary part only
)

// typeInfo describes how a packet type is framed.
type typeInfo struct {
	crc    crcMode
	binIdx int // index of the size field in the header (-1: no binary part)
}

var typeTable = map[Type]typeInfo{
	TypeLogin: {crcText, -1}, TypeLoginAck: {crcNone, -1},
	TypeShortData: {crcText, -1}, TypeShortDataAck: {crcNone, -1},
	TypeData: {crcText, -1}, TypeDataAck: {crcNone, -1},
	TypeBlackBox: {crcText, -1}, TypeBlackBoxAck: {crcNone, -1},
	TypeQueryLiveStream: {crcNone, -1}, TypeLiveStream: {crcNone, 4},
	TypeQueryPlayback: {crcNone, -1}, TypePlayback: {crcNone, 4},
	TypeStopVideo: {crcNone, -1}, TypeStopVideoReply: {crcNone, -1},
	TypeQueryVideoFile: {crcNone, -1}, TypeVideoFile: {crcNone, 6},
	TypeQueryTimeline: {crcNone, -1}, TypeTimeline: {crcNone, -1},
	TypePing: {crcNone, -1}, TypePingAck: {crcNone, -1},
	TypeUploadFirmware: {crcBin, 0}, TypeUploadConfig: {crcBin, 0},
	TypeDriverMessage: {crcText, -1}, TypeDriverMessageAck: {crcNone, -1},
	TypeQuerySnapshot: {crcNone, -1}, TypeSnapshot: {crcBin, 0}, TypeSnapshotAck: {crcNone, -1},
	TypeQueryDDD: {crcNone, -1}, TypeDDDInfo: {crcText, -1}, TypeDDDInfoAck: {crcNone, -1},
	TypeDDDBlock: {crcBin, 1}, TypeDDDBlockAck: {crcNone, -1},
}

// Packet is implemented by every packet type of this package (the interface
// is sealed). Decode returns pointers (*Login, *Data, ...); Encode accepts
// both values and pointers.
type Packet interface {
	// Type returns the wire type of the packet.
	Type() Type
	isPacket()
}

// Record is a Packet that can be carried inside a BlackBox: *ShortData or *Data.
type Record interface {
	Packet
	isRecord()
}

// BlockIndex identifies a block of a snapshot or DDD transfer in an
// acknowledgement. Non-negative values are the block index.
type BlockIndex int

const (
	// BlockNone marks the final acknowledgement ("#AI#1"): the whole file was received.
	BlockNone BlockIndex = -1
	// BlockNA marks an index that could not be read ("#AI#NA;0").
	BlockNA BlockIndex = -2
)

// Login is the L packet that opens every connection (device to server).
type Login struct {
	// Version is the protocol version spoken by the device. Decode detects it;
	// Encode uses it, falling back to the WithVersion option (default 2.0).
	Version Version
	// ID is the IMEI, ID or serial number of the controller.
	ID string
	// Password is the access password. Empty means none (sent as NA), so a
	// literal password "NA" cannot be represented.
	Password string
}

// ShortData is the SD packet: navigation data only.
type ShortData struct {
	Navigation
}

// Data is the D packet: navigation data plus sensors and parameters.
type Data struct {
	Navigation
	// HDOP is the horizontal dilution of precision.
	HDOP Opt[float64]
	// Inputs is the bitmask of digital inputs (bit 0 is input 1).
	Inputs Opt[int64]
	// Outputs is the bitmask of digital outputs (bit 0 is output 1).
	Outputs Opt[int64]
	// ADC holds the analog inputs, numbered from 1. Empty means none.
	ADC []float64
	// IButton is the driver key code. Empty means none (sent as NA).
	IButton string
	// Params are the additional parameters. Empty means none (sent as NA).
	Params []Param
}

// BlackBox is the B packet: up to MaxBlackBoxRecords *ShortData / *Data
// records recorded in the past.
type BlackBox struct {
	Records []Record
}

// MaxBlackBoxRecords is the maximum number of records in one B packet.
const MaxBlackBoxRecords = 5000

// DriverMessage is the M packet, sent by the server to the driver or by the
// device to the server. It must not contain CR or LF.
type DriverMessage struct {
	Text string
}

// CustomMessage is a custom command sent to the device: a bare text line
// (decoded from any frame that does not start with '#').
type CustomMessage struct {
	// Text must be non-empty, free of CR/LF and must not start with '#' or 0xFF.
	Text string
}

// Ping is the P packet that keeps the connection alive.
type Ping struct{}

// QuerySnapshot is the QI command asking the device for a photo.
type QuerySnapshot struct{}

// Snapshot is the I packet: one block of an image.
type Snapshot struct {
	// Index is the block number, from zero.
	Index int
	// Count is the number of the last block (numbering from zero).
	Count int
	// Time is the capture time (UTC, second resolution).
	Time time.Time
	// Name is the image name, for example "sample.jpg".
	Name string
	// Data is the binary block (the size field is derived from it).
	Data []byte
}

// QueryDDD is the QT command asking for the tachograph file of a driver.
type QueryDDD struct {
	DriverID string
}

// DDDInfo is the IT packet announcing a tachograph file (IPS 2.0 only).
type DDDInfo struct {
	// Time is the file time (UTC, second resolution).
	Time time.Time
	// DriverID identifies the driver.
	DriverID string
	// Code is an error code; empty when there is no error.
	Code string
	// Count is the total number of DDD blocks.
	Count int
}

// DDDBlock is the T packet: one block of a tachograph file (IPS 2.0 only).
type DDDBlock struct {
	// Code is an error code; empty when there is no error.
	Code string
	// Index is the block number, from zero.
	Index int
	// Data is the binary block.
	Data []byte
}

// UploadFirmware is the US command carrying new firmware.
type UploadFirmware struct {
	Data []byte
}

// UploadConfig is the UC command carrying a configuration file.
type UploadConfig struct {
	Data []byte
}

// Type returns TypeLogin. Method receivers are values so that both T and *T implement Packet.
func (Login) Type() Type { return TypeLogin }

// Type returns TypeShortData.
func (ShortData) Type() Type { return TypeShortData }

// Type returns TypeData.
func (Data) Type() Type { return TypeData }

// Type returns TypeBlackBox.
func (BlackBox) Type() Type { return TypeBlackBox }

// Type returns TypeDriverMessage.
func (DriverMessage) Type() Type { return TypeDriverMessage }

// Type returns TypeCustom.
func (CustomMessage) Type() Type { return TypeCustom }

// Type returns TypePing.
func (Ping) Type() Type { return TypePing }

// Type returns TypeQuerySnapshot.
func (QuerySnapshot) Type() Type { return TypeQuerySnapshot }

// Type returns TypeSnapshot.
func (Snapshot) Type() Type { return TypeSnapshot }

// Type returns TypeQueryDDD.
func (QueryDDD) Type() Type { return TypeQueryDDD }

// Type returns TypeDDDInfo.
func (DDDInfo) Type() Type { return TypeDDDInfo }

// Type returns TypeDDDBlock.
func (DDDBlock) Type() Type { return TypeDDDBlock }

// Type returns TypeUploadFirmware.
func (UploadFirmware) Type() Type { return TypeUploadFirmware }

// Type returns TypeUploadConfig.
func (UploadConfig) Type() Type { return TypeUploadConfig }

func (Login) isPacket()          {}
func (ShortData) isPacket()      {}
func (Data) isPacket()           {}
func (BlackBox) isPacket()       {}
func (DriverMessage) isPacket()  {}
func (CustomMessage) isPacket()  {}
func (Ping) isPacket()           {}
func (QuerySnapshot) isPacket()  {}
func (Snapshot) isPacket()       {}
func (QueryDDD) isPacket()       {}
func (DDDInfo) isPacket()        {}
func (DDDBlock) isPacket()       {}
func (UploadFirmware) isPacket() {}
func (UploadConfig) isPacket()   {}

func (ShortData) isRecord() {}
func (Data) isRecord()      {}
