package main

import (
	"fmt"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// loginMeanings explains the AL codes.
var loginMeanings = map[wialonips.Code]string{
	wialonips.LoginOK:          "unit authorized",
	wialonips.LoginRejected:    "rejected: wrong protocol version, unknown unit or bad packet structure",
	wialonips.LoginBadPassword: "password verification error",
	wialonips.LoginBadCRC:      "checksum verification error",
}

// shortDataMeanings explains the ASD codes.
var shortDataMeanings = map[wialonips.Code]string{
	wialonips.ShortDataBadStructure: "incorrect packet structure",
	wialonips.ShortDataBadTime:      "incorrect time",
	wialonips.ShortDataOK:           "packet registered",
	wialonips.ShortDataBadCoords:    "error receiving coordinates",
	wialonips.ShortDataBadMotion:    "error receiving speed, course or altitude",
	wialonips.ShortDataBadSats:      "error receiving the number of satellites",
	wialonips.ShortDataBadCRC:       "checksum verification error",
}

// dataMeanings explains the AD codes.
var dataMeanings = map[wialonips.Code]string{
	wialonips.DataBadStructure:     "incorrect packet structure",
	wialonips.DataBadTime:          "incorrect time",
	wialonips.DataOK:               "packet registered",
	wialonips.DataBadCoords:        "error receiving coordinates",
	wialonips.DataBadMotion:        "error receiving speed, course or altitude",
	wialonips.DataBadSatsHDOP:      "error receiving the number of satellites or HDOP",
	wialonips.DataBadIO:            "error receiving inputs or outputs",
	wialonips.DataBadADC:           "error receiving ADC",
	wialonips.DataBadParams:        "error receiving additional parameters",
	wialonips.DataParamNameTooLong: "parameter name too long, not registered",
	wialonips.DataParamNameSpace:   "parameter name contains a space, not registered",
	wialonips.DataBadCRC:           "checksum verification error",
}

// replyMeanings explains the codes shared by AM, AI, AIT and AT.
var replyMeanings = map[wialonips.Code]string{
	wialonips.ReplyOK:     "packet received",
	wialonips.ReplyError:  "error receiving the packet",
	wialonips.ReplyBadCRC: "checksum verification error",
}

// meaning looks a code up in table.
func meaning(table map[wialonips.Code]string, c wialonips.Code) string {
	if m, ok := table[c]; ok {
		return m
	}
	return "unknown code"
}

// describeReply renders a server acknowledgement and reports whether it means
// success. It returns ok=false and an empty text for packets that are not
// acknowledgements.
func describeReply(p wialonips.Packet) (text string, ok bool) {
	switch a := p.(type) {
	case *wialonips.LoginAck:
		return fmt.Sprintf("AL code=%s (%s)", a.Code, meaning(loginMeanings, a.Code)), a.Code == wialonips.LoginOK
	case *wialonips.ShortDataAck:
		return fmt.Sprintf("ASD code=%s (%s)", a.Code, meaning(shortDataMeanings, a.Code)), a.Code == wialonips.ShortDataOK
	case *wialonips.DataAck:
		return fmt.Sprintf("AD code=%s (%s)", a.Code, meaning(dataMeanings, a.Code)), a.Code == wialonips.DataOK
	case *wialonips.BlackBoxAck:
		if a.BadCRC {
			return "AB empty (checksum verification error)", false
		}
		return fmt.Sprintf("AB records=%d", a.Count), true
	case *wialonips.PingAck:
		return "AP", true
	case *wialonips.DriverMessageAck:
		return fmt.Sprintf("AM code=%s (%s)", a.Code, meaning(replyMeanings, a.Code)), a.Code == wialonips.ReplyOK
	case *wialonips.SnapshotAck:
		return fmt.Sprintf("AI block=%s code=%s (%s)", blockName(a.Block), a.Code, meaning(replyMeanings, a.Code)), a.Code == wialonips.ReplyOK
	}
	return "", false
}

// blockName renders a block index of an acknowledgement.
func blockName(b wialonips.BlockIndex) string {
	switch b {
	case wialonips.BlockNone:
		return "final"
	case wialonips.BlockNA:
		return "NA"
	}
	return fmt.Sprint(int(b))
}
