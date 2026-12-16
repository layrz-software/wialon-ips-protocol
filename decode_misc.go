package wialonips

import (
	"fmt"
	"strings"
	"time"
)

// isAck reports whether t is a server acknowledgement with a code.
func isAck(t Type) bool {
	switch t {
	case TypeLoginAck, TypeShortDataAck, TypeDataAck, TypeBlackBoxAck,
		TypeDriverMessageAck, TypeSnapshotAck, TypeDDDInfoAck, TypeDDDBlockAck:
		return true
	}
	return false
}

// needFields splits body on ';' and checks the field count.
func needFields(t Type, body string, n int) ([]string, error) {
	f := strings.Split(body, ";")
	if len(f) != n {
		return nil, fmt.Errorf("%w: %s packet has %d fields, want %d", ErrBadStructure, t, len(f), n)
	}
	return f, nil
}

// code validates an acknowledgement code.
func code(s string) (Code, error) {
	if s == "" || strings.Contains(s, ";") {
		return "", fmt.Errorf("%w: code %q", ErrBadStructure, s)
	}
	return Code(s), nil
}

// ack decodes the server responses that carry a code.
func (d *dec) ack(t Type, body string) (Packet, error) {
	switch t {
	case TypeBlackBoxAck:
		if body == "" {
			return &BlackBoxAck{BadCRC: true}, nil
		}
		n, err := parseUint(body)
		if err != nil {
			return nil, err
		}
		return &BlackBoxAck{Count: n}, nil
	case TypeSnapshotAck, TypeDDDBlockAck:
		return blockAck(t, body)
	}
	c, err := code(body)
	if err != nil {
		return nil, err
	}
	switch t {
	case TypeLoginAck:
		return &LoginAck{Code: c}, nil
	case TypeShortDataAck:
		return &ShortDataAck{Code: c}, nil
	case TypeDataAck:
		return &DataAck{Code: c}, nil
	case TypeDriverMessageAck:
		return &DriverMessageAck{Code: c}, nil
	default:
		return &DDDInfoAck{Code: c}, nil
	}
}

// blockAck decodes AI and AT: "Ind;Code", "NA;Code" or just "Code" (final).
func blockAck(t Type, body string) (Packet, error) {
	block, c := BlockNone, Code("")
	if before, after, ok := strings.Cut(body, ";"); ok {
		if before == na {
			block = BlockNA
		} else {
			n, err := parseUint(before)
			if err != nil {
				return nil, err
			}
			block = BlockIndex(n)
		}
		body = after
	}
	c, err := code(body)
	if err != nil {
		return nil, err
	}
	if t == TypeSnapshotAck {
		return &SnapshotAck{Block: block, Code: c}, nil
	}
	return &DDDBlockAck{Block: block, Code: c}, nil
}

// binary decodes I, US, UC and T.
func (d *dec) binary(t Type, body string, bin []byte) (Packet, error) {
	var (
		f   []string
		err error
	)
	switch t {
	case TypeSnapshot:
		f, _, err = d.fields(body, 6, 7, crcBin, bin)
	case TypeDDDBlock:
		f, _, err = d.fields(body, -1, 4, crcBin, bin)
	default:
		f, _, err = d.fields(body, 1, 2, crcBin, bin)
	}
	if err != nil {
		return nil, err
	}
	sz, err := parseUint(f[typeTable[t].binIdx])
	if err != nil {
		return nil, err
	}
	if sz != len(bin) {
		return nil, fmt.Errorf("%w: header declares %d bytes, packet has %d", ErrBadLength, sz, len(bin))
	}
	data := append([]byte(nil), bin...)
	switch t {
	case TypeUploadFirmware:
		return &UploadFirmware{Data: data}, nil
	case TypeUploadConfig:
		return &UploadConfig{Data: data}, nil
	case TypeDDDBlock:
		idx, err := parseUint(f[2])
		if err != nil {
			return nil, err
		}
		return &DDDBlock{Code: f[0], Index: idx, Data: data}, nil
	}
	s := &Snapshot{Data: data}
	if s.Index, err = parseUint(f[1]); err != nil {
		return nil, err
	}
	if s.Count, err = parseUint(f[2]); err != nil {
		return nil, err
	}
	if s.Time, err = parseSecTime(f[3], f[4]); err != nil {
		return nil, err
	}
	if f[5] == "" {
		return nil, fmt.Errorf("%w: empty image name", ErrBadValue)
	}
	s.Name = f[5]
	return s, nil
}

// parseSecTime parses a date and a time field that carry no fraction.
func parseSecTime(date, clock string) (time.Time, error) {
	if strings.Contains(clock, ".") {
		return time.Time{}, fmt.Errorf("%w: time %q has a fraction", ErrBadValue, clock)
	}
	return parseDateTime(date, clock)
}

// dddInfo decodes IT.
func (d *dec) dddInfo(body string) (Packet, error) {
	f, _, err := d.fields(body, -1, 6, crcText, nil)
	if err != nil {
		return nil, err
	}
	t, err := parseSecTime(f[0], f[1])
	if err != nil {
		return nil, err
	}
	n, err := parseUint(f[4])
	if err != nil {
		return nil, err
	}
	return &DDDInfo{Time: t, DriverID: f[2], Code: f[3], Count: n}, nil
}

// video decodes LV, PB and VF.
func (d *dec) video(t Type, info typeInfo, body string, bin []byte) (Packet, error) {
	f, err := needFields(t, body, info.binIdx+1)
	if err != nil {
		return nil, err
	}
	sz, err := parseUint(f[info.binIdx])
	if err != nil {
		return nil, err
	}
	if sz != len(bin) {
		return nil, fmt.Errorf("%w: header declares %d bytes, packet has %d", ErrBadLength, sz, len(bin))
	}
	data := append([]byte(nil), bin...)
	tm, err := parseSecTime(f[0], f[1])
	if err != nil {
		return nil, err
	}
	if t == TypeVideoFile {
		nums, err := parseUints(f[2:6])
		if err != nil {
			return nil, err
		}
		return &VideoFile{Time: tm, Duration: time.Duration(nums[0]) * time.Second,
			Channel: nums[1], Container: nums[2], Encoding: nums[3], Data: data}, nil
	}
	nums, err := parseUints(f[2:4])
	if err != nil {
		return nil, err
	}
	if t == TypeLiveStream {
		return &LiveStream{Time: tm, Channel: nums[0], Encoding: nums[1], Data: data}, nil
	}
	return &Playback{Time: tm, Channel: nums[0], Encoding: nums[1], Data: data}, nil
}

// parseUints parses a list of non-negative integers.
func parseUints(f []string) ([]int, error) {
	out := make([]int, len(f))
	for i, s := range f {
		n, err := parseUint(s)
		if err != nil {
			return nil, err
		}
		out[i] = n
	}
	return out, nil
}

// host validates a media server address.
func host(s string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("%w: empty host address", ErrBadValue)
	}
	return s, nil
}

// command decodes the commands without binary part and the VS/TM packets.
func (d *dec) command(t Type, body string) (Packet, error) {
	switch t {
	case TypeQueryDDD:
		if body == "" || strings.Contains(body, ";") {
			return nil, fmt.Errorf("%w: driver id %q", ErrBadValue, body)
		}
		return &QueryDDD{DriverID: body}, nil
	case TypeQueryLiveStream:
		f, err := needFields(t, body, 3)
		if err != nil {
			return nil, err
		}
		h, err := host(f[0])
		if err != nil {
			return nil, err
		}
		n, err := parseUints(f[1:])
		if err != nil {
			return nil, err
		}
		return &QueryLiveStream{HostIP: h, Channel: n[0], Stream: StreamType(n[1])}, nil
	case TypeQueryPlayback:
		f, err := needFields(t, body, 5)
		if err != nil {
			return nil, err
		}
		h, err := host(f[0])
		if err != nil {
			return nil, err
		}
		tm, err := parseSecTime(f[1], f[2])
		if err != nil {
			return nil, err
		}
		n, err := parseUints(f[3:])
		if err != nil {
			return nil, err
		}
		return &QueryPlayback{HostIP: h, Time: tm, Channel: n[0], Stream: StreamType(n[1])}, nil
	case TypeStopVideo:
		f, err := needFields(t, body, 4)
		if err != nil {
			return nil, err
		}
		tm, err := parseSecTime(f[0], f[1])
		if err != nil {
			return nil, err
		}
		n, err := parseUints(f[2:])
		if err != nil {
			return nil, err
		}
		return &StopVideo{Time: tm, Channel: n[0], Stream: StreamType(n[1])}, nil
	case TypeStopVideoReply:
		f, err := needFields(t, body, 2)
		if err != nil {
			return nil, err
		}
		ch, err := parseUint(f[0])
		if err != nil {
			return nil, err
		}
		c, err := code(f[1])
		if err != nil {
			return nil, err
		}
		return &StopVideoReply{Channel: ch, Code: c}, nil
	case TypeQueryVideoFile:
		return queryVideoFile(body)
	case TypeQueryTimeline:
		return queryTimeline(body)
	default:
		return timeline(body)
	}
}

// queryVideoFile decodes QVF.
func queryVideoFile(body string) (Packet, error) {
	f, err := needFields(TypeQueryVideoFile, body, 6)
	if err != nil {
		return nil, err
	}
	h, err := host(f[0])
	if err != nil {
		return nil, err
	}
	tm, err := parseSecTime(f[1], f[2])
	if err != nil {
		return nil, err
	}
	n, err := parseUints(f[3:])
	if err != nil {
		return nil, err
	}
	return &QueryVideoFile{HostIP: h, Time: tm, Duration: time.Duration(n[0]) * time.Second,
		Channel: n[1], Stream: StreamType(n[2])}, nil
}

// queryTimeline decodes QTM: sDate;sTime;eDate;eTime;ch[,ch...].
func queryTimeline(body string) (Packet, error) {
	f, err := needFields(TypeQueryTimeline, body, 5)
	if err != nil {
		return nil, err
	}
	q := &QueryTimeline{}
	if q.Start, err = parseSecTime(f[0], f[1]); err != nil {
		return nil, err
	}
	if q.End, err = parseSecTime(f[2], f[3]); err != nil {
		return nil, err
	}
	for _, s := range strings.Split(f[4], ",") {
		ch, err := parseUint(strings.TrimSpace(s))
		if err != nil {
			return nil, err
		}
		q.Channels = append(q.Channels, ch)
	}
	return q, nil
}

// timeline decodes TM: seqNum;count;list.
func timeline(body string) (Packet, error) {
	f, err := needFields(TypeTimeline, body, 3)
	if err != nil {
		return nil, err
	}
	n, err := parseUints(f[:2])
	if err != nil {
		return nil, err
	}
	tl := &Timeline{Seq: n[0], Count: n[1]}
	if f[2] != "" {
		for _, name := range strings.Split(f[2], ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				return nil, fmt.Errorf("%w: empty file name in timeline", ErrBadStructure)
			}
			tl.Files = append(tl.Files, name)
		}
	}
	return tl, nil
}
