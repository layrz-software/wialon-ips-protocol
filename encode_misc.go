package wialonips

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// buildAck renders the acknowledgements; ok is false for other packets.
func buildAck(p Packet) (wire, bool, error) {
	var (
		w   wire
		err error
	)
	switch p := p.(type) {
	case *LoginAck:
		w, err = simpleAck(TypeLoginAck, p.Code)
	case *ShortDataAck:
		w, err = simpleAck(TypeShortDataAck, p.Code)
	case *DataAck:
		w, err = simpleAck(TypeDataAck, p.Code)
	case *DriverMessageAck:
		w, err = simpleAck(TypeDriverMessageAck, p.Code)
	case *DDDInfoAck:
		w, err = simpleAck(TypeDDDInfoAck, p.Code)
	case *SnapshotAck:
		w, err = blockAckWire(TypeSnapshotAck, p.Block, p.Code)
	case *DDDBlockAck:
		w, err = blockAckWire(TypeDDDBlockAck, p.Block, p.Code)
	case *BlackBoxAck:
		w = wire{typ: TypeBlackBoxAck}
		if !p.BadCRC {
			var s string
			if s, err = nonNeg("record count", p.Count); err == nil {
				w.body = s
			}
		}
	default:
		return wire{}, false, nil
	}
	return w, true, err
}

func simpleAck(t Type, c Code) (wire, error) {
	s, err := encCode(c)
	return wire{typ: t, body: s}, err
}

func blockAckWire(t Type, b BlockIndex, c Code) (wire, error) {
	s, err := encCode(c)
	if err != nil {
		return wire{}, err
	}
	switch {
	case b == BlockNone:
		return wire{typ: t, body: s}, nil
	case b == BlockNA:
		return wire{typ: t, body: na + ";" + s}, nil
	case b >= 0:
		return wire{typ: t, body: strconv.Itoa(int(b)) + ";" + s}, nil
	}
	return wire{}, fmt.Errorf("%w: block index %d", ErrInvalidPacket, b)
}

// hostOf validates a media server address.
func hostOf(s string) (string, error) {
	if s == "" || strings.ContainsAny(s, ";\r\n") {
		return "", fmt.Errorf("%w: host address %q", ErrInvalidPacket, s)
	}
	return s, nil
}

// join concatenates field groups.
func join(groups ...[]string) []string {
	var out []string
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// buildVideo renders the video packets, QTM and TM.
func buildVideo(p Packet) (wire, error) {
	switch p := p.(type) {
	case *QueryLiveStream:
		h, err := hostOf(p.HostIP)
		if err != nil {
			return wire{}, err
		}
		n, err := nonNegs("number", p.Channel, int(p.Stream))
		if err != nil {
			return wire{}, err
		}
		return plainText(TypeQueryLiveStream, join([]string{h}, n)...)
	case *QueryPlayback:
		h, err := hostOf(p.HostIP)
		if err != nil {
			return wire{}, err
		}
		tm, err := secTime(p.Time)
		if err != nil {
			return wire{}, err
		}
		n, err := nonNegs("number", p.Channel, int(p.Stream))
		if err != nil {
			return wire{}, err
		}
		return plainText(TypeQueryPlayback, join([]string{h}, tm, n)...)
	case *StopVideo:
		tm, err := secTime(p.Time)
		if err != nil {
			return wire{}, err
		}
		n, err := nonNegs("number", p.Channel, int(p.Stream))
		if err != nil {
			return wire{}, err
		}
		return plainText(TypeStopVideo, join(tm, n)...)
	case *StopVideoReply:
		c, err := encCode(p.Code)
		if err != nil {
			return wire{}, err
		}
		n, err := nonNeg("channel", p.Channel)
		if err != nil {
			return wire{}, err
		}
		return plainText(TypeStopVideoReply, n, c)
	case *QueryVideoFile:
		return buildQueryVideoFile(p)
	case *QueryTimeline:
		return buildQueryTimeline(p)
	case *Timeline:
		return buildTimeline(p)
	case *LiveStream:
		return mediaWire(TypeLiveStream, p.Time, p.Data, p.Channel, p.Encoding)
	case *Playback:
		return mediaWire(TypePlayback, p.Time, p.Data, p.Channel, p.Encoding)
	case *VideoFile:
		return buildVideoFile(p)
	}
	return wire{}, fmt.Errorf("%w: unsupported packet %T", ErrInvalidPacket, p)
}

// mediaWire renders LV and PB: date;time;chNum;encode;dataLen plus data.
func mediaWire(t Type, tm time.Time, data []byte, ch, enc int) (wire, error) {
	ts, err := secTime(tm)
	if err != nil {
		return wire{}, err
	}
	n, err := nonNegs("number", ch, enc, len(data))
	if err != nil {
		return wire{}, err
	}
	w, err := plainText(t, join(ts, n)...)
	w.bin = data
	return w, err
}

// buildVideoFile renders VF.
func buildVideoFile(p *VideoFile) (wire, error) {
	ts, err := secTime(p.Time)
	if err != nil {
		return wire{}, err
	}
	dur, err := seconds(p.Duration)
	if err != nil {
		return wire{}, err
	}
	n, err := nonNegs("number", p.Channel, p.Container, p.Encoding, len(p.Data))
	if err != nil {
		return wire{}, err
	}
	w, err := plainText(TypeVideoFile, join(ts, []string{dur}, n)...)
	w.bin = p.Data
	return w, err
}

// buildQueryVideoFile renders QVF.
func buildQueryVideoFile(p *QueryVideoFile) (wire, error) {
	h, err := hostOf(p.HostIP)
	if err != nil {
		return wire{}, err
	}
	ts, err := secTime(p.Time)
	if err != nil {
		return wire{}, err
	}
	dur, err := seconds(p.Duration)
	if err != nil {
		return wire{}, err
	}
	n, err := nonNegs("number", p.Channel, int(p.Stream))
	if err != nil {
		return wire{}, err
	}
	return plainText(TypeQueryVideoFile, join([]string{h}, ts, []string{dur}, n)...)
}

// buildQueryTimeline renders QTM.
func buildQueryTimeline(p *QueryTimeline) (wire, error) {
	if len(p.Channels) == 0 {
		return wire{}, fmt.Errorf("%w: no channels", ErrInvalidPacket)
	}
	s, err := secTime(p.Start)
	if err != nil {
		return wire{}, err
	}
	e, err := secTime(p.End)
	if err != nil {
		return wire{}, err
	}
	chs, err := nonNegs("channel", p.Channels...)
	if err != nil {
		return wire{}, err
	}
	return plainText(TypeQueryTimeline, join(s, e, []string{strings.Join(chs, ",")})...)
}

// buildTimeline renders TM.
func buildTimeline(p *Timeline) (wire, error) {
	n, err := nonNegs("number", p.Seq, p.Count)
	if err != nil {
		return wire{}, err
	}
	for _, f := range p.Files {
		if f == "" || f != strings.TrimSpace(f) || strings.ContainsAny(f, ",;\r\n") {
			return wire{}, fmt.Errorf("%w: file name %q", ErrInvalidPacket, f)
		}
	}
	return plainText(TypeTimeline, n[0], n[1], strings.Join(p.Files, ","))
}
