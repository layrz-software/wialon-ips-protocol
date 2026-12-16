package wialonips

import (
	"fmt"
	"strings"
)

// build dispatches on the concrete packet type.
func build(p Packet, v Version) (wire, error) {
	switch p := p.(type) {
	case *Login:
		return buildLogin(p, v)
	case *ShortData:
		f, err := p.fields(v)
		if err != nil {
			return wire{}, err
		}
		return checked(TypeShortData, v, f...)
	case *Data:
		f, err := dataFieldsOf(p, v)
		if err != nil {
			return wire{}, err
		}
		return checked(TypeData, v, f...)
	case *BlackBox:
		return buildBlackBox(p, v)
	case *DriverMessage:
		if strings.ContainsAny(p.Text, "\r\n") {
			return wire{}, fmt.Errorf("%w: driver message contains CR or LF", ErrInvalidPacket)
		}
		w := wire{typ: TypeDriverMessage, body: p.Text}
		if v == Version20 {
			w.body += ";" + FormatCRC16([]byte(p.Text+";"))
		}
		return w, nil
	case *CustomMessage:
		if p.Text == "" || p.Text[0] == '#' || p.Text[0] == containerHead || strings.ContainsAny(p.Text, "\r\n") {
			return wire{}, fmt.Errorf("%w: custom message %q", ErrInvalidPacket, truncate(p.Text))
		}
		return wire{typ: TypeCustom, body: p.Text}, nil
	case *Ping:
		return wire{typ: TypePing}, nil
	case *QuerySnapshot:
		return wire{typ: TypeQuerySnapshot}, nil
	case *PingAck:
		return wire{typ: TypePingAck}, nil
	case *UploadFirmware:
		return binaryWire(TypeUploadFirmware, v, p.Data, fmt.Sprint(len(p.Data)))
	case *UploadConfig:
		return binaryWire(TypeUploadConfig, v, p.Data, fmt.Sprint(len(p.Data)))
	case *Snapshot:
		return buildSnapshot(p, v)
	case *DDDBlock:
		return buildDDDBlock(p, v)
	case *DDDInfo:
		return buildDDDInfo(p, v)
	case *QueryDDD:
		if p.DriverID == "" || strings.ContainsAny(p.DriverID, ";\r\n") {
			return wire{}, fmt.Errorf("%w: driver id %q", ErrInvalidPacket, p.DriverID)
		}
		return wire{typ: TypeQueryDDD, body: p.DriverID}, nil
	}
	if w, ok, err := buildAck(p); ok {
		return w, err
	}
	return buildVideo(p)
}

// buildLogin renders L.
func buildLogin(l *Login, v Version) (wire, error) {
	if l.ID == "" {
		return wire{}, fmt.Errorf("%w: empty device id", ErrInvalidPacket)
	}
	pw := l.Password
	if pw == "" {
		pw = na
	}
	if v == Version11 {
		return plainText(TypeLogin, l.ID, pw)
	}
	return checked(TypeLogin, v, "2.0", l.ID, pw)
}

// dataFieldsOf renders the sixteen fields of a D body.
func dataFieldsOf(d *Data, v Version) ([]string, error) {
	f, err := d.fields(v)
	if err != nil {
		return nil, err
	}
	hdop := na
	if d.HDOP.Valid {
		if !finite(d.HDOP.Value) {
			return nil, fmt.Errorf("%w: HDOP %v", ErrInvalidPacket, d.HDOP.Value)
		}
		hdop = formatFloat(d.HDOP.Value)
	}
	io := [2]string{na, na}
	for i, o := range []Opt[int64]{d.Inputs, d.Outputs} {
		if o.Valid {
			io[i] = fmt.Sprint(o.Value)
		}
	}
	adc := make([]string, len(d.ADC))
	for i, a := range d.ADC {
		if !finite(a) {
			return nil, fmt.Errorf("%w: ADC value %v", ErrInvalidPacket, a)
		}
		adc[i] = formatFloat(a)
	}
	if strings.ContainsAny(d.IButton, ";|\r\n") {
		return nil, fmt.Errorf("%w: ibutton %q", ErrInvalidPacket, d.IButton)
	}
	ib := d.IButton
	if ib == "" {
		ib = na
	}
	params, err := fmtParams(d.Params)
	if err != nil {
		return nil, err
	}
	return append(f, hdop, io[0], io[1], strings.Join(adc, ","), ib, params), nil
}

// buildBlackBox renders B: records joined by '|', plus "|CRC" in IPS 2.0.
func buildBlackBox(b *BlackBox, v Version) (wire, error) {
	if len(b.Records) == 0 || len(b.Records) > MaxBlackBoxRecords {
		return wire{}, fmt.Errorf("%w: %d black box records", ErrInvalidPacket, len(b.Records))
	}
	parts := make([]string, len(b.Records))
	for i, r := range b.Records {
		var (
			f   []string
			err error
		)
		switch r := r.(type) {
		case *ShortData:
			f, err = r.fields(v)
		case ShortData:
			f, err = r.fields(v)
		case *Data:
			f, err = dataFieldsOf(r, v)
		case Data:
			f, err = dataFieldsOf(&r, v)
		default:
			err = fmt.Errorf("%w: black box record %d is %T", ErrInvalidPacket, i, r)
		}
		if err != nil {
			return wire{}, err
		}
		parts[i] = strings.Join(f, ";")
	}
	w := wire{typ: TypeBlackBox, body: strings.Join(parts, "|")}
	if v == Version20 {
		w.body += "|" + FormatCRC16([]byte(w.body+"|"))
	}
	return w, nil
}

// buildSnapshot renders I.
func buildSnapshot(s *Snapshot, v Version) (wire, error) {
	nums, err := nonNegs("snapshot number", len(s.Data), s.Index, s.Count)
	if err != nil {
		return wire{}, err
	}
	tm, err := secTime(s.Time)
	if err != nil {
		return wire{}, err
	}
	if s.Name == "" {
		return wire{}, fmt.Errorf("%w: empty image name", ErrInvalidPacket)
	}
	return binaryWire(TypeSnapshot, v, s.Data, nums[0], nums[1], nums[2], tm[0], tm[1], s.Name)
}

// buildDDDBlock renders T (IPS 2.0 only).
func buildDDDBlock(b *DDDBlock, v Version) (wire, error) {
	if v == Version11 {
		return wire{}, fmt.Errorf("%w: T packet needs IPS 2.0", ErrUnsupportedVersion)
	}
	idx, err := nonNeg("block index", b.Index)
	if err != nil {
		return wire{}, err
	}
	return binaryWire(TypeDDDBlock, v, b.Data, b.Code, fmt.Sprint(len(b.Data)), idx)
}

// buildDDDInfo renders IT (IPS 2.0 only).
func buildDDDInfo(i *DDDInfo, v Version) (wire, error) {
	if v == Version11 {
		return wire{}, fmt.Errorf("%w: IT packet needs IPS 2.0", ErrUnsupportedVersion)
	}
	tm, err := secTime(i.Time)
	if err != nil {
		return wire{}, err
	}
	n, err := nonNeg("block count", i.Count)
	if err != nil {
		return wire{}, err
	}
	return checked(TypeDDDInfo, v, tm[0], tm[1], i.DriverID, i.Code, n)
}
