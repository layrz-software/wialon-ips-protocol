package wialonips

import (
	"fmt"
	"strings"
)

// login decodes L: "imei;password" (1.1) or "2.0;imei;password;CRC".
func (d *dec) login(body string) (Packet, error) {
	f, v, err := d.fields(body, 2, 4, crcText, nil)
	if err != nil {
		return nil, err
	}
	l := &Login{Version: v}
	if v == Version20 {
		if f[0] != "2.0" {
			return nil, fmt.Errorf("%w: login version %q", ErrUnsupportedVersion, f[0])
		}
		f = f[1:]
	}
	if f[0] == "" {
		return nil, fmt.Errorf("%w: empty device id", ErrBadValue)
	}
	l.ID = f[0]
	if f[1] != na {
		l.Password = f[1]
	}
	return l, nil
}

// shortData decodes SD.
func (d *dec) shortData(body string) (Packet, error) {
	f, _, err := d.fields(body, navFields, navFields+1, crcText, nil)
	if err != nil {
		return nil, err
	}
	n, err := parseNavigation(f)
	if err != nil {
		return nil, err
	}
	return &ShortData{Navigation: n}, nil
}

// dataFields is the number of wire fields of a D packet without its CRC.
const dataFields = navFields + 6

// data decodes D.
func (d *dec) data(body string) (Packet, error) {
	f, _, err := d.fields(body, dataFields, dataFields+1, crcText, nil)
	if err != nil {
		return nil, err
	}
	return parseData(f)
}

// parseData parses the sixteen fields of a D body.
func parseData(f []string) (*Data, error) {
	nav, err := parseNavigation(f[:navFields])
	if err != nil {
		return nil, err
	}
	out := &Data{Navigation: nav}
	if f[10] != na {
		h, err := parseFloat(f[10])
		if err != nil {
			return nil, tag(fieldSats, err)
		}
		out.HDOP = Some(h)
	}
	for i, dst := range []*Opt[int64]{&out.Inputs, &out.Outputs} {
		if f[11+i] == na {
			continue
		}
		n, err := parseInt(f[11+i])
		if err != nil {
			return nil, tag(fieldIO, err)
		}
		*dst = Some(n)
	}
	if out.ADC, err = parseADC(f[13]); err != nil {
		return nil, tag(fieldADC, err)
	}
	if f[14] != na {
		out.IButton = f[14]
	}
	if out.Params, err = parseParams(f[15]); err != nil {
		return nil, err
	}
	return out, nil
}

// parseADC parses comma-separated analog inputs; empty and NA mean none.
func parseADC(s string) ([]float64, error) {
	if s == "" || s == na {
		return nil, nil
	}
	items := strings.Split(s, ",")
	out := make([]float64, len(items))
	for i, it := range items {
		f, err := parseFloat(it)
		if err != nil {
			return nil, err
		}
		out[i] = f
	}
	return out, nil
}

// blackBox decodes B: records separated by '|', then (2.0) the CRC.
func (d *dec) blackBox(body string) (Packet, error) {
	payload, v := body, Version11
	if i := strings.LastIndexByte(body, '|'); i >= 0 && !strings.Contains(body[i+1:], ";") {
		v, payload = Version20, body[:i]
		if err := d.allow(v); err != nil {
			return nil, err
		}
		if err := checkCRC(body[i+1:], []byte(body[:i+1])); err != nil {
			return nil, err
		}
	} else if err := d.allow(v); err != nil {
		return nil, err
	}
	if payload == "" {
		return nil, fmt.Errorf("%w: black box without records", ErrBadStructure)
	}
	parts := strings.Split(payload, "|")
	if len(parts) > MaxBlackBoxRecords {
		return nil, fmt.Errorf("%w: %d records, max %d", ErrBadStructure, len(parts), MaxBlackBoxRecords)
	}
	bb := &BlackBox{Records: make([]Record, len(parts))}
	for i, part := range parts {
		f := strings.Split(part, ";")
		switch len(f) {
		case navFields:
			n, err := parseNavigation(f)
			if err != nil {
				return nil, err
			}
			bb.Records[i] = &ShortData{Navigation: n}
		case dataFields:
			rec, err := parseData(f)
			if err != nil {
				return nil, err
			}
			bb.Records[i] = rec
		default:
			return nil, fmt.Errorf("%w: record %d has %d fields", ErrBadStructure, i, len(f))
		}
	}
	return bb, nil
}

// driverMessage decodes M. In IPS 2.0 the text is followed by ";CRC"; with
// VersionAuto a trailing 4-hex-digit field is taken as a checksum.
func (d *dec) driverMessage(body string) (Packet, error) {
	crc, hasCRC := "", false
	if i := strings.LastIndexByte(body, ';'); i >= 0 {
		crc = body[i+1:]
		hasCRC = d.o.version == Version20 || d.o.version == VersionAuto && len(crc) == 4 && isHex(crc)
	} else if d.o.version == Version20 {
		return nil, fmt.Errorf("%w: missing checksum field", ErrBadStructure)
	}
	if !hasCRC {
		if err := d.allow(Version11); err != nil {
			return nil, err
		}
		return &DriverMessage{Text: body}, nil
	}
	i := len(body) - len(crc) - 1
	text := body[:i]
	if err := checkCRC(crc, []byte(body[:i+1])); err != nil {
		return nil, err
	}
	return &DriverMessage{Text: text}, nil
}
