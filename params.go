package wialonips

import (
	"fmt"
	"strconv"
	"strings"
)

// ParamType is the type of an additional parameter.
type ParamType uint8

// Parameter types of the "Name:Type:Value" structure.
const (
	ParamInt    ParamType = 1 // Integer / Long.
	ParamDouble ParamType = 2 // Double.
	ParamString ParamType = 3 // String (at most 1344 characters).
)

// Well-known parameter names with a special meaning in Wialon.
const (
	// ParamSOS is the alarm parameter: an integer, 1 means the alarm is triggered.
	ParamSOS = "SOS"
	// ParamText is the "chat with drivers" parameter: a string.
	ParamText = "text"
)

// Documented limits of a parameter name.
const (
	// MaxParamName is the documented maximum name length (the manual also
	// mentions 40 in the AD 15.1 description).
	MaxParamName = 38
)

// Param is one additional parameter of a D packet. Only the field that
// matches Type is used.
type Param struct {
	Name  string
	Type  ParamType
	Int   int64
	Float float64
	Text  string
}

// IntParam builds an integer parameter.
func IntParam(name string, v int64) Param { return Param{Name: name, Type: ParamInt, Int: v} }

// FloatParam builds a double parameter.
func FloatParam(name string, v float64) Param { return Param{Name: name, Type: ParamDouble, Float: v} }

// StringParam builds a string parameter.
func StringParam(name, v string) Param { return Param{Name: name, Type: ParamString, Text: v} }

// Value returns the parameter value as int64, float64 or string.
func (p Param) Value() any {
	switch p.Type {
	case ParamInt:
		return p.Int
	case ParamDouble:
		return p.Float
	default:
		return p.Text
	}
}

// Problem returns the AD code a server should answer for the parameter name
// (DataParamNameTooLong or DataParamNameSpace), or "" when the name is acceptable.
func (p Param) Problem() Code {
	switch {
	case len(p.Name) > MaxParamName:
		return DataParamNameTooLong
	case strings.ContainsAny(p.Name, " #"):
		return DataParamNameSpace
	}
	return ""
}

// SOS reports whether the packet carries the SOS alarm parameter set to 1.
func (d Data) SOS() bool {
	for _, p := range d.Params {
		if p.Name == ParamSOS && p.Type == ParamInt && p.Int == 1 {
			return true
		}
	}
	return false
}

// DriverText returns the value of the "text" parameter (chat with drivers).
func (d Data) DriverText() (string, bool) {
	for _, p := range d.Params {
		if p.Name == ParamText && p.Type == ParamString {
			return p.Text, true
		}
	}
	return "", false
}

// Param looks up a parameter by name.
func (d Data) Param(name string) (Param, bool) {
	for _, p := range d.Params {
		if p.Name == name {
			return p, true
		}
	}
	return Param{}, false
}

// parseParams parses the comma-separated "Name:Type:Value" list. NA and the
// empty string mean no parameters.
func parseParams(s string) ([]Param, error) {
	if s == na || s == "" {
		return nil, nil
	}
	items := strings.Split(s, ",")
	out := make([]Param, 0, len(items))
	for _, it := range items {
		parts := strings.SplitN(it, ":", 3)
		if len(parts) != 3 || parts[0] == "" {
			return nil, tag(fieldParams, fmt.Errorf("%w: parameter %q is not name:type:value", ErrBadStructure, it))
		}
		p := Param{Name: parts[0]}
		var err error
		switch parts[1] {
		case "1":
			p.Type = ParamInt
			p.Int, err = parseInt(parts[2])
		case "2":
			p.Type = ParamDouble
			p.Float, err = parseFloat(parts[2])
		case "3":
			p.Type = ParamString
			p.Text = parts[2]
		default:
			err = fmt.Errorf("%w: parameter type %q", ErrBadValue, parts[1])
		}
		if err != nil {
			return nil, tag(fieldParams, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// fmtParams renders the parameter list, NA when empty.
func fmtParams(ps []Param) (string, error) {
	if len(ps) == 0 {
		return na, nil
	}
	items := make([]string, len(ps))
	for i, p := range ps {
		if p.Name == "" || strings.ContainsAny(p.Name, ",:;|\r\n") {
			return "", fmt.Errorf("%w: parameter name %q", ErrInvalidPacket, p.Name)
		}
		var v string
		switch p.Type {
		case ParamInt:
			v = strconv.FormatInt(p.Int, 10)
		case ParamDouble:
			if !finite(p.Float) {
				return "", fmt.Errorf("%w: parameter %q is not finite", ErrInvalidPacket, p.Name)
			}
			v = formatFloat(p.Float)
		case ParamString:
			if strings.ContainsAny(p.Text, ",;|\r\n") {
				return "", fmt.Errorf("%w: parameter %q value contains a delimiter", ErrInvalidPacket, p.Name)
			}
			v = p.Text
		default:
			return "", fmt.Errorf("%w: parameter %q has type %d", ErrInvalidPacket, p.Name, p.Type)
		}
		items[i] = p.Name + ":" + strconv.Itoa(int(p.Type)) + ":" + v
	}
	return strings.Join(items, ","), nil
}
