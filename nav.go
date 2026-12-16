package wialonips

import (
	"fmt"
	"math"
	"strings"
	"time"
)

// Navigation holds the position fields shared by SD and D packets.
//
// Missing values (NA on the wire) are the zero value: a zero Time means the
// device sent NA for date and time (the server then uses its own clock), and
// an Opt with Valid false means NA for that field.
type Navigation struct {
	// Time is the UTC fix time. The zero value means NA. Years must be 2000-2099.
	Time time.Time
	// Lat and Lon are decimal degrees, positive north and east.
	Lat, Lon Opt[float64]
	// Speed is in km/h and Course in degrees (0-359).
	Speed, Course Opt[int]
	// Alt is the altitude in metres. Real devices report decimals ("81.200000").
	Alt Opt[float64]
	// Sats is the number of satellites.
	Sats Opt[int]
}

// navFields is the number of wire fields of a Navigation.
const navFields = 10

// minuteUnits is the resolution used for NMEA minutes: 1e-5 minute.
const minuteUnits = 100000

// fields renders the ten wire fields.
func (n Navigation) fields(v Version) ([]string, error) {
	f := make([]string, 0, navFields)
	if n.Time.IsZero() {
		f = append(f, na, na)
	} else {
		if err := checkTime(n.Time); err != nil {
			return nil, err
		}
		d, c := fmtDateTime(n.Time, v == Version20)
		f = append(f, d, c)
	}
	lat, err := fmtCoord(n.Lat, 90, 2, "NS")
	if err != nil {
		return nil, err
	}
	lon, err := fmtCoord(n.Lon, 180, 3, "EW")
	if err != nil {
		return nil, err
	}
	alt, err := fmtOptFloat(n.Alt)
	if err != nil {
		return nil, err
	}
	f = append(f, lat[0], lat[1], lon[0], lon[1], fmtOptInt(n.Speed), fmtOptInt(n.Course), alt, fmtOptInt(n.Sats))
	return f, nil
}

// parseNavigation parses the ten navigation fields.
func parseNavigation(f []string) (Navigation, error) {
	var n Navigation
	var err error
	if f[0] == na && f[1] == na {
		// zero time
	} else if f[0] == na || f[1] == na {
		return n, tag(fieldTime, fmt.Errorf("%w: only one of date and time is NA", ErrBadValue))
	} else if n.Time, err = parseDateTime(f[0], f[1]); err != nil {
		return n, tag(fieldTime, err)
	}
	if n.Lat, err = parseCoord(f[2], f[3], 90, 2, "NS"); err != nil {
		return n, tag(fieldCoords, err)
	}
	if n.Lon, err = parseCoord(f[4], f[5], 180, 3, "EW"); err != nil {
		return n, tag(fieldCoords, err)
	}
	if n.Speed, err = lenientInt(f[6]); err != nil {
		return n, tag(fieldMotion, err)
	}
	if n.Course, err = lenientInt(f[7]); err != nil {
		return n, tag(fieldMotion, err)
	}
	if n.Alt, err = optFloat(f[8]); err != nil {
		return n, tag(fieldMotion, err)
	}
	if n.Sats, err = lenientInt(f[9]); err != nil {
		return n, tag(fieldSats, err)
	}
	return n, nil
}

// parseCoord converts an NMEA "DDMM.MMMM" (degDigits=2) or "DDDMM.MMMM"
// (degDigits=3) plus hemisphere into signed decimal degrees. The degrees are
// whole degrees and the rest is minutes, so degrees = DD + MM.MMMM/60.
func parseCoord(val, hemi string, maxDeg, degDigits int, hemis string) (Opt[float64], error) {
	if val == na && hemi == na {
		return Opt[float64]{}, nil
	}
	if len(hemi) != 1 || !strings.Contains(hemis, hemi) {
		return Opt[float64]{}, fmt.Errorf("%w: hemisphere %q", ErrBadValue, hemi)
	}
	if len(val) < degDigits+3 || !isDigits(val[:degDigits]) {
		return Opt[float64]{}, fmt.Errorf("%w: coordinate %q", ErrBadValue, val)
	}
	deg := 0
	for _, c := range val[:degDigits] {
		deg = deg*10 + int(c-'0')
	}
	min := val[degDigits:]
	if min[2] != '.' && len(min) > 2 || !isDigits(min[:2]) {
		return Opt[float64]{}, fmt.Errorf("%w: coordinate minutes %q", ErrBadValue, min)
	}
	m, err := parseFloat(min)
	if err != nil || m >= 60 || strings.HasPrefix(min, "-") {
		return Opt[float64]{}, fmt.Errorf("%w: coordinate minutes %q", ErrBadValue, min)
	}
	f := float64(deg) + m/60
	if f > float64(maxDeg) {
		return Opt[float64]{}, fmt.Errorf("%w: coordinate %q beyond %d degrees", ErrBadValue, val, maxDeg)
	}
	if hemi == hemis[1:] {
		f = -f
	}
	return Some(f), nil
}

// fmtCoord is the inverse of parseCoord, using 5 decimals of minutes and
// integer arithmetic so that minutes never round up to 60.
func fmtCoord(o Opt[float64], maxDeg, degDigits int, hemis string) ([2]string, error) {
	if !o.Valid {
		return [2]string{na, na}, nil
	}
	f := o.Value
	if math.IsNaN(f) || math.Abs(f) > float64(maxDeg) {
		return [2]string{}, fmt.Errorf("%w: coordinate %v out of range", ErrInvalidPacket, f)
	}
	h := hemis[:1]
	if f < 0 {
		f, h = -f, hemis[1:]
	}
	units := int64(math.Round(f * 60 * minuteUnits))
	const perDeg = 60 * minuteUnits
	deg, rem := units/perDeg, units%perDeg
	return [2]string{fmt.Sprintf("%0*d%02d.%05d", degDigits, deg, rem/minuteUnits, rem%minuteUnits), h}, nil
}
