package wialonips

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// na is the wire marker for a missing value.
const na = "NA"

// isDigits reports whether s is a non-empty run of ASCII digits.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// parseInt parses a decimal integer with an optional leading '-'.
func parseInt(s string) (int64, error) {
	digits := strings.TrimPrefix(s, "-")
	if !isDigits(digits) {
		return 0, fmt.Errorf("%w: %q is not an integer", ErrBadValue, s)
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %q out of range", ErrBadValue, s)
	}
	return n, nil
}

// parseUint parses a non-negative decimal integer that fits in an int.
func parseUint(s string) (int, error) {
	if !isDigits(s) {
		return 0, fmt.Errorf("%w: %q is not a non-negative integer", ErrBadValue, s)
	}
	n, err := strconv.ParseInt(s, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%w: %q out of range", ErrBadValue, s)
	}
	return int(n), nil
}

// parseFloat parses a plain decimal number ("-12.5"): no exponent, NaN or Inf.
func parseFloat(s string) (float64, error) {
	body := strings.TrimPrefix(s, "-")
	whole, frac, _ := strings.Cut(body, ".")
	if (whole == "" && frac == "") || (whole != "" && !isDigits(whole)) ||
		(frac != "" && !isDigits(frac)) || strings.Count(body, ".") > 1 {
		return 0, fmt.Errorf("%w: %q is not a decimal number", ErrBadValue, s)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(f, 0) {
		return 0, fmt.Errorf("%w: %q out of range", ErrBadValue, s)
	}
	return f, nil
}

// formatFloat renders f without exponent.
func formatFloat(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// optInt parses an integer that may be NA.
func optInt(s string) (Opt[int], error) {
	if s == na {
		return Opt[int]{}, nil
	}
	n, err := parseInt(s)
	if err != nil || n > math.MaxInt32 || n < math.MinInt32 {
		return Opt[int]{}, fmt.Errorf("%w: %q is not a valid integer", ErrBadValue, s)
	}
	return Some(int(n)), nil
}

// lenientInt parses an integer field that may be NA. Real devices send
// decimals such as "12.000000" where the manual says integer, so a plain
// decimal number is accepted and truncated toward zero.
func lenientInt(s string) (Opt[int], error) {
	if s == na {
		return Opt[int]{}, nil
	}
	if o, err := optInt(s); err == nil {
		return o, nil
	}
	f, err := parseFloat(s)
	if err != nil || math.Abs(f) >= math.MaxInt32 {
		return Opt[int]{}, fmt.Errorf("%w: %q is not a valid integer", ErrBadValue, s)
	}
	return Some(int(f)), nil
}

// optFloat parses a plain decimal number that may be NA.
func optFloat(s string) (Opt[float64], error) {
	if s == na {
		return Opt[float64]{}, nil
	}
	f, err := parseFloat(s)
	if err != nil {
		return Opt[float64]{}, err
	}
	return Some(f), nil
}

// fmtOptFloat renders an optional decimal: an integer when it has no
// fraction, otherwise its shortest exact form.
func fmtOptFloat(o Opt[float64]) (string, error) {
	if !o.Valid {
		return na, nil
	}
	if !finite(o.Value) {
		return "", fmt.Errorf("%w: value %v is not finite", ErrInvalidPacket, o.Value)
	}
	return formatFloat(o.Value), nil
}

// fmtOptInt renders an optional integer.
func fmtOptInt(o Opt[int]) string {
	if !o.Valid {
		return na
	}
	return strconv.Itoa(o.Value)
}

// parseDate parses DDMMYY into a UTC midnight time.
func parseDate(s string) (time.Time, error) {
	if len(s) != 6 || !isDigits(s) {
		return time.Time{}, fmt.Errorf("%w: date %q is not DDMMYY", ErrBadValue, s)
	}
	d, m, y := atoi2(s[0:2]), atoi2(s[2:4]), 2000+atoi2(s[4:6])
	t := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	if t.Day() != d || int(t.Month()) != m {
		return time.Time{}, fmt.Errorf("%w: date %q does not exist", ErrBadValue, s)
	}
	return t, nil
}

// parseClock parses HHMMSS with an optional fraction ("HHMMSS.nnnnnnnnn") and
// returns the offset from midnight.
func parseClock(s string) (time.Duration, error) {
	main, frac, hasFrac := strings.Cut(s, ".")
	if len(main) != 6 || !isDigits(main) || (hasFrac && (len(frac) == 0 || len(frac) > 9 || !isDigits(frac))) {
		return 0, fmt.Errorf("%w: time %q is not HHMMSS[.nnnnnnnnn]", ErrBadValue, s)
	}
	h, m, sec := atoi2(main[0:2]), atoi2(main[2:4]), atoi2(main[4:6])
	if h > 23 || m > 59 || sec > 59 {
		return 0, fmt.Errorf("%w: time %q out of range", ErrBadValue, s)
	}
	d := time.Duration(h)*time.Hour + time.Duration(m)*time.Minute + time.Duration(sec)*time.Second
	if hasFrac {
		n, _ := strconv.Atoi(frac + strings.Repeat("0", 9-len(frac)))
		d += time.Duration(n)
	}
	return d, nil
}

func atoi2(s string) int { return int(s[0]-'0')*10 + int(s[1]-'0') }

// parseDateTime combines a DDMMYY date and a HHMMSS time field.
func parseDateTime(date, clock string) (time.Time, error) {
	d, err := parseDate(date)
	if err != nil {
		return time.Time{}, err
	}
	c, err := parseClock(clock)
	if err != nil {
		return time.Time{}, err
	}
	return d.Add(c), nil
}

// checkTime reports whether t can be written as DDMMYY (years 2000-2099).
func checkTime(t time.Time) error {
	if y := t.UTC().Year(); y < 2000 || y > 2099 {
		return fmt.Errorf("%w: year %d outside 2000-2099", ErrInvalidPacket, y)
	}
	return nil
}

// fmtDateTime renders t as DDMMYY and HHMMSS (UTC). With frac, a non-zero
// sub-second part is appended as ".nnnnnnnnn" without trailing zeros.
func fmtDateTime(t time.Time, frac bool) (date, clock string) {
	t = t.UTC()
	date, clock = t.Format("020106"), t.Format("150405")
	if ns := t.Nanosecond(); frac && ns != 0 {
		clock += "." + strings.TrimRight(fmt.Sprintf("%09d", ns), "0")
	}
	return date, clock
}

// fmtSeconds renders t as DDMMYY and HHMMSS, truncating sub-second precision.
func fmtSeconds(t time.Time) (date, clock string) { return fmtDateTime(t, false) }

// finite reports whether f is neither NaN nor infinite.
func finite(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) }
