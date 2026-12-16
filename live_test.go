package wialonips

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

// liveFixtures are anonymised frames captured from a Wialon CMS retranslator.
var liveFixtures = []string{"live_login_v11", "live_d_v11", "live_d2_v11"}

func TestDecodeLiveRetranslator(t *testing.T) {
	t.Run("login", func(t *testing.T) {
		p, err := Decode(fixture(t, "live_login_v11"))
		if err != nil {
			t.Fatal(err)
		}
		l, ok := p.(*Login)
		if !ok || l.Version != Version11 || l.ID != "000000000000001" {
			t.Fatalf("unexpected login %#v", p)
		}
	})
	t.Run("data", func(t *testing.T) {
		p, err := Decode(fixture(t, "live_d_v11"))
		if err != nil {
			t.Fatal(err)
		}
		d, ok := p.(*Data)
		if !ok {
			t.Fatalf("got %T", p)
		}
		if d.Alt != Some(81.2) {
			t.Errorf("Alt = %v, want 81.2", d.Alt)
		}
		if d.Speed != Some(0) || d.Course != Some(104) || d.Sats != Some(17) {
			t.Errorf("speed/course/sats = %v %v %v", d.Speed, d.Course, d.Sats)
		}
		if d.HDOP != Some(0.7) {
			t.Errorf("HDOP = %v, want 0.7", d.HDOP)
		}
		if !reflect.DeepEqual(d.ADC, []float64{18}) {
			t.Errorf("ADC = %v", d.ADC)
		}
		if d.Inputs != Some(int64(0)) || d.Outputs.Valid {
			t.Errorf("inputs/outputs = %v %v", d.Inputs, d.Outputs)
		}
		if d.IButton != "" {
			t.Errorf("IButton = %q, want NA", d.IButton)
		}
		if len(d.Params) != 17 {
			t.Errorf("params = %d, want 17", len(d.Params))
		}
		eo, ok := d.Param("engine operation")
		if !ok || eo.Type != ParamDouble || eo.Float != 0 {
			t.Errorf("engine operation = %#v, %v", eo, ok)
		}
		ef, ok := d.Param("engine operation_formatted")
		if !ok || ef.Type != ParamString || ef.Text != "0" {
			t.Errorf("engine operation_formatted = %#v, %v", ef, ok)
		}
	})
}

func TestLiveRoundTrip(t *testing.T) {
	for _, name := range liveFixtures {
		t.Run(name, func(t *testing.T) {
			p, err := Decode(fixture(t, name))
			if err != nil {
				t.Fatal(err)
			}
			out, err := Encode(p, WithVersion(Version11))
			if err != nil {
				t.Fatal(err)
			}
			p2, err := Decode(out)
			if err != nil {
				t.Fatalf("re-decode %q: %v", out, err)
			}
			if !reflect.DeepEqual(p, p2) {
				t.Errorf("round trip differs\n%#v\n%#v", p, p2)
			}
		})
	}
}

func TestAltRoundTrip(t *testing.T) {
	tests := []struct {
		alt  float64
		wire string
	}{{81.2, "81.2"}, {300, "300"}, {-3, "-3"}, {0, "0"}, {0.000001, "0.000001"}}
	for _, tt := range tests {
		n := Navigation{Alt: Some(tt.alt)}
		f, err := n.fields(Version11)
		if err != nil {
			t.Fatal(err)
		}
		if f[8] != tt.wire {
			t.Errorf("Alt %v encoded %q, want %q", tt.alt, f[8], tt.wire)
		}
		got, err := parseNavigation(f)
		if err != nil || got.Alt != Some(tt.alt) {
			t.Errorf("Alt %v round trip got %v, %v", tt.alt, got.Alt, err)
		}
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1)} {
		if _, err := (Navigation{Alt: Some(bad)}).fields(Version11); !isErr(err, ErrInvalidPacket) {
			t.Errorf("Alt %v: err = %v, want ErrInvalidPacket", bad, err)
		}
	}
}

func TestLenientInt(t *testing.T) {
	tests := []struct {
		in      string
		want    Opt[int]
		wantErr bool
	}{
		{in: "NA"},
		{in: "12", want: Some(12)},
		{in: "-7", want: Some(-7)},
		{in: "12.000000", want: Some(12)},
		{in: "12.5", want: Some(12)},
		{in: "12.999", want: Some(12)},
		{in: "-12.9", want: Some(-12)},
		{in: "-0.5", want: Some(0)},
		{in: "0.000000", want: Some(0)},
		{in: "", wantErr: true},
		{in: "abc", wantErr: true},
		{in: "1e3", wantErr: true},
		{in: "NaN", wantErr: true},
		{in: "Inf", wantErr: true},
		{in: "-Inf", wantErr: true},
		{in: "+5", wantErr: true},
		{in: "1.2.3", wantErr: true},
		{in: ".", wantErr: true},
		{in: "-", wantErr: true},
		{in: "12,5", wantErr: true},
		{in: "99999999999", wantErr: true},
		{in: "99999999999.5", wantErr: true},
		{in: "-99999999999.5", wantErr: true},
		{in: "1" + strings.Repeat("0", 400) + ".0", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := lenientInt(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && !isErr(err, ErrBadValue) {
				t.Errorf("err %v does not match ErrBadValue", err)
			}
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestLenientNavigationFields(t *testing.T) {
	base := []string{"NA", "NA", "NA", "NA", "NA", "NA", "12.000000", "104.9", "81.2", "17.000000"}
	n, err := parseNavigation(base)
	if err != nil {
		t.Fatal(err)
	}
	if n.Speed != Some(12) || n.Course != Some(104) || n.Alt != Some(81.2) || n.Sats != Some(17) {
		t.Errorf("got %+v", n)
	}
	for _, idx := range []int{6, 7, 8, 9} {
		bad := append([]string(nil), base...)
		bad[idx] = "x1"
		if _, err := parseNavigation(bad); !isErr(err, ErrBadValue) {
			t.Errorf("field %d: err = %v, want ErrBadValue", idx, err)
		}
	}
}
