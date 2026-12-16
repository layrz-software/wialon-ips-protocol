package wialonips

import (
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDecodeGolden(t *testing.T) {
	data := ts(2012, 10, 23, 15, 39, 59)
	wantData := &Data{
		Navigation: Navigation{
			Time: data, Lat: Some(53 + 54.4926/60), Lon: Some(27 + 31.4499/60),
			Speed: Some(0), Course: Some(0), Alt: Some(300.0), Sats: Some(7),
		},
		HDOP: Some(1.1), Inputs: Some(int64(0)), Outputs: Some(int64(0)),
		ADC: []float64{1, 0, 0, 0},
		Params: []Param{
			IntParam("ign", 1), FloatParam("dparam", 3.14159265),
			StringParam("tparam", "lorem"), IntParam("iparam", -55), IntParam("SOS", 1),
		},
	}
	tests := []struct {
		name    string
		fixture string
		want    Packet
	}{
		{"login 2.0", "login_v20", &Login{Version: Version20, ID: "imei"}},
		{"data 2.0", "data_v20", wantData},
		{"login 1.1", "login_v11", &Login{Version: Version11, ID: "imei", Password: "password"}},
		{"compressed login 2.0", "compressed_login_v20", &Login{Version: Version20, ID: "imei"}},
		{"compressed data 2.0", "compressed_data_v20", wantData},
		{"compressed login 1.1", "compressed_login_v11", &Login{Version: Version11, ID: "imei", Password: "password"}},
		{"ping", "ping", &Ping{}},
		{"driver message 2.0", "message_v20", &DriverMessage{Text: "hello driver"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Decode(fixture(t, tt.fixture))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("got  %#v\nwant %#v", got, tt.want)
			}
		})
	}
}

func TestDecodeData(t *testing.T) {
	// The manual's date 231012 is 23 October 2012 and the time is UTC.
	p, err := Decode(fixture(t, "data_v20"))
	if err != nil {
		t.Fatal(err)
	}
	d := p.(*Data)
	if !d.SOS() {
		t.Error("SOS not detected")
	}
	if _, ok := d.DriverText(); ok {
		t.Error("unexpected text parameter")
	}
	if pr, ok := d.Param("tparam"); !ok || pr.Value() != "lorem" {
		t.Errorf("Param(tparam) = %v, %v", pr, ok)
	}
	if pr, _ := d.Param("dparam"); pr.Value() != 3.14159265 {
		t.Errorf("dparam = %v", pr.Value())
	}
	if pr, _ := d.Param("iparam"); pr.Value() != int64(-55) {
		t.Errorf("iparam = %v", pr.Value())
	}
	if _, ok := d.Param("nope"); ok {
		t.Error("found missing param")
	}
	if got := d.Lat.Value; math.Abs(got-53.908210) > 1e-6 {
		t.Errorf("lat = %v", got)
	}
}

func TestDecodeV11Packets(t *testing.T) {
	p, err := Decode(fixture(t, "sd_v11"))
	if err != nil {
		t.Fatal(err)
	}
	sd := p.(*ShortData)
	// Manual annex: 5544.6025;N = +55.743375 and 03739.6834;E = +37.66139.
	if math.Abs(sd.Lat.Value-55.743375) > 1e-9 || math.Abs(sd.Lon.Value-37.661390) > 1e-6 {
		t.Errorf("coordinates %v, %v", sd.Lat.Value, sd.Lon.Value)
	}
	p, err = Decode(fixture(t, "d_v11"))
	if err != nil {
		t.Fatal(err)
	}
	d := p.(*Data)
	if !reflect.DeepEqual(d.ADC, []float64{14.77, 0.02, 3.6}) || d.Inputs.Value != 3 || len(d.Params) != 3 {
		t.Errorf("unexpected data %#v", d)
	}
	p, err = Decode(fixture(t, "b_v11"))
	if err != nil {
		t.Fatal(err)
	}
	bb := p.(*BlackBox)
	if len(bb.Records) != 3 {
		t.Fatalf("records = %d", len(bb.Records))
	}
	if _, ok := bb.Records[0].(*ShortData); !ok {
		t.Errorf("record 0 is %T", bb.Records[0])
	}
	if first := bb.Records[1].(*ShortData); !first.Time.IsZero() || first.Lat.Valid {
		t.Errorf("NA record not empty: %#v", first)
	}
	if _, ok := bb.Records[2].(*Data); !ok {
		t.Errorf("record 2 is %T", bb.Records[2])
	}
	p, err = Decode(fixture(t, "b_v20"))
	if err != nil || len(p.(*BlackBox).Records) != 2 {
		t.Fatalf("b_v20: %v %v", p, err)
	}
	p, err = Decode(fixture(t, "sd_v20"))
	if err != nil || p.(*ShortData).Time.Nanosecond() != 250000000 {
		t.Fatalf("sd_v20: %v %v", p, err)
	}
}

func TestDecodeErrors(t *testing.T) {
	good := "151012;153959;5544.6025;N;03739.6834;E;54;326;106;11"
	tests := []struct {
		name  string
		frame string
		opts  []Option
		want  error
	}{
		{"empty", "", nil, ErrTruncated},
		{"empty line", "\r\n", nil, ErrBadStructure},
		{"qt semicolon", "#QT#a;b\r\n", nil, ErrBadValue},
		{"ad code semicolon", "#AD#1;2\r\n", nil, ErrBadStructure},
		{"unknown type", "#ZZ#x\r\n", nil, ErrUnknownType},
		{"bad header", "#L\r\n", nil, ErrBadStructure},
		{"long type", "#ABCD#x\r\n", nil, ErrBadStructure},
		{"stray lf", "#M#a\nb\r\n", nil, ErrBadStructure},
		{"custom with trailing", "hello\r\nmore", nil, ErrTrailingData},
		{"trailing after ping", "#P#\r\nxx", nil, ErrTrailingData},
		{"ping with body", "#P#x\r\n", nil, ErrBadStructure},
		{"login bad crc", "#L#2.0;imei;NA;0000\r\n", nil, ErrBadCRC},
		{"login crc not hex", "#L#2.0;imei;NA;ZZZZ\r\n", nil, ErrBadStructure},
		{"login bad version", string(withCRC("#L#", "9.9;imei;NA;")), nil, ErrUnsupportedVersion},
		{"login three fields", "#L#a;b;c\r\n", nil, ErrBadStructure},
		{"login empty id", "#L#;pw\r\n", nil, ErrBadValue},
		{"login 1.1 forced 2.0", "#L#imei;pw\r\n", []Option{WithVersion(Version20)}, ErrBadStructure},
		{"login 2.0 forced 1.1", "#L#2.0;imei;NA;A932\r\n", []Option{WithVersion(Version11)}, ErrBadStructure},
		{"sd too few", "#SD#1;2;3\r\n", nil, ErrBadStructure},
		{"sd bad crc", "#SD#" + good + ";0000\r\n", nil, ErrBadCRC},
		{"sd bad date", "#SD#311312;153959;NA;NA;NA;NA;NA;NA;NA;NA\r\n", nil, ErrBadValue},
		{"sd bad time", "#SD#151012;253959;NA;NA;NA;NA;NA;NA;NA;NA\r\n", nil, ErrBadValue},
		{"sd half NA time", "#SD#NA;153959;NA;NA;NA;NA;NA;NA;NA;NA\r\n", nil, ErrBadValue},
		{"sd bad hemisphere", "#SD#NA;NA;5544.6025;X;03739.6834;E;1;1;1;1\r\n", nil, ErrBadValue},
		{"sd bad lat", "#SD#NA;NA;9900.0000;N;03739.6834;E;1;1;1;1\r\n", nil, ErrBadValue},
		{"sd bad minutes", "#SD#NA;NA;5560.0000;N;03739.6834;E;1;1;1;1\r\n", nil, ErrBadValue},
		{"sd short coordinate", "#SD#NA;NA;55;N;03739.6834;E;1;1;1;1\r\n", nil, ErrBadValue},
		{"sd no dot", "#SD#NA;NA;5544x6025;N;03739.6834;E;1;1;1;1\r\n", nil, ErrBadValue},
		{"sd negative minutes", "#SD#NA;NA;55-4.6025;N;03739.6834;E;1;1;1;1\r\n", nil, ErrBadValue},
		{"sd bad speed", "#SD#NA;NA;NA;NA;NA;NA;fast;1;1;1\r\n", nil, ErrBadValue},
		{"sd plus speed", "#SD#NA;NA;NA;NA;NA;NA;+5;1;1;1\r\n", nil, ErrBadValue},
		{"d bad hdop", "#D#NA;NA;NA;NA;NA;NA;1;1;1;1;1e3;NA;NA;;NA;NA\r\n", nil, ErrBadValue},
		{"d bad inputs", "#D#NA;NA;NA;NA;NA;NA;1;1;1;1;1.0;x;NA;;NA;NA\r\n", nil, ErrBadValue},
		{"d bad adc", "#D#NA;NA;NA;NA;NA;NA;1;1;1;1;1.0;1;1;1,x;NA;NA\r\n", nil, ErrBadValue},
		{"d bad param shape", "#D#NA;NA;NA;NA;NA;NA;1;1;1;1;1.0;1;1;;NA;x:1\r\n", nil, ErrBadStructure},
		{"d bad param type", "#D#NA;NA;NA;NA;NA;NA;1;1;1;1;1.0;1;1;;NA;x:9:1\r\n", nil, ErrBadValue},
		{"d bad param int", "#D#NA;NA;NA;NA;NA;NA;1;1;1;1;1.0;1;1;;NA;x:1:a\r\n", nil, ErrBadValue},
		{"d bad param double", "#D#NA;NA;NA;NA;NA;NA;1;1;1;1;1.0;1;1;;NA;x:2:a\r\n", nil, ErrBadValue},
		{"b empty", "#B#\r\n", nil, ErrBadStructure},
		{"b bad record", "#B#1;2;3\r\n", nil, ErrBadStructure},
		{"b bad record value", "#B#NA;NA;NA;NA;NA;NA;x;1;1;1\r\n", nil, ErrBadValue},
		{"b bad crc", "#B#" + good + "|0000\r\n", nil, ErrBadCRC},
		{"b 1.1 forced 2.0", "#B#" + good + "\r\n", []Option{WithVersion(Version20)}, ErrBadStructure},
		{"b 2.0 forced 1.1", "#B#" + good + "|0000\r\n", []Option{WithVersion(Version11)}, ErrBadStructure},
		{"b too many", "#B#" + strings.Repeat("NA;NA;NA;NA;NA;NA;NA;NA;NA;NA|", MaxBlackBoxRecords) + "NA;NA;NA;NA;NA;NA;NA;NA;NA;NA\r\n", nil, ErrBadStructure},
		{"m forced 2.0 without crc", "#M#hello\r\n", []Option{WithVersion(Version20)}, ErrBadStructure},
		{"m forced 2.0 bad crc", "#M#hello;0000\r\n", []Option{WithVersion(Version20)}, ErrBadCRC},
		{"m auto bad crc", "#M#hello;ABCD\r\n", nil, ErrBadCRC},
		{"m forced 1.1 crc-looking", "#M#hello;ABCD\r\n", []Option{WithVersion(Version11)}, nil},
		{"it in 1.1", "#IT#1;2;3;4;5\r\n", []Option{WithVersion(Version11)}, ErrUnsupportedVersion},
		{"it bad count", "#IT#151012;153959;drv;;x;" + FormatCRC16([]byte("151012;153959;drv;;x;")) + "\r\n", nil, ErrBadValue},
		{"ab bad", "#AB#x\r\n", nil, ErrBadValue},
		{"al empty", "#AL#\r\n", nil, ErrBadStructure},
		{"ai bad index", "#AI#x;1\r\n", nil, ErrBadValue},
		{"ai empty code", "#AI#1;\r\n", nil, ErrBadStructure},
		{"us size mismatch", "#US#3;" + FormatCRC16([]byte("ab")) + "\r\nab", nil, ErrBadLength},
		{"us bad crc", "#US#2;0000\r\nab", nil, ErrBadCRC},
		{"us bad size", "#US#x;" + FormatCRC16([]byte("ab")) + "\r\nab", nil, ErrBadValue},
		{"i bad name", "#I#0;0;0;151012;153959;;" + FormatCRC16(nil) + "\r\n", nil, ErrBadValue},
		{"i bad index", "#I#0;x;0;151012;153959;n;" + FormatCRC16(nil) + "\r\n", nil, ErrBadValue},
		{"i bad count", "#I#0;0;x;151012;153959;n;" + FormatCRC16(nil) + "\r\n", nil, ErrBadValue},
		{"i bad time", "#I#0;0;0;151012;153959.5;n;" + FormatCRC16(nil) + "\r\n", nil, ErrBadValue},
		{"t in 1.1", "#T#;1;0\r\nx", []Option{WithVersion(Version11)}, ErrUnsupportedVersion},
		{"t bad index", "#T#;1;x;" + FormatCRC16([]byte("x")) + "\r\nx", nil, ErrBadValue},
		{"lv size mismatch", "#LV#151012;153959;1;0;5\r\nabc", nil, ErrBadLength},
		{"lv fields", "#LV#151012;153959;1\r\n", nil, ErrBadStructure},
		{"lv bad channel", "#LV#151012;153959;x;0;0\r\n", nil, ErrBadValue},
		{"vf bad number", "#VF#151012;153959;x;1;0;0;0\r\n", nil, ErrBadValue},
		{"qlv empty host", "#QLV#;1;0\r\n", nil, ErrBadValue},
		{"qlv bad number", "#QLV#h;x;0\r\n", nil, ErrBadValue},
		{"qpb bad time", "#QPB#h;151012;zz;1;0\r\n", nil, ErrBadValue},
		{"qvs bad", "#QVS#151012;153959;x;0\r\n", nil, ErrBadValue},
		{"vs empty code", "#VS#1;\r\n", nil, ErrBadStructure},
		{"vs bad channel", "#VS#x;1\r\n", nil, ErrBadValue},
		{"qvf empty host", "#QVF#;151012;153959;5;1;0\r\n", nil, ErrBadValue},
		{"qvf bad time", "#QVF#h;151012;x;5;1;0\r\n", nil, ErrBadValue},
		{"qvf bad number", "#QVF#h;151012;153959;x;1;0\r\n", nil, ErrBadValue},
		{"qtm bad channel", "#QTM#151012;153959;151012;163959;a\r\n", nil, ErrBadValue},
		{"qtm bad start", "#QTM#151012;x;151012;163959;1\r\n", nil, ErrBadValue},
		{"qtm bad end", "#QTM#151012;153959;151012;x;1\r\n", nil, ErrBadValue},
		{"tm empty name", "#TM#1;2;a,,b\r\n", nil, ErrBadStructure},
		{"tm bad number", "#TM#x;2;a\r\n", nil, ErrBadValue},
		{"qt empty", "#QT#\r\n", nil, ErrBadValue},
		{"compressed bad length", "\xff\x05\x00abc", nil, ErrBadLength},
		{"compressed garbage", "\xff\x03\x00abc", nil, ErrBadCompression},
		{"compressed short", "\xff\x01", nil, ErrTruncated},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Decode([]byte(tt.frame), tt.opts...)
			if tt.want == nil {
				if err != nil {
					t.Fatalf("unexpected error %v", err)
				}
				return
			}
			if !isErr(err, tt.want) || !isErr(err, ErrBadData) || p != nil {
				t.Fatalf("Decode = %v, %v; want %v", p, err, tt.want)
			}
		})
	}
}

func TestDecodeErrorDetails(t *testing.T) {
	_, err := Decode([]byte("#SD#NA;NA;NA;NA;NA;NA;x;1;1;1\r\n"))
	var de *DecodeError
	if !errorsAs(err, &de) || de.Type != TypeShortData || de.Block != BlockNA {
		t.Fatalf("err = %#v", err)
	}
	if !strings.Contains(err.Error(), `"SD"`) || errorsUnwrap(err) == nil {
		t.Errorf("message %q", err)
	}
	_, err = Decode([]byte("#I#2;5;9;151012;153959;n;0000\r\nab"))
	if !errorsAs(err, &de) || de.Block != 5 || !isErr(err, ErrBadCRC) {
		t.Fatalf("snapshot err = %#v", err)
	}
}

func TestDecodeCustomMessage(t *testing.T) {
	for _, in := range []string{"reboot\r\n", "reboot"} {
		p, err := Decode([]byte(in))
		if err != nil || !reflect.DeepEqual(p, &CustomMessage{Text: "reboot"}) {
			t.Errorf("Decode(%q) = %v, %v", in, p, err)
		}
	}
}

func TestDecompressionLimit(t *testing.T) {
	big := []byte("#M#" + strings.Repeat("a", 100000))
	c, err := Compress(big)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(c, WithMaxSize(1000)); !isErr(err, ErrFrameTooLarge) {
		t.Fatalf("err = %v", err)
	}
	if _, err := Decode(c, WithMaxSize(0)); err != nil {
		t.Fatalf("default max: %v", err)
	}
}

func TestNestedCompression(t *testing.T) {
	inner, _ := Compress([]byte("#P#"))
	outer, err := Compress(inner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(outer); !isErr(err, ErrBadStructure) {
		t.Fatalf("err = %v", err)
	}
}

func TestDecodeFractionAndDates(t *testing.T) {
	p, err := Decode([]byte("#SD#010199;000000.5;NA;NA;NA;NA;NA;NA;NA;NA\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2099, 1, 1, 0, 0, 0, 500000000, time.UTC)
	if got := p.(*ShortData).Time; !got.Equal(want) {
		t.Errorf("time = %v, want %v", got, want)
	}
}
