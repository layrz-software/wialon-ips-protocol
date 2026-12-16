package wialonips

import (
	"bytes"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

var t0 = ts(2023, 10, 12, 15, 39, 59)

// samplePackets returns one filled-in value of every packet type.
func samplePackets() []Packet {
	nav := Navigation{Time: t0, Lat: Some(-8.5), Lon: Some(-79.25), Speed: Some(54), Course: Some(326), Alt: Some(-3.0), Sats: Some(9)}
	data := &Data{
		Navigation: nav, HDOP: Some(0.9), Inputs: Some(int64(5)), Outputs: Some(int64(0)),
		ADC: []float64{14.77, 0.02}, IButton: "AB12",
		Params: []Param{IntParam("SOS", 1), FloatParam("fuel", 45.8), StringParam("text", "hi: there")},
	}
	return []Packet{
		&Login{Version: Version20, ID: "353976013445485", Password: "secret"},
		&Login{Version: Version20, ID: "imei"},
		&ShortData{Navigation: nav},
		&ShortData{},
		data,
		&Data{},
		&BlackBox{Records: []Record{&ShortData{Navigation: nav}, data}},
		&DriverMessage{Text: "go to dock; now"},
		&CustomMessage{Text: "setdigout 1"},
		&Ping{}, &PingAck{}, &QuerySnapshot{},
		&Snapshot{Index: 1, Count: 3, Time: t0, Name: "a.jpg", Data: []byte("\x00\r\n\xffbin")},
		&Snapshot{Index: 0, Count: 0, Time: t0, Name: "b.jpg"},
		&QueryDDD{DriverID: "DRV1"},
		&DDDInfo{Time: t0, DriverID: "DRV1", Count: 4},
		&DDDInfo{Time: t0, DriverID: "DRV1", Code: "E1", Count: 0},
		&DDDBlock{Index: 2, Data: []byte("blk")},
		&DDDBlock{Code: "E2", Index: 0},
		&UploadFirmware{Data: []byte("fw\r\nbytes")}, &UploadConfig{Data: []byte("cfg")},
		&LoginAck{Code: LoginBadPassword}, &ShortDataAck{Code: ShortDataBadCRC}, &DataAck{Code: DataParamNameSpace},
		&BlackBoxAck{Count: 3}, &BlackBoxAck{BadCRC: true}, &DriverMessageAck{Code: ReplyBadCRC},
		&SnapshotAck{Block: 4, Code: ReplyOK}, &SnapshotAck{Block: BlockNone, Code: ReplyOK}, &SnapshotAck{Block: BlockNA, Code: ReplyError},
		&DDDInfoAck{Code: ReplyOK}, &DDDBlockAck{Block: 0, Code: ReplyOK}, &DDDBlockAck{Block: BlockNone, Code: ReplyOK},
		&QueryLiveStream{HostIP: "10.0.0.1", Channel: 2, Stream: StreamSecondary},
		&LiveStream{Time: t0, Channel: 1, Encoding: EncodingH264, Data: []byte("video\r\n")},
		&QueryPlayback{HostIP: "10.0.0.1", Time: t0, Channel: 1, Stream: StreamMain},
		&Playback{Time: t0, Channel: 1, Encoding: EncodingADPCM, Data: []byte("pb")},
		&StopVideo{Time: t0, Channel: 1, Stream: StreamMain},
		&StopVideoReply{Channel: 1, Code: VideoStopOK},
		&QueryVideoFile{HostIP: "h.example", Time: t0, Duration: 60 * time.Second, Channel: 3, Stream: StreamMain},
		&VideoFile{Time: t0, Duration: 30 * time.Second, Channel: 3, Container: ContainerMP4, Encoding: EncodingH264, Data: []byte("mp4")},
		&QueryTimeline{Start: t0, End: t0.Add(time.Hour), Channels: []int{1, 2, 3}},
		&Timeline{Seq: 2, Count: 2, Files: []string{"010521102256_15_1.mp4", "010521112341_12_1.mp4"}},
		&Timeline{Seq: 0, Count: 0},
	}
}

func v20Only(p Packet) bool {
	switch p.(type) {
	case *DDDInfo, *DDDBlock:
		return true
	}
	return false
}

func TestRoundTrip(t *testing.T) {
	for _, v := range []Version{Version20, Version11} {
		for _, p := range samplePackets() {
			if l, ok := p.(*Login); ok {
				c := *l
				c.Version = v
				p = &c
			}
			name := v.String() + "/" + string(p.Type()) + "/" + reflect.TypeOf(p).Elem().Name()
			t.Run(name, func(t *testing.T) {
				frame, err := Encode(p, WithVersion(v))
				if v == Version11 && v20Only(p) {
					if !isErr(err, ErrUnsupportedVersion) {
						t.Fatalf("err = %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				got, err := Decode(frame, WithVersion(v))
				if err != nil {
					t.Fatalf("decode %q: %v", frame, err)
				}
				assertSame(t, got, p)
				// Value (non-pointer) encoding gives the same bytes.
				val := reflect.ValueOf(p).Elem().Interface().(Packet)
				if again, err := Encode(val, WithVersion(v)); err != nil || !bytes.Equal(again, frame) {
					t.Fatalf("value encode differs: %v", err)
				}
				// Compressed round trip.
				c, err := Encode(p, WithVersion(v), WithCompression())
				if err != nil {
					t.Fatal(err)
				}
				if got, err := Decode(c, WithVersion(v)); err != nil {
					t.Fatalf("decode compressed: %v", err)
				} else {
					assertSame(t, got, p)
				}
			})
		}
	}
}

// assertSame compares two packets, tolerating the rounding of coordinates.
func assertSame(t *testing.T, got, want Packet) {
	t.Helper()
	if !reflect.DeepEqual(roundNav(got), roundNav(want)) {
		t.Fatalf("got  %#v\nwant %#v", got, want)
	}
}

// roundNav returns a copy of p with coordinates rounded to 7 decimals.
func roundNav(p Packet) Packet {
	r := func(o Opt[float64]) Opt[float64] {
		o.Value = math.Round(o.Value*1e7) / 1e7
		return o
	}
	fix := func(n *Navigation) { n.Lat, n.Lon = r(n.Lat), r(n.Lon) }
	switch p := p.(type) {
	case *ShortData:
		c := *p
		fix(&c.Navigation)
		return &c
	case *Data:
		c := *p
		fix(&c.Navigation)
		return &c
	case *BlackBox:
		c := &BlackBox{}
		for _, rec := range p.Records {
			c.Records = append(c.Records, roundNav(rec).(Record))
		}
		return c
	}
	return p
}

func TestEncodeGolden(t *testing.T) {
	tests := []struct {
		name string
		p    Packet
		opts []Option
		want string
	}{
		{"login 2.0", &Login{ID: "imei"}, nil, "#L#2.0;imei;NA;A932\r\n"},
		{"login 1.1", &Login{ID: "imei", Password: "password"}, []Option{WithVersion(Version11)}, "#L#imei;password\r\n"},
		{"login version field wins", &Login{Version: Version11, ID: "imei"}, nil, "#L#imei;NA\r\n"},
		{"ack login", &LoginAck{Code: LoginOK}, nil, "#AL#1\r\n"},
		{"ack login 01", NewLoginAck(LoginBadPassword), nil, "#AL#01\r\n"},
		{"ack asd", NewShortDataAck("-1"), nil, "#ASD#-1\r\n"},
		{"ack ab", NewBlackBoxAck(3), nil, "#AB#3\r\n"},
		{"ack ab crc", &BlackBoxAck{BadCRC: true}, nil, "#AB#\r\n"},
		{"ack ap", &PingAck{}, nil, "#AP#\r\n"},
		{"ack ai", &SnapshotAck{Block: 2, Code: ReplyOK}, nil, "#AI#2;1\r\n"},
		{"ack ai final", &SnapshotAck{Block: BlockNone, Code: ReplyOK}, nil, "#AI#1\r\n"},
		{"ack ai NA", &SnapshotAck{Block: BlockNA, Code: ReplyError}, nil, "#AI#NA;0\r\n"},
		{"ping", &Ping{}, nil, "#P#\r\n"},
		{"qi", &QuerySnapshot{}, nil, "#QI#\r\n"},
		{"custom", &CustomMessage{Text: "Msg"}, nil, "Msg\r\n"},
		{"message 1.1", &DriverMessage{Text: "hi"}, []Option{WithVersion(Version11)}, "#M#hi\r\n"},
		{"sd 1.1", &ShortData{Navigation{Time: t0, Lat: Some(55.743375), Lon: Some(37.66139), Speed: Some(1)}}, []Option{WithVersion(Version11)},
			"#SD#121023;153959;5544.60250;N;03739.68340;E;1;NA;NA;NA\r\n"},
		{"qvs", &StopVideo{Time: t0, Channel: 1, Stream: StreamMain}, nil, "#QVS#121023;153959;1;0\r\n"},
		{"qlv", &QueryLiveStream{HostIP: "1.2.3.4", Channel: 1, Stream: StreamSecondary}, nil, "#QLV#1.2.3.4;1;1\r\n"},
		{"vs", &StopVideoReply{Channel: 1, Code: "-1"}, nil, "#VS#1;-1\r\n"},
		{"qtm", &QueryTimeline{Start: t0, End: t0, Channels: []int{1, 2}}, nil, "#QTM#121023;153959;121023;153959;1,2\r\n"},
		{"snapshot 1.1", &Snapshot{Index: 0, Count: 1, Time: ts(2012, 5, 7, 12, 40, 10), Name: "sample.jpg", Data: []byte("abc")}, []Option{WithVersion(Version11)},
			"#I#3;0;1;070512;124010;sample.jpg\r\nabc"},
		{"us 2.0", &UploadFirmware{Data: []byte("ab")}, nil, "#US#2;" + FormatCRC16([]byte("ab")) + "\r\nab"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Encode(tt.p, tt.opts...)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Fatalf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestEncodeData(t *testing.T) {
	// The manual's D example: decode, then re-encode to the same bytes.
	frame := fixture(t, "data_v20")
	p, err := Decode(frame)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, frame) {
		t.Fatalf("got  %q\nwant %q", got, frame)
	}
}

func TestTextRoundTrip(t *testing.T) {
	for _, name := range []string{"login_v20", "login_v11", "data_v20", "d_v11", "sd_v11", "b_v11", "b_v20", "message_v20", "ping"} {
		t.Run(name, func(t *testing.T) {
			frame := fixture(t, name)
			v := VersionAuto
			if strings.HasSuffix(name, "_v11") {
				v = Version11
			}
			p, err := Decode(frame)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Encode(p, WithVersion(v))
			if err != nil {
				t.Fatal(err)
			}
			// Coordinates are re-rendered with 5 decimals; compare after one more cycle.
			again, err := Decode(got)
			if err != nil {
				t.Fatal(err)
			}
			again2, _ := Encode(again, WithVersion(v))
			if !bytes.Equal(got, again2) {
				t.Fatalf("not stable:\n%q\n%q", got, again2)
			}
		})
	}
}

func TestEncodeErrors(t *testing.T) {
	nav := Navigation{}
	tests := []struct {
		name string
		p    Packet
		opts []Option
		want error
	}{
		{"nil", nil, nil, ErrInvalidPacket},
		{"nil pointer", (*Login)(nil), nil, ErrInvalidPacket},
		{"bad version", &Login{ID: "x"}, []Option{WithVersion(Version(9))}, ErrUnsupportedVersion},
		{"login empty id", &Login{}, nil, ErrInvalidPacket},
		{"login semicolon", &Login{ID: "a;b"}, nil, ErrInvalidPacket},
		{"lat range", &ShortData{Navigation{Lat: Some(91.0)}}, nil, ErrInvalidPacket},
		{"lat nan", &ShortData{Navigation{Lat: Some(math.NaN())}}, nil, ErrInvalidPacket},
		{"lon range", &ShortData{Navigation{Lon: Some(-181.0)}}, nil, ErrInvalidPacket},
		{"year range", &ShortData{Navigation{Time: ts(1999, 1, 1, 0, 0, 0)}}, nil, ErrInvalidPacket},
		{"data hdop inf", &Data{HDOP: Some(math.Inf(1))}, nil, ErrInvalidPacket},
		{"data adc nan", &Data{ADC: []float64{math.NaN()}}, nil, ErrInvalidPacket},
		{"data ibutton", &Data{IButton: "a;b"}, nil, ErrInvalidPacket},
		{"data data nav err", &Data{Navigation: Navigation{Lat: Some(100.0)}}, nil, ErrInvalidPacket},
		{"param name", &Data{Params: []Param{IntParam("a:b", 1)}}, nil, ErrInvalidPacket},
		{"param empty name", &Data{Params: []Param{IntParam("", 1)}}, nil, ErrInvalidPacket},
		{"param value", &Data{Params: []Param{StringParam("a", "x,y")}}, nil, ErrInvalidPacket},
		{"param nan", &Data{Params: []Param{FloatParam("a", math.NaN())}}, nil, ErrInvalidPacket},
		{"param type", &Data{Params: []Param{{Name: "a", Type: 9}}}, nil, ErrInvalidPacket},
		{"bb empty", &BlackBox{}, nil, ErrInvalidPacket},
		{"bb bad record", &BlackBox{Records: []Record{&ShortData{Navigation{Lat: Some(100.0)}}}}, nil, ErrInvalidPacket},
		{"bb bad data record", &BlackBox{Records: []Record{&Data{Navigation: Navigation{Lat: Some(100.0)}}}}, nil, ErrInvalidPacket},
		{"bb nil record", &BlackBox{Records: []Record{nil}}, nil, ErrInvalidPacket},
		{"message crlf", &DriverMessage{Text: "a\r\nb"}, nil, ErrInvalidPacket},
		{"custom hash", &CustomMessage{Text: "#x"}, nil, ErrInvalidPacket},
		{"custom empty", &CustomMessage{}, nil, ErrInvalidPacket},
		{"custom ff", &CustomMessage{Text: "\xffx"}, nil, ErrInvalidPacket},
		{"snapshot negative", &Snapshot{Index: -1, Time: t0, Name: "a"}, nil, ErrInvalidPacket},
		{"snapshot time", &Snapshot{Name: "a"}, nil, ErrInvalidPacket},
		{"snapshot name", &Snapshot{Time: t0}, nil, ErrInvalidPacket},
		{"ddd block 1.1", &DDDBlock{}, []Option{WithVersion(Version11)}, ErrUnsupportedVersion},
		{"ddd block negative", &DDDBlock{Index: -1}, nil, ErrInvalidPacket},
		{"ddd info time", &DDDInfo{}, nil, ErrInvalidPacket},
		{"ddd info count", &DDDInfo{Time: t0, Count: -1}, nil, ErrInvalidPacket},
		{"ddd query", &QueryDDD{}, nil, ErrInvalidPacket},
		{"ack empty code", &LoginAck{}, nil, ErrInvalidPacket},
		{"ack bad block", &SnapshotAck{Block: -5, Code: "1"}, nil, ErrInvalidPacket},
		{"ack block code", &DDDBlockAck{Block: 1}, nil, ErrInvalidPacket},
		{"ab negative", &BlackBoxAck{Count: -1}, nil, ErrInvalidPacket},
		{"qlv host", &QueryLiveStream{}, nil, ErrInvalidPacket},
		{"qlv channel", &QueryLiveStream{HostIP: "h", Channel: -1}, nil, ErrInvalidPacket},
		{"qpb host", &QueryPlayback{Time: t0}, nil, ErrInvalidPacket},
		{"qpb time", &QueryPlayback{HostIP: "h"}, nil, ErrInvalidPacket},
		{"qpb channel", &QueryPlayback{HostIP: "h", Time: t0, Channel: -1}, nil, ErrInvalidPacket},
		{"qvs time", &StopVideo{}, nil, ErrInvalidPacket},
		{"qvs channel", &StopVideo{Time: t0, Channel: -1}, nil, ErrInvalidPacket},
		{"vs code", &StopVideoReply{}, nil, ErrInvalidPacket},
		{"vs channel", &StopVideoReply{Channel: -1, Code: "1"}, nil, ErrInvalidPacket},
		{"qvf host", &QueryVideoFile{}, nil, ErrInvalidPacket},
		{"qvf time", &QueryVideoFile{HostIP: "h"}, nil, ErrInvalidPacket},
		{"qvf duration", &QueryVideoFile{HostIP: "h", Time: t0, Duration: -time.Second}, nil, ErrInvalidPacket},
		{"qvf channel", &QueryVideoFile{HostIP: "h", Time: t0, Channel: -1}, nil, ErrInvalidPacket},
		{"qtm none", &QueryTimeline{Start: t0, End: t0}, nil, ErrInvalidPacket},
		{"qtm start", &QueryTimeline{End: t0, Channels: []int{1}}, nil, ErrInvalidPacket},
		{"qtm end", &QueryTimeline{Start: t0, Channels: []int{1}}, nil, ErrInvalidPacket},
		{"qtm channel", &QueryTimeline{Start: t0, End: t0, Channels: []int{-1}}, nil, ErrInvalidPacket},
		{"tm name", &Timeline{Files: []string{" a"}}, nil, ErrInvalidPacket},
		{"tm number", &Timeline{Seq: -1}, nil, ErrInvalidPacket},
		{"lv time", &LiveStream{}, nil, ErrInvalidPacket},
		{"lv channel", &LiveStream{Time: t0, Channel: -1}, nil, ErrInvalidPacket},
		{"vf time", &VideoFile{}, nil, ErrInvalidPacket},
		{"vf duration", &VideoFile{Time: t0, Duration: -time.Second}, nil, ErrInvalidPacket},
		{"vf channel", &VideoFile{Time: t0, Channel: -1}, nil, ErrInvalidPacket},
	}
	_ = nav
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Encode(tt.p, tt.opts...)
			if !isErr(err, tt.want) || !isErr(err, ErrBadData) || got != nil {
				t.Fatalf("Encode = %q, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func TestEncodeCompressedTooLarge(t *testing.T) {
	// Incompressible payload larger than the 16-bit container length.
	data := make([]byte, 100000)
	x := uint32(1)
	for i := range data {
		x = x*1664525 + 1013904223
		data[i] = byte(x >> 24)
	}
	if _, err := Encode(&UploadFirmware{Data: data}, WithCompression()); !isErr(err, ErrFrameTooLarge) {
		t.Fatalf("err = %v", err)
	}
}

func TestCompressionHasNoTrailingCRLF(t *testing.T) {
	c, err := Encode(&Login{ID: "imei"}, WithCompression())
	if err != nil {
		t.Fatal(err)
	}
	inner, err := Decompress(c, DefaultMaxFrame)
	if err != nil || string(inner) != "#L#2.0;imei;NA;A932" {
		t.Fatalf("inner = %q, %v", inner, err)
	}
}

func TestParamProblem(t *testing.T) {
	tests := []struct {
		p    Param
		want Code
	}{
		{IntParam("ok", 1), ""},
		{IntParam(strings.Repeat("a", 39), 1), DataParamNameTooLong},
		{IntParam("a b", 1), DataParamNameSpace},
	}
	for _, tt := range tests {
		if got := tt.p.Problem(); got != tt.want {
			t.Errorf("Problem(%q) = %q, want %q", tt.p.Name, got, tt.want)
		}
	}
}

func TestVersionString(t *testing.T) {
	for v, want := range map[Version]string{VersionAuto: "auto", Version11: "1.1", Version20: "2.0"} {
		if v.String() != want {
			t.Errorf("%d = %s", v, v)
		}
	}
}

func TestOpt(t *testing.T) {
	if _, ok := (Opt[int]{}).Get(); ok {
		t.Error("zero Opt is valid")
	}
	if v, ok := Some(3).Get(); !ok || v != 3 {
		t.Error("Some(3)")
	}
}

func TestCoordinateConversion(t *testing.T) {
	tests := []struct {
		val, hemi string
		deg       int
		want      float64
	}{
		{"5544.6025", "N", 2, 55.743375},
		{"5544.6025", "S", 2, -55.743375},
		{"03739.6834", "E", 3, 37.661390},
		{"03739.6834", "W", 3, -37.661390},
		{"0000.00000", "N", 2, 0},
	}
	for _, tt := range tests {
		hemis := "NS"
		if tt.deg == 3 {
			hemis = "EW"
		}
		max := 90
		if tt.deg == 3 {
			max = 180
		}
		got, err := parseCoord(tt.val, tt.hemi, max, tt.deg, hemis)
		if err != nil || math.Abs(got.Value-tt.want) > 1e-6 {
			t.Errorf("parseCoord(%s %s) = %v, %v", tt.val, tt.hemi, got, err)
		}
	}
	// Minutes must never round up to 60.
	f, _ := fmtCoord(Some(10+59.999999/60), 90, 2, "NS")
	if f[0] != "1100.00000" {
		t.Errorf("carry: %s", f[0])
	}
	if f, _ := fmtCoord(Some(0.0), 90, 2, "NS"); f != [2]string{"0000.00000", "N"} {
		t.Errorf("zero: %v", f)
	}
	if f, _ := fmtCoord(Some(-179.5), 180, 3, "EW"); f != [2]string{"17930.00000", "W"} {
		t.Errorf("west: %v", f)
	}
}
