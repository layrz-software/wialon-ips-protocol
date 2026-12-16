package wialonips

import (
	"reflect"
	"testing"
)

func TestDatagram(t *testing.T) {
	nav := Navigation{Time: t0, Lat: Some(10.5), Lon: Some(-20.25), Speed: Some(1), Course: Some(2), Alt: Some(3.0), Sats: Some(4)}
	tests := []struct {
		name string
		d    Datagram
		opts []Option
		want string
	}{
		{"sd 2.0", Datagram{ID: "imei", Packet: &ShortData{nav}}, nil, ""},
		{"sd 1.1", Datagram{ID: "imei", Version: Version11, Packet: &ShortData{nav}}, nil, "imei#SD#121023;153959;1030.00000;N;02015.00000;W;1;2;3;4\r\n"},
		{"snapshot 2.0", Datagram{ID: "imei", Packet: &Snapshot{Time: t0, Name: "a", Data: []byte("x")}}, nil, ""},
		{"compressed", Datagram{ID: "imei", Packet: &Data{Navigation: nav}}, []Option{WithCompression()}, ""},
		{"compressed with binary", Datagram{ID: "imei", Packet: &Snapshot{Time: t0, Name: "a", Data: []byte("x")}}, []Option{WithCompression()}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := EncodeDatagram(tt.d, tt.opts...)
			if err != nil {
				t.Fatal(err)
			}
			if tt.want != "" && string(b) != tt.want {
				t.Fatalf("got %q, want %q", b, tt.want)
			}
			got, err := DecodeDatagram(b)
			if err != nil {
				t.Fatalf("decode %q: %v", b, err)
			}
			wantV := tt.d.Version
			if wantV == VersionAuto {
				wantV = Version20
			}
			if got.ID != "imei" || got.Version != wantV || !reflect.DeepEqual(roundNav(got.Packet), roundNav(tt.d.Packet)) {
				t.Fatalf("got %#v", got)
			}
		})
	}
	b, _ := EncodeDatagram(Datagram{ID: "imei", Packet: &Ping{}})
	if string(b) != "2.0;imei#P#\r\n" {
		t.Errorf("ping datagram = %q", b)
	}
}

func TestDecodeDatagramErrors(t *testing.T) {
	sd := "NA;NA;NA;NA;NA;NA;NA;NA;NA;NA"
	tests := []struct {
		name string
		in   string
		opts []Option
		want error
	}{
		{"no prefix", "#P#\r\n", nil, ErrBadStructure},
		{"no hash", "imei", nil, ErrBadStructure},
		{"bad version", "9.9;imei#P#\r\n", nil, ErrUnsupportedVersion},
		{"empty id", "2.0;#P#\r\n", nil, ErrBadValue},
		{"stray lf", "im\nei#P#\r\n", nil, ErrBadStructure},
		{"forced mismatch", "imei#SD#" + sd + "\r\n", []Option{WithVersion(Version20)}, ErrBadStructure},
		{"bad packet", "2.0;imei#SD#" + sd + ";0000\r\n", nil, ErrBadCRC},
		{"bad container", "\xff\x01\x00a", nil, ErrBadCompression},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := DecodeDatagram([]byte(tt.in), tt.opts...); !isErr(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestEncodeDatagramErrors(t *testing.T) {
	for name, d := range map[string]Datagram{
		"empty id":   {Packet: &Ping{}},
		"bad id":     {ID: "a;b", Packet: &Ping{}},
		"nil packet": {ID: "x"},
		"bad packet": {ID: "x", Packet: &Login{}},
	} {
		if _, err := EncodeDatagram(d); !isErr(err, ErrInvalidPacket) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
