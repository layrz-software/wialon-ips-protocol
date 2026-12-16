package wialonips

import (
	"errors"
	"reflect"
	"testing"
)

func TestReject(t *testing.T) {
	sdNA := "NA;NA;NA;NA;NA;NA;"
	tests := []struct {
		name  string
		frame string
		want  Packet
	}{
		{"login crc", "#L#2.0;imei;NA;0000\r\n", &LoginAck{Code: "10"}},
		{"login structure", "#L#a;b;c\r\n", &LoginAck{Code: "0"}},
		{"sd crc", "#SD#" + sdNA + "1;1;1;1;0000\r\n", &ShortDataAck{Code: "13"}},
		{"sd structure", "#SD#1\r\n", &ShortDataAck{Code: "-1"}},
		{"sd time", "#SD#99;99;" + sdNA[6:] + "1;1;1;1\r\n", &ShortDataAck{Code: "0"}},
		{"sd coords", "#SD#NA;NA;x;N;1;E;1;1;1;1\r\n", &ShortDataAck{Code: "10"}},
		{"sd motion", "#SD#" + sdNA + "x;1;1;1\r\n", &ShortDataAck{Code: "11"}},
		{"sd sats", "#SD#" + sdNA + "1;1;1;x\r\n", &ShortDataAck{Code: "12"}},
		{"d crc", "#D#" + sdNA + "1;1;1;1;1;1;1;;NA;NA;0000\r\n", &DataAck{Code: "16"}},
		{"d hdop", "#D#" + sdNA + "1;1;1;1;x;1;1;;NA;NA\r\n", &DataAck{Code: "12"}},
		{"d io", "#D#" + sdNA + "1;1;1;1;1;x;1;;NA;NA\r\n", &DataAck{Code: "13"}},
		{"d adc", "#D#" + sdNA + "1;1;1;1;1;1;1;x;NA;NA\r\n", &DataAck{Code: "14"}},
		{"d params", "#D#" + sdNA + "1;1;1;1;1;1;1;;NA;x\r\n", &DataAck{Code: "15"}},
		{"d structure", "#D#1\r\n", &DataAck{Code: "-1"}},
		{"b crc", "#B#" + sdNA + "1;1;1;1|0000\r\n", &BlackBoxAck{BadCRC: true}},
		{"b structure", "#B#x\r\n", &BlackBoxAck{}},
		{"m crc", "#M#hi;0000\r\n", &DriverMessageAck{Code: "01"}},
		{"m structure", "#M#hi\nx\r\n", nil},
		{"i crc", "#I#1;3;4;151012;153959;n;0000\r\na", &SnapshotAck{Block: 3, Code: "01"}},
		{"i structure", "#I#x\r\n", &SnapshotAck{Block: BlockNA, Code: "0"}},
		{"t crc", "#T#;1;7;0000\r\na", &DDDBlockAck{Block: 7, Code: "01"}},
		{"it crc", "#IT#151012;153959;d;;1;0000\r\n", &DDDInfoAck{Code: "01"}},
		{"it structure", "#IT#x\r\n", &DDDInfoAck{Code: "0"}},
		{"us crc", "#US#1;0000\r\na", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Decode([]byte(tt.frame))
			if err == nil {
				t.Fatal("decode succeeded")
			}
			if got := Reject(err); !reflect.DeepEqual(got, tt.want) && (got != nil || tt.want != nil) {
				t.Fatalf("Reject = %#v, want %#v", got, tt.want)
			}
		})
	}
	if Reject(errors.New("x")) != nil || Reject(nil) != nil {
		t.Error("Reject of foreign error not nil")
	}
	_, err := Decode([]byte("#ZZ#\r\n"))
	if Reject(err) != nil {
		t.Error("Reject of unknown type not nil")
	}
}

func TestAcks(t *testing.T) {
	nav := ShortData{}
	tests := []struct {
		name string
		p    Packet
		want []Packet
	}{
		{"login", &Login{ID: "x"}, []Packet{&LoginAck{Code: "1"}}},
		{"login value", Login{ID: "x"}, []Packet{&LoginAck{Code: "1"}}},
		{"sd", &nav, []Packet{&ShortDataAck{Code: "1"}}},
		{"sd value", nav, []Packet{&ShortDataAck{Code: "1"}}},
		{"d", &Data{}, []Packet{&DataAck{Code: "1"}}},
		{"d value", Data{}, []Packet{&DataAck{Code: "1"}}},
		{"b", &BlackBox{Records: []Record{&nav, &nav}}, []Packet{&BlackBoxAck{Count: 2}}},
		{"b value", BlackBox{Records: []Record{&nav}}, []Packet{&BlackBoxAck{Count: 1}}},
		{"ping", &Ping{}, []Packet{&PingAck{}}},
		{"ping value", Ping{}, []Packet{&PingAck{}}},
		{"m", &DriverMessage{}, []Packet{&DriverMessageAck{Code: "1"}}},
		{"m value", DriverMessage{}, []Packet{&DriverMessageAck{Code: "1"}}},
		{"snapshot", &Snapshot{Index: 0, Count: 2}, []Packet{&SnapshotAck{Block: 0, Code: "1"}}},
		{"snapshot last", &Snapshot{Index: 2, Count: 2}, []Packet{&SnapshotAck{Block: 2, Code: "1"}, &SnapshotAck{Block: BlockNone, Code: "1"}}},
		{"snapshot value", Snapshot{Index: 1, Count: 2}, []Packet{&SnapshotAck{Block: 1, Code: "1"}}},
		{"it", &DDDInfo{}, []Packet{&DDDInfoAck{Code: "1"}}},
		{"it value", DDDInfo{}, []Packet{&DDDInfoAck{Code: "1"}}},
		{"t", &DDDBlock{Index: 3}, []Packet{&DDDBlockAck{Block: 3, Code: "1"}}},
		{"t value", DDDBlock{Index: 3}, []Packet{&DDDBlockAck{Block: 3, Code: "1"}}},
		{"none", &UploadFirmware{}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Acks(tt.p); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Acks = %#v, want %#v", got, tt.want)
			}
		})
	}
	// Every ack built by the helpers encodes.
	for _, p := range []Packet{NewLoginAck("1"), NewShortDataAck("1"), NewDataAck("1"), NewBlackBoxAck(1),
		NewDriverMessageAck("1"), NewSnapshotAck(1, "1"), NewDDDInfoAck("1"), NewDDDBlockAck(1, "1")} {
		if _, err := Encode(p); err != nil {
			t.Errorf("%T: %v", p, err)
		}
	}
}
