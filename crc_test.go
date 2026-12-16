package wialonips

import "testing"

func TestCRC16(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"manual login", "2.0;imei;NA;", "A932"},
		{"manual data", "231012;153959;5354.49260;N;02731.44990;E;0;0;300;7;1.1;0;0;1,0,0,0;NA;ign:1:1,dparam:2:3.14159265,tparam:3:lorem,iparam:1:-55,SOS:1:1;", "4BC3"},
		{"empty", "", "0000"},
		{"check value", "123456789", "BB3D"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FormatCRC16([]byte(tt.in)); got != tt.want {
				t.Fatalf("FormatCRC16 = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestCheckCRC(t *testing.T) {
	if err := checkCRC("a932", []byte("2.0;imei;NA;")); err != nil {
		t.Fatalf("lower-case checksum rejected: %v", err)
	}
	for field, want := range map[string]error{"0000": ErrBadCRC, "A93": ErrBadStructure, "ZZZZ": ErrBadStructure} {
		if err := checkCRC(field, []byte("2.0;imei;NA;")); !isErr(err, want) {
			t.Errorf("checkCRC(%q) = %v, want %v", field, err, want)
		}
	}
}
