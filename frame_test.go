package wialonips

import (
	"bufio"
	"bytes"
	"testing"
	"testing/iotest"
)

// scanFrames runs data through a Scanner using the Framer.
func scanFrames(data []byte, max int, oneByte bool) ([][]byte, *Framer, error) {
	f := NewFramer(max)
	var r = bytes.NewReader(data)
	sc := bufio.NewScanner(iotestReader(r, oneByte))
	sc.Buffer(make([]byte, 0, 16), max)
	sc.Split(f.SplitFunc())
	var out [][]byte
	for sc.Scan() {
		out = append(out, append([]byte(nil), sc.Bytes()...))
	}
	return out, f, sc.Err()
}

func iotestReader(r *bytes.Reader, oneByte bool) interface{ Read([]byte) (int, error) } {
	if oneByte {
		return iotest.OneByteReader(r)
	}
	return r
}

func TestFramerStream(t *testing.T) {
	snap := []byte("#I#3;0;0;070512;124010;a.jpg;" + FormatCRC16([]byte("a\r\n")) + "\r\na\r\n")
	var stream []byte
	want := [][]byte{
		fixture(t, "login_v20"), snap, fixture(t, "compressed_login_v20"),
		[]byte("custom text\r\n"), fixture(t, "ping"), fixture(t, "compressed_data_v20"),
		[]byte("#LV#151012;153959;1;0;4\r\n\r\n\r\n"), fixture(t, "data_v20"),
	}
	for _, w := range want {
		stream = append(stream, w...)
	}
	for _, oneByte := range []bool{false, true} {
		got, _, err := scanFrames(stream, DefaultMaxFrame, oneByte)
		if err != nil {
			t.Fatalf("oneByte=%v: %v", oneByte, err)
		}
		if len(got) != len(want) {
			t.Fatalf("oneByte=%v: %d frames, want %d", oneByte, len(got), len(want))
		}
		for i := range want {
			if !bytes.Equal(got[i], want[i]) {
				t.Errorf("oneByte=%v frame %d = %q, want %q", oneByte, i, got[i], want[i])
			}
		}
	}
}

func TestFramerErrors(t *testing.T) {
	tests := []struct {
		name string
		in   string
		max  int
		want error
	}{
		{"truncated line", "#P#", 100, ErrTruncated},
		{"truncated binary", "#US#10;0000\r\nabc", 100, ErrTruncated},
		{"truncated container", "\xff\x05\x00ab", 100, ErrTruncated},
		{"truncated container header", "\xff\x05", 100, ErrTruncated},
		{"empty container", "\xff\x00\x00", 100, ErrBadLength},
		{"container too large", "\xff\xff\x00", 100, ErrFrameTooLarge},
		{"binary too large", "#US#500;0000\r\n", 100, ErrFrameTooLarge},
		{"line too large", "#M#" + string(bytes.Repeat([]byte("a"), 200)), 100, ErrFrameTooLarge},
		{"no size field", "#LV#1;2\r\n", 100, ErrBadLength},
		{"bad size", "#US#x;0000\r\n", 100, ErrBadLength},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, f, err := scanFrames([]byte(tt.in), tt.max, false)
			if !isErr(err, tt.want) || !isErr(err, ErrBadData) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if len(f.BadData()) == 0 {
				t.Error("BadData empty")
			}
		})
	}
}

func TestFramerSplitDirect(t *testing.T) {
	f := NewFramer(100)
	if n, tok, err := f.Split(nil, true); n != 0 || tok != nil || err != nil {
		t.Errorf("empty: %d %v %v", n, tok, err)
	}
	// Unknown types and malformed headers pass through; Decode reports them.
	for _, in := range []string{"#ZZ#a\r\n", "#\r\n", "#ABCDE#x\r\n"} {
		n, tok, err := f.Split([]byte(in), false)
		if err != nil || n != len(in) || string(tok) != in {
			t.Errorf("Split(%q) = %d %q %v", in, n, tok, err)
		}
	}
}
