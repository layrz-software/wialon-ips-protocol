package wialonips

import (
	"bytes"
	"fmt"
	"testing"
)

func TestSnapshotBlocks(t *testing.T) {
	data := make([]byte, 25)
	for i := range data {
		data[i] = byte(i)
	}
	tests := []struct {
		name      string
		size      int
		wantSizes []int
	}{
		{"exact multiple", 5, []int{5, 5, 5, 5, 5}},
		{"remainder", 10, []int{10, 10, 5}},
		{"single block", 100, []int{25}},
		{"single block exact", 25, []int{25}},
		{"one byte blocks", 1, ones(25)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			blocks, err := SnapshotBlocks("a.jpg", t0, data, tc.size)
			if err != nil {
				t.Fatal(err)
			}
			if len(blocks) != len(tc.wantSizes) {
				t.Fatalf("got %d blocks, want %d", len(blocks), len(tc.wantSizes))
			}
			var joined []byte
			for i, b := range blocks {
				if b.Index != i || b.Count != len(blocks)-1 || b.Name != "a.jpg" || !b.Time.Equal(t0) {
					t.Errorf("block %d header = %d/%d %q %v", i, b.Index, b.Count, b.Name, b.Time)
				}
				if len(b.Data) != tc.wantSizes[i] {
					t.Errorf("block %d has %d bytes, want %d", i, len(b.Data), tc.wantSizes[i])
				}
				joined = append(joined, b.Data...)
			}
			if !bytes.Equal(joined, data) {
				t.Error("blocks do not reassemble into the original data")
			}
		})
	}
}

func TestSnapshotBlocksErrors(t *testing.T) {
	tests := []struct {
		name string
		img  string
		data []byte
		size int
	}{
		{"empty data", "a.jpg", nil, 10},
		{"zero block size", "a.jpg", []byte("x"), 0},
		{"negative block size", "a.jpg", []byte("x"), -1},
		{"empty name", "", []byte("x"), 10},
		{"name with semicolon", "a;b.jpg", []byte("x"), 10},
		{"name with newline", "a\n.jpg", []byte("x"), 10},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := SnapshotBlocks(tc.img, t0, tc.data, tc.size); !isErr(err, ErrInvalidPacket) {
				t.Errorf("error = %v, want ErrInvalidPacket", err)
			}
		})
	}
}

func TestSnapshotBlocksRoundTrip(t *testing.T) {
	data := []byte("\xff\xd8\x00\r\n;binary\xff\xd9 tail")
	for _, v := range []Version{Version20, Version11} {
		t.Run(fmt.Sprint(v), func(t *testing.T) {
			blocks, err := SnapshotBlocks("photo.jpg", t0, data, 7)
			if err != nil {
				t.Fatal(err)
			}
			var joined []byte
			for _, b := range blocks {
				frame, err := Encode(b, WithVersion(v))
				if err != nil {
					t.Fatalf("encode block %d: %v", b.Index, err)
				}
				p, err := Decode(frame, WithVersion(v))
				if err != nil {
					t.Fatalf("decode block %d: %v", b.Index, err)
				}
				got, ok := p.(*Snapshot)
				if !ok {
					t.Fatalf("decoded %T", p)
				}
				if got.Index != b.Index || got.Count != b.Count || got.Name != b.Name || !got.Time.Equal(b.Time) {
					t.Errorf("block %d header mismatch: %+v", b.Index, got)
				}
				joined = append(joined, got.Data...)
			}
			if !bytes.Equal(joined, data) {
				t.Error("round trip changed the data")
			}
		})
	}
}

// ones returns n ones.
func ones(n int) []int {
	s := make([]int, n)
	for i := range s {
		s[i] = 1
	}
	return s
}
