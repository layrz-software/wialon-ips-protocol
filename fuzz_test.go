package wialonips

import (
	"bytes"
	"testing"
)

// FuzzDecode checks Decode never panics and that whatever it accepts
// re-encodes to a frame that decodes and encodes to the same bytes again.
func FuzzDecode(f *testing.F) {
	for _, name := range fixtureNames {
		f.Add(fixture(f, name))
	}
	for _, p := range samplePackets() {
		for _, v := range []Version{Version20, Version11} {
			if b, err := Encode(p, WithVersion(v)); err == nil {
				f.Add(b)
			}
		}
	}
	f.Add([]byte{})
	f.Add([]byte("#"))
	f.Add([]byte("\xff\x00\x00"))
	f.Fuzz(func(t *testing.T, frame []byte) {
		p, err := Decode(frame)
		if err != nil {
			_ = Reject(err)
			return
		}
		out, err := Encode(p)
		if err != nil {
			t.Fatalf("decoded %T does not re-encode: %v\nframe %q", p, err, frame)
		}
		p2, err := Decode(out)
		if err != nil {
			t.Fatalf("re-encoded frame does not decode: %v\nframe %q", err, out)
		}
		out2, err := Encode(p2)
		if err != nil || !bytes.Equal(out, out2) {
			t.Fatalf("re-encode not stable\n%q\n%q\n%v", out, out2, err)
		}
	})
}
