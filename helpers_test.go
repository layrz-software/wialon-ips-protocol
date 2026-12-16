package wialonips

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fixture loads testdata/<name>.hex as raw frame bytes.
func fixture(t testing.TB, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name+".hex")) //nolint:gosec // fixture names are constants of this package
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return b
}

// fixtureNames lists every sample frame in testdata.
var fixtureNames = []string{
	"login_v20", "data_v20", "login_v11", "compressed_login_v20", "compressed_data_v20",
	"compressed_login_v11", "sd_v11", "d_v11", "b_v11", "sd_v20", "b_v20", "message_v20", "ping",
	"live_login_v11", "live_d_v11", "live_d2_v11",
}

// withCRC appends the IPS 2.0 checksum to a text body that ends in a separator.
func withCRC(prefix, covered string) []byte {
	return []byte(prefix + covered + FormatCRC16([]byte(covered)) + "\r\n")
}

// ts builds a UTC time.
func ts(y int, mo time.Month, d, h, mi, s int) time.Time {
	return time.Date(y, mo, d, h, mi, s, 0, time.UTC)
}

// isErr reports errors.Is without importing errors in every test file.
func isErr(err, target error) bool { return errors.Is(err, target) }

func errorsAs(err error, target any) bool { return errors.As(err, target) }
func errorsUnwrap(err error) error        { return errors.Unwrap(err) }
