package wialonips

// Version is a Wialon IPS protocol version.
type Version uint8

// Supported protocol versions.
const (
	// VersionAuto lets Decode detect the version from the shape of each packet
	// and makes Encode use Version20.
	VersionAuto Version = iota
	// Version11 is IPS 1.1: no checksums, login without a version field.
	Version11
	// Version20 is IPS 2.0 (documented in the v2.2 manual): every text packet
	// ends with a CRC16 field.
	Version20
)

// String returns "auto", "1.1" or "2.0".
func (v Version) String() string {
	switch v {
	case Version11:
		return "1.1"
	case Version20:
		return "2.0"
	default:
		return "auto"
	}
}

// DefaultMaxFrame is a sensible maximum frame size (header and binary part
// included, also applied to decompressed packets): 1 MiB.
const DefaultMaxFrame = 1 << 20

type options struct {
	version  Version
	maxSize  int
	compress bool
}

// Option configures Decode, Encode, DecodeDatagram and EncodeDatagram.
type Option func(*options)

// WithVersion fixes the protocol version. When decoding, a packet of another
// version fails with ErrBadStructure; the default VersionAuto detects the
// version from the field count, which is unambiguous for every packet except
// M, where a trailing 4-hex-digit field is taken as a CRC. When encoding,
// VersionAuto means Version20.
func WithVersion(v Version) Option { return func(o *options) { o.version = v } }

// WithMaxSize caps the size of a decompressed packet (default
// DefaultMaxFrame), protecting against decompression bombs.
func WithMaxSize(n int) Option { return func(o *options) { o.maxSize = n } }

// WithCompression makes Encode and EncodeDatagram wrap the result in a
// compressed container. Servers never compress their replies.
func WithCompression() Option { return func(o *options) { o.compress = true } }

func newOptions(opts []Option) options {
	o := options{maxSize: DefaultMaxFrame}
	for _, f := range opts {
		f(&o)
	}
	if o.maxSize <= 0 {
		o.maxSize = DefaultMaxFrame
	}
	return o
}

// wireVersion resolves VersionAuto to Version20 for encoding.
func (o options) wireVersion() Version {
	if o.version == VersionAuto {
		return Version20
	}
	return o.version
}
