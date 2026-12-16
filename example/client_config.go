package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// Step names accepted by -steps.
const (
	stepLogin    = "login"
	stepSD       = "sd"
	stepD        = "d"
	stepBlackbox = "blackbox"
	stepPing     = "ping"
	stepMessage  = "message"
	stepImage    = "image"
)

// defaultSteps is the default value of -steps, in execution order.
const defaultSteps = "login,sd,d,blackbox,ping,message,image"

// clientConfig is the parsed command line of the client mode.
type clientConfig struct {
	addr, id, pass string
	version        wialonips.Version

	lat, lon, alt       float64
	speed, course, sats int

	image string
	block int
	text  string
	steps []string

	stay, timeout time.Duration
	// pingEvery is the keep-alive period during the stay; it is not a flag.
	pingEvery time.Duration
}

// parseClientFlags parses and validates the arguments of the client command.
// Usage and flag errors are written to out.
func parseClientFlags(args []string, out io.Writer) (*clientConfig, error) {
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	fs.SetOutput(out)
	c := &clientConfig{pingEvery: 30 * time.Second}
	var version, steps string

	fs.StringVar(&c.addr, "addr", "", "Wialon IPS endpoint host:port (required)")
	fs.StringVar(&c.id, "id", "", "unit unique ID / IMEI (required)")
	fs.StringVar(&c.pass, "pass", "", "unit password (empty is sent as NA)")
	fs.StringVar(&version, "version", "2.0", "protocol version: 2.0 or 1.1")
	fs.Float64Var(&c.lat, "lat", 8.9824, "latitude in degrees")
	fs.Float64Var(&c.lon, "lon", -79.5199, "longitude in degrees")
	fs.Float64Var(&c.alt, "alt", 20, "altitude in metres")
	fs.IntVar(&c.speed, "speed", 0, "speed in km/h")
	fs.IntVar(&c.course, "course", 0, "course in degrees")
	fs.IntVar(&c.sats, "sats", 8, "number of satellites")
	fs.StringVar(&c.image, "image", "", "image file to send as snapshot blocks (optional)")
	fs.IntVar(&c.block, "block", wialonips.DefaultSnapshotBlockSize, "snapshot block size in bytes")
	fs.StringVar(&c.text, "text", "", "driver message to send (optional)")
	fs.StringVar(&steps, "steps", defaultSteps, "comma-separated steps: login,sd,d,blackbox,ping,message,image")
	fs.DurationVar(&c.stay, "stay", 60*time.Second, "stay connected this long after the steps, pinging every 30s")
	fs.DurationVar(&c.timeout, "timeout", 15*time.Second, "per-reply read timeout")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	switch version {
	case "2.0":
		c.version = wialonips.Version20
	case "1.1":
		c.version = wialonips.Version11
	default:
		return nil, fmt.Errorf("invalid -version %q: want 2.0 or 1.1", version)
	}
	if c.addr == "" || c.id == "" {
		return nil, errors.New("-addr and -id are required")
	}
	if c.block <= 0 {
		return nil, fmt.Errorf("invalid -block %d: must be positive", c.block)
	}
	if c.timeout <= 0 {
		return nil, fmt.Errorf("invalid -timeout %v: must be positive", c.timeout)
	}
	var err error
	if c.steps, err = parseSteps(steps); err != nil {
		return nil, err
	}
	return c, nil
}

// parseSteps splits a comma list of step names and rejects unknown ones.
func parseSteps(list string) ([]string, error) {
	var steps []string
	for _, s := range strings.Split(list, ",") {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		switch s {
		case stepLogin, stepSD, stepD, stepBlackbox, stepPing, stepMessage, stepImage:
			steps = append(steps, s)
		default:
			return nil, fmt.Errorf("unknown step %q in -steps", s)
		}
	}
	if len(steps) == 0 {
		return nil, errors.New("-steps is empty")
	}
	return steps, nil
}
