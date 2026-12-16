package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// stepFunc runs one step of the scenario.
type stepFunc func(c *client) error

// steps maps each step name to its implementation.
var steps = map[string]stepFunc{
	stepLogin:    (*client).stepLogin,
	stepSD:       (*client).stepShortData,
	stepD:        (*client).stepData,
	stepBlackbox: (*client).stepBlackBox,
	stepPing:     (*client).stepPing,
	stepMessage:  (*client).stepMessage,
	stepImage:    (*client).stepImage,
}

// runSteps runs the configured steps in order. It returns the names of the
// failed steps and whether every step was attempted. A negative
// acknowledgement does not stop the run, except for login and image; an I/O
// error, a timeout or an interruption does.
func (c *client) runSteps(ctx context.Context) (failed []string, completed bool) {
	for _, name := range c.cfg.steps {
		if ctx.Err() != nil {
			return failed, false
		}
		if skip := c.skipReason(name); skip != "" {
			log.Printf("step %s: skipped (%s)", name, skip)
			continue
		}
		log.Printf("step %s: start", name)
		err := steps[name](c)
		if err == nil {
			log.Printf("step %s: OK", name)
			continue
		}
		log.Printf("step %s: FAILED: %v", name, err)
		failed = append(failed, name)
		var nack *nackError
		if !errors.As(err, &nack) || name == stepLogin || name == stepImage {
			return failed, false
		}
	}
	return failed, true
}

// skipReason explains why a step cannot run, or returns "".
func (c *client) skipReason(name string) string {
	switch {
	case name == stepImage && c.image == nil:
		return "-image not given"
	case name == stepMessage && c.cfg.text == "":
		return "-text not given"
	}
	return ""
}

// judge turns a failure acknowledgement into a *nackError (the verdict was
// already logged when the frame was decoded).
func judge(p wialonips.Packet) error {
	text, ok := describeReply(p)
	if !ok {
		return &nackError{text: text}
	}
	return nil
}

// now returns the current UTC time with second resolution.
func now() time.Time { return time.Now().UTC().Truncate(time.Second) }

// nav builds the navigation fields of the configured position at t, shifted
// by offset degrees so records of one scenario differ slightly.
func (c *client) nav(t time.Time, offset float64) wialonips.Navigation {
	return wialonips.Navigation{
		Time:   t,
		Lat:    wialonips.Some(c.cfg.lat + offset),
		Lon:    wialonips.Some(c.cfg.lon + offset),
		Speed:  wialonips.Some(c.cfg.speed),
		Course: wialonips.Some(c.cfg.course),
		Alt:    wialonips.Some(c.cfg.alt),
		Sats:   wialonips.Some(c.cfg.sats),
	}
}

// dataPacket builds the D packet used by the d and blackbox steps.
func (c *client) dataPacket(t time.Time, offset float64) *wialonips.Data {
	return &wialonips.Data{
		Navigation: c.nav(t, offset),
		HDOP:       wialonips.Some(0.9),
		Inputs:     wialonips.Some(int64(1)),
		Outputs:    wialonips.Some(int64(0)),
		ADC:        []float64{12.5, 3.3},
		Params: []wialonips.Param{
			wialonips.IntParam("test_int", 42),
			wialonips.FloatParam("test_float", 3.14),
			wialonips.StringParam("test_text", "hello from wialonips"),
		},
	}
}

// stepLogin sends the L packet and expects AL#1.
func (c *client) stepLogin() error {
	a, err := exchange[*wialonips.LoginAck](c, &wialonips.Login{Version: c.cfg.version, ID: c.cfg.id, Password: c.cfg.pass})
	if err != nil {
		return err
	}
	return judge(a)
}

// stepShortData sends an SD packet with the current time and position.
func (c *client) stepShortData() error {
	a, err := exchange[*wialonips.ShortDataAck](c, &wialonips.ShortData{Navigation: c.nav(now(), 0)})
	if err != nil {
		return err
	}
	return judge(a)
}

// stepData sends a D packet with HDOP, I/O, ADC and parameters.
func (c *client) stepData() error {
	a, err := exchange[*wialonips.DataAck](c, c.dataPacket(now(), 0))
	if err != nil {
		return err
	}
	return judge(a)
}

// stepBlackBox sends three records recorded 3, 2 and 1 minutes ago: two D
// and one SD, each at a slightly different position, and expects AB#3.
func (c *client) stepBlackBox() error {
	t := now()
	box := &wialonips.BlackBox{Records: []wialonips.Record{
		c.dataPacket(t.Add(-3*time.Minute), 0.0001),
		c.dataPacket(t.Add(-2*time.Minute), 0.0002),
		&wialonips.ShortData{Navigation: c.nav(t.Add(-time.Minute), 0.0003)},
	}}
	a, err := exchange[*wialonips.BlackBoxAck](c, box)
	if err != nil {
		return err
	}
	if err := judge(a); err != nil {
		return err
	}
	if a.Count != len(box.Records) {
		return &nackError{text: fmt.Sprintf("AB registered %d of %d records", a.Count, len(box.Records))}
	}
	return nil
}

// stepPing sends P and expects AP.
func (c *client) stepPing() error {
	a, err := exchange[*wialonips.PingAck](c, &wialonips.Ping{})
	if err != nil {
		return err
	}
	return judge(a)
}

// stepMessage sends the -text driver message and expects AM#1.
func (c *client) stepMessage() error {
	a, err := exchange[*wialonips.DriverMessageAck](c, &wialonips.DriverMessage{Text: c.cfg.text})
	if err != nil {
		return err
	}
	return judge(a)
}

// stepImage sends the -image file as snapshot blocks.
func (c *client) stepImage() error { return c.sendImage() }
