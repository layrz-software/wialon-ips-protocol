package main

import (
	"context"
	"fmt"
	"log"
	"time"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// stay keeps the session open for cfg.stay after the steps, sending a ping
// every cfg.pingEvery and handling whatever the server sends. Cancelling ctx
// ends it normally; the server closing the connection is an error.
func (c *client) stay(ctx context.Context) error {
	if c.cfg.stay <= 0 {
		return nil
	}
	log.Printf("staying connected for %v (ping every %v)", c.cfg.stay, c.cfg.pingEvery)
	pending := c.pending
	c.pending = nil
	for _, p := range pending {
		if err := c.handleServer(p); err != nil {
			return err
		}
	}

	end := time.Now().Add(c.cfg.stay)
	nextPing := time.Now().Add(c.cfg.pingEvery)
	for {
		t := time.Now()
		switch {
		case ctx.Err() != nil:
			return nil
		case !t.Before(end):
			return nil
		case !t.Before(nextPing):
			if err := c.send(&wialonips.Ping{}); err != nil {
				return stayError(ctx, err)
			}
			nextPing = t.Add(c.cfg.pingEvery)
			continue
		}

		wake := nextPing
		if end.Before(wake) {
			wake = end
		}
		frame, err := c.readFrame(wake.Sub(t))
		if err != nil {
			if isTimeout(err) {
				continue
			}
			return stayError(ctx, err)
		}
		p, err := c.decode(frame)
		if err != nil {
			continue
		}
		if err := c.handleServer(p); err != nil {
			return stayError(ctx, err)
		}
	}
}

// stayError hides the errors caused by the interruption itself.
func stayError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("connection lost: %w", err)
}

// handleServer reacts to a packet sent by the server during the stay:
// driver messages are logged and acknowledged, QI is answered with the image
// blocks when -image was given, acknowledgements need nothing and any other
// command is logged as unhandled.
func (c *client) handleServer(p wialonips.Packet) error {
	switch p := p.(type) {
	case *wialonips.DriverMessage:
		log.Printf("driver message from the server: %q", p.Text)
		return c.send(wialonips.NewDriverMessageAck(wialonips.ReplyOK))
	case *wialonips.QuerySnapshot:
		if c.image == nil {
			log.Print("server asked for a snapshot (QI) but -image was not given: not answered")
			return nil
		}
		log.Print("server asked for a snapshot (QI): sending the image")
		return c.sendImage()
	default:
		if text, _ := describeReply(p); text != "" {
			return nil
		}
		log.Printf("server command %T decoded but not handled", p)
	}
	return nil
}
