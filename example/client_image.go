package main

import (
	"fmt"
	"log"

	wialonips "github.com/layrz-software/wialon-ips-protocol"
)

// sendImage sends the -image file as snapshot blocks, waiting for "#AI#<ind>;1"
// after each one and for the final "#AI#1" after the last. A failure code
// aborts the transfer.
func (c *client) sendImage() error {
	blocks, err := wialonips.SnapshotBlocks(c.imageName, now(), c.image, c.cfg.block)
	if err != nil {
		return err
	}
	log.Printf("sending %s: %d bytes in %d block(s) of up to %d bytes", c.imageName, len(c.image), len(blocks), c.cfg.block)
	for i := range blocks {
		b := &blocks[i]
		if err := c.send(b); err != nil {
			return err
		}
		if err := c.awaitBlockAck(b); err != nil {
			return err
		}
	}
	return nil
}

// awaitBlockAck waits for the acknowledgement of block b and, for the last
// block, also for the final one. Both may arrive in the same read; the frame
// reader hands them over one at a time.
func (c *client) awaitBlockAck(b *wialonips.Snapshot) error {
	last := b.Index == b.Count
	blockSeen, finalSeen := false, false
	for !blockSeen || (last && !finalSeen) {
		a, err := await[*wialonips.SnapshotAck](c)
		if err != nil {
			return err
		}
		if err := judge(a); err != nil {
			return err
		}
		switch a.Block {
		case wialonips.BlockIndex(b.Index):
			blockSeen = true
		case wialonips.BlockNone:
			finalSeen = true
		default:
			return fmt.Errorf("acknowledgement for block %s while sending block %d", blockName(a.Block), b.Index)
		}
	}
	return nil
}
