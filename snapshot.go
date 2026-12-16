package wialonips

import (
	"fmt"
	"time"
)

// DefaultSnapshotBlockSize is the default size of one image block: 50 KB, the
// maximum the manual recommends for an I packet.
const DefaultSnapshotBlockSize = 50 * 1024

// SnapshotBlocks splits an image into the I packets that carry it. Block i has
// Index i and every block has Count n-1, where n is the number of blocks; all
// of them share name and t. The last block holds the remainder. The blocks
// alias data (no copy is made), so data must not change while they are in use.
//
// Send the blocks in order, waiting for the "#AI#ind;1" acknowledgement of
// each; the server answers the last block with the final "#AI#1" as well.
//
// It fails with ErrInvalidPacket when data is empty, blockSize is not
// positive, or name is empty or contains ';', CR or LF.
func SnapshotBlocks(name string, t time.Time, data []byte, blockSize int) ([]Snapshot, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty image", ErrInvalidPacket)
	}
	if blockSize <= 0 {
		return nil, fmt.Errorf("%w: block size %d", ErrInvalidPacket, blockSize)
	}
	if name == "" {
		return nil, fmt.Errorf("%w: empty image name", ErrInvalidPacket)
	}
	if _, err := plainText(TypeSnapshot, name); err != nil {
		return nil, err
	}

	n := (len(data) + blockSize - 1) / blockSize
	blocks := make([]Snapshot, n)
	for i := range blocks {
		end := min((i+1)*blockSize, len(data))
		blocks[i] = Snapshot{Index: i, Count: n - 1, Time: t, Name: name, Data: data[i*blockSize : end : end]}
	}
	return blocks, nil
}
