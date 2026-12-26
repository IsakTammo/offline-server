package wire

import (
	"encoding/binary"
	"math/bits"
)

// BigMost: the largest photo, piece of a video or answer, filled up and sealed.
const BigMost = 8<<20 + 1<<10

// BigSize: what so many bytes are filled up to, so only a rough size is seen on
// the way. 1 KB, or 1 KB and eight steps from each power of two to the next: at
// most an eighth is added.
func BigSize(n int) int {
	const k = 1 << 10
	if n <= k {
		return k
	}
	m := max(n-k, k)
	step := 1 << (bits.Len(uint(m-1)) - 4)
	return k + (m+step-1)/step*step
}

// PadBig: length(4), data, zeros.
func PadBig(b []byte) []byte {
	out := make([]byte, BigSize(4+len(b)))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	return out
}

func UnpadBig(b []byte) ([]byte, error) {
	if len(b) < 4 {
		return nil, ErrOpen
	}
	n := int(binary.BigEndian.Uint32(b))
	if n > len(b)-4 {
		return nil, ErrOpen
	}
	return b[4 : 4+n], nil
}
