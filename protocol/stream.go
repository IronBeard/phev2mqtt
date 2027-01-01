package protocol

import (
	"encoding/hex"
	log "github.com/sirupsen/logrus"
)

const maxPacketLength = 257

// NewFromBytesWithRemainder decodes complete protocol frames from data and
// returns bytes that may form an incomplete frame at the end of the stream.
// The returned remainder is bounded to maxPacketLength-1 bytes.
func NewFromBytesWithRemainder(data []byte, key *SecurityKey) ([]*PhevMessage, []byte) {
	msgs := make([]*PhevMessage, 0)
	safeDiscard := 0

	for offset := 0; offset < len(data); {
		dat, xor, _ := ValidateAndDecodeMessage(data[offset:])
		if len(dat) == 0 {
			offset++
			continue
		}

		p := &PhevMessage{}
		if err := p.DecodeFromBytes(XorMessageWith(dat, xor), key); err != nil {
			logDecodeError(err, data[offset:])
			offset++
			continue
		}
		p.OriginalXored = data[offset : offset+len(dat)]
		p.Xor = xor
		msgs = append(msgs, p)

		offset += len(dat)
		safeDiscard = offset
	}

	// Anything before the last successfully decoded frame is safe to discard.
	// Keep at most 256 trailing bytes: the largest frame is 257 bytes, so this
	// is sufficient to complete any frame split between TCP reads.
		keepFrom := len(data) - maxPacketLength
	if keepFrom < safeDiscard {
		keepFrom = safeDiscard
	}
	if keepFrom < 0 {
		keepFrom = 0
	}
	if keepFrom == len(data) {
		return msgs, nil
	}
	return msgs, append([]byte(nil), data[keepFrom:]...)
}

func logDecodeError(err error, data []byte) {
	// Keep malformed-frame diagnostics at the existing error level.
	log.Errorf("decode error: %v (data %s)", err, hex.EncodeToString(data))
}
