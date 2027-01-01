package protocol

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestNewFromBytesWithRemainderSplitFrame(t *testing.T) {
	frame, err := hex.DecodeString("06f4f0f6f3f3")
	if err != nil {
		t.Fatal(err)
	}

	for split := 0; split <= len(frame); split++ {
		t.Run(string(rune('0'+split)), func(t *testing.T) {
			key := &SecurityKey{}
			first, remainder := NewFromBytesWithRemainder(frame[:split], key)
			if len(first) != 0 {
				t.Fatalf("first read decoded %d messages, want 0", len(first))
			}
			secondInput := append(remainder, frame[split:]...)
			second, remainder := NewFromBytesWithRemainder(secondInput, key)
			if len(second) != 1 {
				t.Fatalf("combined reads decoded %d messages, want 1", len(second))
			}
			if second[0].Type != CmdOutSend {
				t.Fatalf("decoded type 0x%02x, want 0x%02x", second[0].Type, CmdOutSend)
			}
			if len(remainder) != 0 {
				t.Fatalf("unexpected remainder %x", remainder)
			}
		})
	}
}

func TestNewFromBytesWithRemainderCoalescedFrames(t *testing.T) {
	frame, err := hex.DecodeString("06f4f0f6f3f3")
	if err != nil {
		t.Fatal(err)
	}
	input := append(append([]byte(nil), frame...), frame...)
	msgs, remainder := NewFromBytesWithRemainder(input, &SecurityKey{})
	if len(msgs) != 2 {
		t.Fatalf("decoded %d messages, want 2", len(msgs))
	}
	if len(remainder) != 0 {
		t.Fatalf("unexpected remainder %x", remainder)
	}
	if !bytes.Equal(msgs[0].Original, msgs[1].Original) {
		t.Fatalf("decoded frames differ: %x != %x", msgs[0].Original, msgs[1].Original)
	}
}
