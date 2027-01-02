package protocol

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func testStreamFrame(t *testing.T) []byte {
	t.Helper()
	frame, err := hex.DecodeString("06f4f0f6f3f3")
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestNewFromBytesWithRemainderSplitFrame(t *testing.T) {
	frame := testStreamFrame(t)
	for split := 0; split < len(frame); split++ {
		t.Run(string(rune('0'+split)), func(t *testing.T) {
			key := &SecurityKey{}
			first, remainder := NewFromBytesWithRemainder(frame[:split], key)
			if len(first) != 0 {
				t.Fatalf("first read decoded %d messages, want 0", len(first))
			}
			secondInput := append(append([]byte(nil), remainder...), frame[split:]...)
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

func TestNewFromBytesWithRemainderPreservesIncompleteFrameBoundary(t *testing.T) {
	frame := testStreamFrame(t)
	firstRead := append([]byte{0xaa, 0xbb}, frame[:4]...)
	msgs, remainder := NewFromBytesWithRemainder(firstRead, &SecurityKey{})
	if len(msgs) != 0 {
		t.Fatalf("decoded %d messages from incomplete frame", len(msgs))
	}
	if !bytes.Equal(remainder, frame[:4]) {
		t.Fatalf("remainder %x, want incomplete frame %x", remainder, frame[:4])
	}

	secondRead := append(append([]byte(nil), remainder...), frame[4:]...)
	secondRead = append(secondRead, frame...)
	msgs, remainder = NewFromBytesWithRemainder(secondRead, &SecurityKey{})
	if len(msgs) != 2 {
		t.Fatalf("decoded %d messages, want 2", len(msgs))
	}
	if len(remainder) != 0 {
		t.Fatalf("unexpected remainder %x", remainder)
	}
}

func TestNewFromBytesWithRemainderCoalescedFrames(t *testing.T) {
	frame := testStreamFrame(t)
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

func TestStreamSkipsChecksumValidMalformedShortCandidate(t *testing.T) {
	// This five-byte sequence has a valid checksum and plausible length, but
	// an unknown message type. It must not be decoded or alter key state.
	malformed := []byte{0x99, 0x03, 0x00, 0x00, 0x9c}
	frame := testStreamFrame(t)
	input := append(append([]byte(nil), malformed...), frame...)
	key := &SecurityKey{}

	msgs, remainder := NewFromBytesWithRemainder(input, key)
	if len(msgs) != 1 || msgs[0].Type != CmdOutSend {
		t.Fatalf("decoded messages %#v, want one 0xf6 frame", msgs)
	}
	if len(remainder) != 0 {
		t.Fatalf("unexpected remainder %x", remainder)
	}
	if key.rNum != 0 || key.sNum != 0 {
		t.Fatalf("malformed candidate changed key indices: send=%d receive=%d", key.sNum, key.rNum)
	}
}


func TestVehicleStreamRejectsClientSendFrameWithoutAdvancingSendKey(t *testing.T) {
	// A 0xf6 frame is valid protocol framing, but it can never be sent by
	// the vehicle. Accepting it here would incorrectly advance the client's
	// outbound rolling key while scanning a damaged or misaligned stream.
	outbound := (&PhevMessage{
		Type: CmdOutSend, Ack: Request, Register: 0x06, Data: []byte{0x03},
	}).EncodeToBytes(&SecurityKey{})

	inbound, err := hex.DecodeString("d8b2b7a9b7b725")
	if err != nil {
		t.Fatal(err)
	}
	input := append(append([]byte(nil), outbound...), inbound...)
	key := &SecurityKey{keyMap: []byte{0x00}}

	msgs, remainder := NewFromVehicleBytesWithRemainder(input, key)
	if len(msgs) != 1 || msgs[0].Type != CmdInResp {
		t.Fatalf("decoded messages %#v, want one vehicle register response", msgs)
	}
	if len(remainder) != 0 {
		t.Fatalf("unexpected remainder %x", remainder)
	}
	if key.sNum != 0 {
		t.Fatalf("outbound send key advanced to %d while parsing vehicle data", key.sNum)
	}
	if key.rNum != 1 {
		t.Fatalf("receive key index = %d, want 1", key.rNum)
	}
}
