package protocol

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"

	"gopkg.in/d4l3k/messagediff.v1"
)

func TestDecodeEncodeBytes(t *testing.T) {
	tests := []struct {
		in   string
		sk   *SecurityKey
		want *PhevMessage
	}{
		{
			in: "f60400060303",
			sk: &SecurityKey{keyMap: []byte{0x00, 0x00}},
			want: &PhevMessage{
				Type:          0xf6,
				Length:        0x6,
				Register:      0x6,
				Data:          []byte{0x3},
				Checksum:      0x3,
				Original:      []byte{0xf6, 0x4, 0x0, 0x6, 0x3, 0x3},
				OriginalXored: []byte{0xf6, 0x4, 0x0, 0x6, 0x3, 0x3},
			},
		}, {
			in: "502f3fff0f0f0a0d0f0d0d0f0f0f2f3e3f04",
			sk: &SecurityKey{keyMap: []byte{0x3f, 0x3f, 0x3f}},
			want: &PhevMessage{
				Type:          0x6f,
				Length:        0x12,
				Register:      0xc0,
				Data:          []byte{0x30, 0x30, 0x35, 0x32, 0x30, 0x32, 0x32, 0x30, 0x30, 0x30, 0x10, 0x1, 0x0},
				Checksum:      0x3b,
				Xor:           0x3f,
				Original:      []byte{0x6f, 0x10, 0x0, 0xc0, 0x30, 0x30, 0x35, 0x32, 0x30, 0x32, 0x32, 0x30, 0x30, 0x30, 0x10, 0x1, 0x0, 0x3b},
				OriginalXored: []byte{0x50, 0x2f, 0x3f, 0xff, 0x0f, 0x0f, 0x0a, 0x0d, 0x0f, 0x0d, 0x0d, 0x0f, 0x0f, 0x0f, 0x2f, 0x3e, 0x3f, 0x04},
			},
		}, {
			in: "caa2a5a7a5a5a5a5dd",
			sk: &SecurityKey{keyMap: []byte{0xa5, 0xa5}},
			want: &PhevMessage{
				Type:          0x6f,
				Length:        0x9,
				Register:      0x2,
				Data:          []byte{0x0, 0x0, 0x0, 0x0},
				Checksum:      0x78,
				Xor:           0xa5,
				Original:      []byte{0x6f, 0x7, 0x0, 0x2, 0x0, 0x0, 0x0, 0x0, 0x78},
				OriginalXored: []byte{0xca, 0xa2, 0xa5, 0xa7, 0xa5, 0xa5, 0xa5, 0xa5, 0xdd},
			},
		}, {
			in: "3cf4f13360d4",
			sk: &SecurityKey{keyMap: []byte{0xf0, 0xa5}},
			want: &PhevMessage{
				Type:          0xcc,
				Length:        0x6,
				Register:      0xc3,
				Data:          []byte{0x90},
				Checksum:      0x24,
				Xor:           0xf0,
				Ack:           Ack,
				Original:      []byte{0xcc, 0x4, 0x1, 0xc3, 0x90, 0x24},
				OriginalXored: []byte{0x3c, 0xf4, 0xf1, 0x33, 0x60, 0xd4},
			},
		}, {
			in: "4bf4f1c190a1",
			sk: &SecurityKey{keyMap: []byte{0xf0, 0xa5}},
			want: &PhevMessage{
				Type:          0xbb,
				Length:        0x6,
				Register:      0x31,
				Data:          []byte{0x60},
				Checksum:      0x51,
				Xor:           0xf0,
				Ack:           Ack,
				Original:      []byte{0xbb, 0x4, 0x1, 0x31, 0x60, 0x51},
				OriginalXored: []byte{0x4b, 0xf4, 0xf1, 0xc1, 0x90, 0xa1},
			},
		}, {
			in: "9ff6f0f3f1e59301",
			sk: &SecurityKey{keyMap: []byte{0xf0, 0xa5}},
			want: &PhevMessage{
				Type:          0x6f,
				Length:        0x8,
				Register:      0x3,
				Data:          []byte{0x1, 0x15, 0x63},
				Checksum:      0xf1,
				Xor:           0xf0,
				Original:      []byte{0x6f, 0x6, 0x0, 0x3, 0x1, 0x15, 0x63, 0xf1},
				OriginalXored: []byte{0x9f, 0xf6, 0xf0, 0xf3, 0xf1, 0xe5, 0x93, 0x01},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.in, func(t *testing.T) {
			data, err := hex.DecodeString(test.in)
			if err != nil {
				t.Fatal(err)
			}
			p := &PhevMessage{}
			if err := p.DecodeFromBytes(data, test.sk); err != nil {
				t.Fatalf("DecodeFromBytes() unexpected error: %v", err)
			}
			p.Reg = nil // Skip reg test for now.
			if diff, eq := messagediff.PrettyDiff(test.want, p); !eq {
				t.Fatalf("DecodeFromBytes() diff=%s", diff)
			}

			outData := test.want.EncodeToBytes(test.sk)
			gotData := hex.EncodeToString(outData)
			if gotData != test.in {
				t.Fatalf("EncodeToBytes: Unexpected. got=%s want=%s", gotData, test.in)
			}
		})
	}
}



func TestNewFromBytesWithRemainderFragments(t *testing.T) {
	wire := mustDecodeHex(t, "f60400060303")
	for split := 1; split < len(wire); split++ {
		t.Run(fmt.Sprintf("split_%d", split), func(t *testing.T) {
			key := &SecurityKey{keyMap: []byte{0, 0}}
			first, remainder := NewFromBytesWithRemainder(wire[:split], key)
			if len(first) != 0 {
				t.Fatalf("first read decoded %d messages, want 0", len(first))
			}
			if !bytes.Equal(remainder, wire[:split]) {
				t.Fatalf("remainder = %x, want %x", remainder, wire[:split])
			}

			second, remainder := NewFromBytesWithRemainder(append(remainder, wire[split:]...), key)
			if len(second) != 1 {
				t.Fatalf("second read decoded %d messages, want 1", len(second))
			}
			if len(remainder) != 0 {
				t.Fatalf("unexpected remainder: %x", remainder)
			}
		})
	}
}

func TestNewFromBytesWithRemainderCoalescedMessages(t *testing.T) {
	wire := mustDecodeHex(t, "06f4f0f6f3f306f4f0f6f3f3")
	messages, remainder := NewFromBytesWithRemainder(wire, &SecurityKey{})
	if len(messages) != 2 {
		t.Fatalf("decoded %d messages, want 2", len(messages))
	}
	if len(remainder) != 0 {
		t.Fatalf("unexpected remainder: %x", remainder)
	}
}

func TestRekeyRequestEncoding(t *testing.T) {
	msg := NewRekeyRequestMessage(CmdOutMy18StartResp)
	if got, want := hex.EncodeToString(msg.EncodeToBytes(&SecurityKey{})), "e504000100ea"; got != want {
		t.Fatalf("EncodeToBytes() = %s, want %s", got, want)
	}
}
