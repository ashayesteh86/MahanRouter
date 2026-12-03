package smspdu

import (
	"encoding/hex"
	"strings"
	"testing"
	"unicode/utf16"
)

// deliverFromSubmit turns one of our SUBMIT PDUs into a DELIVER PDU with
// the same user data, so Encode and Decode can be checked against each
// other.
func deliverFromSubmit(t *testing.T, s Submit) string {
	t.Helper()
	b, err := hex.DecodeString(s.PDU)
	if err != nil {
		t.Fatal(err)
	}
	b = b[1:] // SMSC 00
	first := b[0]
	digits := int(b[2])
	addr := b[2 : 4+(digits+1)/2]
	rest := b[4+(digits+1)/2:] // PID DCS UDL UD
	d := []byte{0x00, first&0x40 | 0x04}
	d = append(d, addr...)
	d = append(d, rest[0], rest[1])
	d = append(d, 0x62, 0x21, 0x10, 0x11, 0x65, 0x34, 0x61) // 2026-12-01 11:56:43 +04:00
	d = append(d, rest[2:]...)
	return hex.EncodeToString(d)
}

func TestShortGSM(t *testing.T) {
	parts, err := Encode("+971501234567", "Hello [Mahan] €5", 1)
	if err != nil || len(parts) != 1 {
		t.Fatalf("%v %v", parts, err)
	}
	if !strings.HasPrefix(parts[0].PDU, "0001000C91") {
		t.Fatalf("pdu %s", parts[0].PDU)
	}
	m, err := Decode(deliverFromSubmit(t, parts[0]))
	if err != nil {
		t.Fatal(err)
	}
	if m.Text != "Hello [Mahan] €5" || m.From != "+971501234567" || m.Parts != 0 {
		t.Fatalf("%+v", m)
	}
	if m.Time.Year() != 2026 || m.Time.Hour() != 11 {
		t.Fatalf("time %v", m.Time)
	}
}

func TestPersianLong(t *testing.T) {
	text := strings.Repeat("سلام، این یک پیام آزمایشی از ماهان روتر است. ", 5) // > 70 chars
	parts, err := Encode("09121234567", text, 42)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) < 2 {
		t.Fatalf("expected parts, got %d", len(parts))
	}
	var joined strings.Builder
	for i, p := range parts {
		if p.TPDULen != len(p.PDU)/2-1 {
			t.Fatalf("tpdu len %d vs %d", p.TPDULen, len(p.PDU)/2-1)
		}
		m, err := Decode(deliverFromSubmit(t, p))
		if err != nil {
			t.Fatal(err)
		}
		if m.Ref != 42 || m.Part != i+1 || m.Parts != len(parts) || m.From != "09121234567" {
			t.Fatalf("part %d: %+v", i, m)
		}
		joined.WriteString(m.Text)
	}
	if joined.String() != text {
		t.Fatalf("joined text differs:\n%q\n%q", joined.String(), text)
	}
}

func TestLongGSM(t *testing.T) {
	text := strings.Repeat("0123456789", 40) + "{end}" // 405 + escapes
	parts, err := Encode("+971501234567", text, 7)
	if err != nil || len(parts) != 3 {
		t.Fatalf("%d parts, %v", len(parts), err)
	}
	var joined strings.Builder
	for _, p := range parts {
		m, err := Decode(deliverFromSubmit(t, p))
		if err != nil {
			t.Fatal(err)
		}
		joined.WriteString(m.Text)
	}
	if joined.String() != text {
		t.Fatalf("got %q", joined.String())
	}
}

func TestEmojiSurrogates(t *testing.T) {
	text := strings.Repeat("😀", 80) // 160 UTF-16 units, crosses a part boundary
	parts, err := Encode("+971501234567", text, 3)
	if err != nil {
		t.Fatal(err)
	}
	var joined strings.Builder
	for _, p := range parts {
		m, _ := Decode(deliverFromSubmit(t, p))
		joined.WriteString(m.Text)
	}
	if joined.String() != text || len(utf16.Encode([]rune(joined.String()))) != 160 {
		t.Fatal("emoji split badly")
	}
}

func TestBadInput(t *testing.T) {
	if _, err := Encode("abc", "x", 1); err == nil {
		t.Fatal("bad number accepted")
	}
	if _, err := Encode("+97150", "", 1); err == nil {
		t.Fatal("empty text accepted")
	}
	if _, err := Decode("zz"); err == nil {
		t.Fatal("bad hex accepted")
	}
}
