// Package smspdu reads SMS-DELIVER and writes SMS-SUBMIT PDUs (3GPP TS
// 23.040) as modems give and take them in PDU mode (AT+CMGF=0): GSM 7-bit
// and UCS-2 text, and the user data header of long (concatenated)
// messages.
package smspdu

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

// Message is one received SMS (one part of a long message).
type Message struct {
	SMSC string    `json:"smsc,omitempty"`
	From string    `json:"from"`
	Time time.Time `json:"time"`
	Text string    `json:"text"`
	// Concatenation: Ref identifies the long message, Part counts from 1.
	Ref   int `json:"-"`
	Part  int `json:"-"`
	Parts int `json:"-"`
}

// gsm7 is the GSM 03.38 default alphabet; esc is its extension table.
var gsm7 = []rune("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà")

var gsm7esc = map[byte]rune{0x0A: '\f', 0x14: '^', 0x28: '{', 0x29: '}', 0x2F: '\\', 0x3C: '[', 0x3D: '~', 0x3E: ']', 0x40: '|', 0x65: '€'}

type reader struct {
	b   []byte
	pos int
	err error
}

func (r *reader) byte() byte {
	if r.pos >= len(r.b) {
		r.err = errors.New("PDU too short")
		return 0
	}
	v := r.b[r.pos]
	r.pos++
	return v
}

func (r *reader) bytes(n int) []byte {
	if n < 0 || r.pos+n > len(r.b) {
		r.err = errors.New("PDU too short")
		return nil
	}
	v := r.b[r.pos : r.pos+n]
	r.pos += n
	return v
}

// semiOctets reads swapped BCD digits (addresses, time stamps).
func semiOctets(b []byte, digits int) string {
	var s strings.Builder
	for _, x := range b {
		for _, d := range []byte{x & 0x0F, x >> 4} {
			if s.Len() >= digits {
				break
			}
			switch {
			case d <= 9:
				s.WriteByte('0' + d)
			case d == 0x0A:
				s.WriteByte('*')
			case d == 0x0B:
				s.WriteByte('#')
			}
		}
	}
	return s.String()
}

// Decode reads an SMS-DELIVER PDU in hex, with the SMSC part in front as
// modems give it.
func Decode(pduHex string) (*Message, error) {
	b, err := hex.DecodeString(strings.TrimSpace(pduHex))
	if err != nil {
		return nil, err
	}
	r := &reader{b: b}
	m := &Message{}
	// SMSC
	if n := int(r.byte()); n > 0 {
		typ := r.byte()
		m.SMSC = address(typ, r.bytes(n-1), (n-1)*2)
	}
	first := r.byte()
	if first&0x03 != 0x00 {
		return nil, fmt.Errorf("not an SMS-DELIVER (type %d)", first&0x03)
	}
	udhi := first&0x40 != 0
	// originator
	digits := int(r.byte())
	typ := r.byte()
	m.From = address(typ, r.bytes((digits+1)/2), digits)
	r.byte() // PID
	dcs := r.byte()
	m.Time = timestamp(r.bytes(7))
	udl := int(r.byte())
	ud := r.b[r.pos:]
	if r.err != nil {
		return nil, r.err
	}
	text, ref, part, parts, err := userData(dcs, udhi, udl, ud)
	if err != nil {
		return nil, err
	}
	m.Text, m.Ref, m.Part, m.Parts = text, ref, part, parts
	return m, nil
}

func address(typ byte, b []byte, digits int) string {
	if typ&0x70 == 0x50 { // alphanumeric sender (GSM 7-bit packed)
		return unpack7(b, digits*4/7, 0)
	}
	s := semiOctets(b, digits)
	if typ&0x70 == 0x10 {
		s = "+" + s
	}
	return s
}

func timestamp(b []byte) time.Time {
	if len(b) < 7 {
		return time.Time{}
	}
	d := func(x byte) int { return int(x&0x0F)*10 + int(x>>4) }
	y, mo, dd, h, mi, s := d(b[0]), d(b[1]), d(b[2]), d(b[3]), d(b[4]), d(b[5])
	tz := b[6]
	q := int(tz&0x07)*10 + int(tz>>4) // quarters of an hour
	if tz&0x08 != 0 {
		q = -q
	}
	if mo < 1 || mo > 12 || dd < 1 {
		return time.Time{}
	}
	return time.Date(2000+y, time.Month(mo), dd, h, mi, s, 0, time.FixedZone("", q*15*60))
}

// userData decodes the text and the concatenation header.
func userData(dcs byte, udhi bool, udl int, ud []byte) (text string, ref, part, parts int, err error) {
	alphabet := dataCoding(dcs)
	hdrLen := 0
	if udhi && len(ud) > 0 {
		hdrLen = int(ud[0]) + 1
		if hdrLen > len(ud) {
			return "", 0, 0, 0, errors.New("bad user data header")
		}
		ref, part, parts = concat(ud[1:hdrLen])
	}
	switch alphabet {
	case "ucs2":
		body := ud[hdrLen:]
		if udl < len(ud) {
			body = ud[hdrLen:udl]
		}
		u := make([]uint16, 0, len(body)/2)
		for i := 0; i+1 < len(body); i += 2 {
			u = append(u, uint16(body[i])<<8|uint16(body[i+1]))
		}
		return string(utf16.Decode(u)), ref, part, parts, nil
	case "8bit":
		body := ud[hdrLen:]
		if udl < len(ud) {
			body = ud[hdrLen:udl]
		}
		return string(body), ref, part, parts, nil
	default:
		// udl counts septets including the header; the text starts at
		// the next septet boundary after the header.
		skip := 0
		if hdrLen > 0 {
			skip = (hdrLen*8 + 6) / 7
		}
		return unpack7(ud, udl, skip), ref, part, parts, nil
	}
}

func dataCoding(dcs byte) string {
	switch {
	case dcs&0xC0 == 0x00: // general data coding
		switch (dcs >> 2) & 0x03 {
		case 1:
			return "8bit"
		case 2:
			return "ucs2"
		}
	case dcs&0xF0 == 0xF0:
		if dcs&0x04 != 0 {
			return "8bit"
		}
	case dcs&0xF0 == 0xE0: // message waiting, UCS2
		return "ucs2"
	}
	return "gsm7"
}

func concat(h []byte) (ref, part, parts int) {
	for i := 0; i+1 < len(h); {
		iei, l := h[i], int(h[i+1])
		v := h[i+2:]
		if l > len(v) {
			return
		}
		v = v[:l]
		switch {
		case iei == 0x00 && l == 3:
			return int(v[0]), int(v[2]), int(v[1])
		case iei == 0x08 && l == 4:
			return int(v[0])<<8 | int(v[1]), int(v[3]), int(v[2])
		}
		i += 2 + l
	}
	return
}

// unpack7 reads n septets, skipping the first skip septets.
func unpack7(b []byte, n, skip int) string {
	var out []rune
	esc := false
	for i := skip; i < n; i++ {
		bit := i * 7
		byteI, shift := bit/8, uint(bit%8)
		if byteI >= len(b) {
			break
		}
		v := uint16(b[byteI]) >> shift
		if shift > 1 && byteI+1 < len(b) {
			v |= uint16(b[byteI+1]) << (8 - shift)
		}
		c := byte(v & 0x7F)
		if esc {
			if r, ok := gsm7esc[c]; ok {
				out = append(out, r)
			} else {
				out = append(out, ' ')
			}
			esc = false
			continue
		}
		if c == 0x1B {
			esc = true
			continue
		}
		out = append(out, gsm7[c])
	}
	return string(out)
}

// ---- sending ----

// Submit is one SMS-SUBMIT PDU ready for AT+CMGS=<TPDULen>.
type Submit struct {
	PDU     string // hex, with a 00 SMSC byte in front (use the SIM's)
	TPDULen int    // length in octets without the SMSC byte
}

// septets maps text to GSM 7-bit codes; ok is false when a character is
// not in the alphabet.
func septets(text string) (codes []byte, ok bool) {
	idx := map[rune]byte{}
	for i, r := range gsm7 {
		if r != '\x1b' {
			idx[r] = byte(i)
		}
	}
	escIdx := map[rune]byte{}
	for k, v := range gsm7esc {
		escIdx[v] = k
	}
	for _, r := range text {
		if c, ok := idx[r]; ok {
			codes = append(codes, c)
		} else if c, ok := escIdx[r]; ok {
			codes = append(codes, 0x1B, c)
		} else {
			return nil, false
		}
	}
	return codes, true
}

// Encode builds the SMS-SUBMIT PDUs for a text to a number: GSM 7-bit
// when every character fits, UCS-2 otherwise (Persian, Arabic, emoji);
// long texts are split into parts with a concatenation header using ref.
func Encode(number, text string, ref byte) ([]Submit, error) {
	number = strings.TrimSpace(number)
	intl := strings.HasPrefix(number, "+")
	digits := strings.TrimPrefix(number, "+")
	if digits == "" || len(digits) > 20 || strings.Trim(digits, "0123456789*#") != "" {
		return nil, fmt.Errorf("%q is not a phone number", number)
	}
	if text == "" {
		return nil, errors.New("empty message")
	}
	codes, gsm := septets(text)
	type chunk struct {
		data  []byte // septet codes (gsm) or UCS-2 bytes
		count int    // septets or octets
	}
	var chunks []chunk
	if gsm {
		if len(codes) <= 160 {
			chunks = []chunk{{codes, len(codes)}}
		} else {
			for i := 0; i < len(codes); {
				end := i + 153
				if end > len(codes) {
					end = len(codes)
				}
				if end < len(codes) && codes[end-1] == 0x1B { // keep escapes whole
					end--
				}
				chunks = append(chunks, chunk{codes[i:end], end - i})
				i = end
			}
		}
	} else {
		u := utf16.Encode([]rune(text))
		b := make([]byte, 0, len(u)*2)
		for _, x := range u {
			b = append(b, byte(x>>8), byte(x))
		}
		if len(b) <= 140 {
			chunks = []chunk{{b, len(b)}}
		} else {
			for i := 0; i < len(b); {
				end := i + 134
				if end > len(b) {
					end = len(b)
				}
				// do not split a surrogate pair
				if end < len(b) {
					hi := uint16(b[end-2])<<8 | uint16(b[end-1])
					if hi >= 0xD800 && hi <= 0xDBFF {
						end -= 2
					}
				}
				chunks = append(chunks, chunk{b[i:end], end - i})
				i = end
			}
		}
	}
	if len(chunks) > 255 {
		return nil, errors.New("message too long")
	}
	addr := []byte{byte(len(digits))}
	if intl {
		addr = append(addr, 0x91)
	} else {
		addr = append(addr, 0x81)
	}
	addr = append(addr, bcd(digits)...)
	var out []Submit
	for i, c := range chunks {
		multi := len(chunks) > 1
		first := byte(0x01) // SMS-SUBMIT
		if multi {
			first |= 0x40 // UDHI
		}
		t := []byte{first, 0x00} // message reference: set by the modem
		t = append(t, addr...)
		t = append(t, 0x00) // PID
		if gsm {
			t = append(t, 0x00)
		} else {
			t = append(t, 0x08)
		}
		var udh []byte
		if multi {
			udh = []byte{0x05, 0x00, 0x03, ref, byte(len(chunks)), byte(i + 1)}
		}
		if gsm {
			fill := 0
			if multi {
				fill = 1 // 6 header octets = 48 bits; pad to 49 = 7 septets
			}
			udl := len(udh)*8/7 + fill + c.count
			if multi {
				udl = 7 + c.count
			}
			t = append(t, byte(udl))
			t = append(t, udh...)
			t = append(t, pack7(c.data, fill)...)
		} else {
			t = append(t, byte(len(udh)+c.count))
			t = append(t, udh...)
			t = append(t, c.data...)
		}
		out = append(out, Submit{PDU: "00" + strings.ToUpper(hex.EncodeToString(t)), TPDULen: len(t)})
	}
	return out, nil
}

func bcd(digits string) []byte {
	var out []byte
	for i := 0; i < len(digits); i += 2 {
		lo := nibble(digits[i])
		hi := byte(0x0F)
		if i+1 < len(digits) {
			hi = nibble(digits[i+1])
		}
		out = append(out, hi<<4|lo)
	}
	return out
}

func nibble(c byte) byte {
	switch c {
	case '*':
		return 0x0A
	case '#':
		return 0x0B
	}
	return c - '0'
}

// pack7 packs septets, starting after fill padding bits.
func pack7(codes []byte, fill int) []byte {
	totalBits := fill + len(codes)*7
	out := make([]byte, (totalBits+7)/8)
	bit := fill
	for _, c := range codes {
		for k := 0; k < 7; k++ {
			if c&(1<<uint(k)) != 0 {
				out[bit/8] |= 1 << uint(bit%8)
			}
			bit++
		}
	}
	return out
}
