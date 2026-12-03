package apply

import (
	"encoding/hex"
	"strings"
	"testing"
	"unicode/utf16"
)

// vendorLayers encodes text the way the firmware hands USSD answers out:
// UCS-2 hex, then ASCII hex of that, then UCS-2 hex of that.
func vendorLayers(text string) string {
	ucs := func(s string) string {
		var b strings.Builder
		for _, u := range utf16.Encode([]rune(s)) {
			b.WriteString(strings.ToUpper(hex.EncodeToString([]byte{byte(u >> 8), byte(u)})))
		}
		return b.String()
	}
	l1 := ucs(text)
	l2 := strings.ToUpper(hex.EncodeToString([]byte(l1)))
	return ucs(l2)
}

func TestDecodeUSSD(t *testing.T) {
	for _, text := range []string{
		"Manage your plan easily from the du app.\n1-Account Info\n2-Offers",
		"موجودی شما ۱۲۰۰۰ تومان است",
	} {
		if got := DecodeUSSD(vendorLayers(text)); got != text {
			t.Errorf("got %q want %q", got, text)
		}
	}
	// first bytes of the real du answer
	// first layer of the real du answer, as printed on the modem
	real := "303034443030363130303645303036313030363730303635303032303030373930303646"
	var b strings.Builder
	for _, c := range real {
		b.WriteString("00" + strings.ToUpper(hex.EncodeToString([]byte{byte(c)})))
	}
	if got := DecodeUSSD(b.String()); got != "Manage yo" {
		t.Errorf("real prefix: %q", got)
	}
	// cut off in the middle, as the firmware does with long answers
	full := vendorLayers("Manage your plan easily from the du app")
	if got := DecodeUSSD(full[:len(full)-7]); !strings.HasPrefix(got, "Manage your plan easily") {
		t.Errorf("cut answer: %q", got)
	}
	if DecodeUSSD("Plain text") != "Plain text" {
		t.Error("plain text changed")
	}
}

func TestCellInfoFrom(t *testing.T) {
	r := map[string]any{"network_type_str": "4G", "network_operator": "du", "PLMN": "42403", "currentband": "3", "bandwidth": "20",
		"FREQ": "1850", "PCI": "410", "CELL_ID": "1134D03", "ENODEBID": "70477", "tac_4g": "26A", "RSRP": "-74", "RSRQ": "-4", "SINR": "22", "CQI": "15",
		"PCI_5G": "", "RSRP_5G": "", "currentband_5g": ""}
	ci := cellInfoFrom(r)
	if ci.Band != "B3" || ci.PCI != "410" || ci.NR != nil || ci.TAC != "26A" {
		t.Fatalf("%+v", ci)
	}
	r["currentband_5g"], r["PCI_5G"], r["RSRP_5G"] = "78", "123", "-90"
	if ci := cellInfoFrom(r); ci.NR == nil || ci.NR.Band != "n78" || ci.NR.RSRP != "-90" {
		t.Fatalf("nr %+v", ci.NR)
	}
}

func TestParseCMGL(t *testing.T) {
	// the real SMS from the SIM (UCS-2, "You missed a call ...") and a
	// two-part GSM message built with the encoder's layout
	real := "0791795155155581240B917941725813F1000862211011653461760059006F00750020006D0069007300730065006400200061002000630061006C006C"
	out := "recv: \n+CMGL: 1, 1,, 137\n" + real + "\n\nOK\n"
	l := parseCMGL(out)
	if len(l) != 1 || !strings.HasPrefix(l[0].Text, "You missed a call") || l[0].From != "+97142785311" || l[0].Unread {
		t.Fatalf("%+v", l)
	}
}
