package apply

import (
	"testing"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

func TestMdlcfgCellular(t *testing.T) {
	m := mdlcfgCellular(&config.Cellular{})
	if m["USR_APN_SELECT_MODE"] != "0" || m["USR_NW_AUTO_DIAL"] != "1" || m["USR_DATA_ROAMING_SW"] != "0" {
		t.Fatalf("defaults: %v", m)
	}
	if _, ok := m["USR_APN_NAME"]; ok {
		t.Fatal("automatic APN must not write USR_APN_NAME")
	}
	if m["USR_APN_AUTH_MODE"] != "0" || m["USR_APN_USERNAME"] != "" || m["USR_APN_PDP_TYPE"] != "IP" {
		t.Fatalf("automatic APN must clear manual leftovers: %v", m)
	}
	if _, ok := m["USR_NW_MODE_SEL"]; ok {
		t.Fatal("empty mode must not write USR_NW_MODE_SEL")
	}
	m = mdlcfgCellular(&config.Cellular{DataOff: true, Roaming: true, NetworkMode: "4g", APN: "mtnirancell", Auth: "pap-chap", IPType: "ipv4v6", Username: "u"})
	want := map[string]string{"USR_NW_AUTO_DIAL": "0", "USR_DATA_ROAMING_SW": "1", "USR_NW_MODE_SEL": "4", "USR_APN_SELECT_MODE": "1",
		"USR_APN_NAME": "mtnirancell", "USR_APN_AUTH_MODE": "3", "USR_APN_PDP_TYPE": "IPV4V6", "USR_APN_USERNAME": "u", "USR_APN_PWD": ""}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %q, want %q", k, m[k], v)
		}
	}
}

func TestCellularParsers(t *testing.T) {
	out := "recv: \n+CPIN: SIM PIN\n\nOK\n"
	if simState(atLines(out)) != "pin" || simState(atLines("+CPIN: READY")) != "ready" || simState(atLines("+CME ERROR: 10")) != "absent" {
		t.Fatal("simState")
	}
	if m := regRe.FindStringSubmatch("+CEREG: 0,5"); m == nil || m[1] != "5" {
		t.Fatalf("CEREG %v", m)
	}
	if m := regRe.FindStringSubmatch("+C5GREG: 2,1,\"A1\""); m == nil || m[1] != "1" {
		t.Fatalf("C5GREG %v", m)
	}
	if signalBars(-85, 0) != 4 || signalBars(-125, 0) != 0 || signalBars(0, -70) != 4 || signalBars(0, 0) != 0 {
		t.Fatal("bars")
	}
}

func TestModemInfoParsers(t *testing.T) {
	if a := parseCGPADDR("recv: \n+CGPADDR: 0,\"100.120.175.161\",\"\"\n\nOK\n"); len(a) != 1 || a[0] != "100.120.175.161" {
		t.Fatalf("cgpaddr %v", a)
	}
	if a := parseCGPADDR("+CME ERROR: 0\n"); len(a) != 0 {
		t.Fatalf("cgpaddr err %v", a)
	}
	if n := networkAPN("+CGCONTRDP: 0,5,\"du.MNC003.MCC424.GPRS\",\"\",\"\",\"94.200.200.200\",\"91.74.74.74\"\n"); n != "du" {
		t.Fatalf("apn %q", n)
	}
	if n := iccid("recv: \n+ICCID: 8997103124306528715f\n\nOK"); n != "8997103124306528715" {
		t.Fatalf("iccid %q", n)
	}
	if n := cnum("+CNUM: \"\",\"+971501234567\",145\n"); n != "+971501234567" {
		t.Fatalf("cnum %q", n)
	}
	if n := cgmr("recv: \n+CGMR: MOLY.NR15.R3.MD700.MP.V53.5.P98, 2023/12/20 13:43\nOK"); n != "MOLY.NR15.R3.MD700.MP.V53.5.P98, 2023/12/20 13:43" {
		t.Fatalf("cgmr %q", n)
	}
	if s := simMCCMNC("recv: \n424031234567890\n\nOK\n"); s != "42403" {
		t.Fatalf("mccmnc %q", s)
	}
	if atDigits("recv: \n+CME ERROR: 10\n", 6) != "" {
		t.Fatal("digits from an error")
	}
}
