package apply

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

func TestMtkRadios(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l1profile.dat")
	os.WriteFile(p, []byte("Default\nINDEX0=MT7915\nINDEX0_profile_path=/x/b1.dat\nINDEX0_EEPROM_name=e2p-5g\nINDEX0_main_ifname=rai0\nINDEX0_ext_ifname=rai\nINDEX1=MT7915\nINDEX1_profile_path=/x/b0.dat\nINDEX1_EEPROM_name=e2p-2g\nINDEX1_main_ifname=ra0\nINDEX1_ext_ifname=ra\n"), 0o600)
	rs := mtkRadios(p)
	if len(rs) != 2 || rs[0].Band != "5g" || rs[0].Main != "rai0" || rs[1].Band != "2g" || rs[1].Profile != "/x/b0.dat" || rs[1].Ext != "ra" {
		t.Fatalf("%+v", rs)
	}
}

func TestPatchDat(t *testing.T) {
	in := "Default\nBssidNum=4\nSSID1=Default_2G_SSID_0\nSSID2=Other\nWPAPSK1=123456789\nAuthMode=WPAPSKWPA2PSK;WPAPSKWPA2PSK;WPAPSKWPA2PSK;WPAPSKWPA2PSK\nEncrypType=TKIPAES;TKIPAES;TKIPAES;TKIPAES\nHideSSID=0;1;1;1\nChannel=0\nAutoChannelSelect=1\nPMFMFPC=0\nPMFMFPR=0\n"
	r := config.WiFiRadio{Band: "2g", SSID: "Mahan;", Password: "s3cret;pass", Security: "wpa2-wpa3", Hidden: true, Channel: 6}
	r.SSID = "Mahan"
	whole, first := wifiDatValues(r)
	out, changed := patchDat(in, whole, first)
	if !changed {
		t.Fatal("no change")
	}
	for _, want := range []string{"SSID1=Mahan\n", "SSID2=Other\n", "WPAPSK1=s3cret;pass\n",
		"AuthMode=WPA2PSKWPA3PSK;WPAPSKWPA2PSK;WPAPSKWPA2PSK;WPAPSKWPA2PSK\n", "EncrypType=AES;TKIPAES;TKIPAES;TKIPAES\n",
		"HideSSID=1;1;1;1\n", "Channel=6\n", "AutoChannelSelect=0\n", "PMFMFPC=1\n", "PMFMFPR=0\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if again, changed := patchDat(out, whole, first); changed || again != out {
		t.Error("second patch should change nothing")
	}
	// open network: password left alone, NONE
	whole, first = wifiDatValues(config.WiFiRadio{Band: "2g", SSID: "Guest", Security: "open"})
	out, _ = patchDat(in, whole, first)
	if !strings.Contains(out, "WPAPSK1=123456789\n") || !strings.Contains(out, "AuthMode=OPEN;") || !strings.Contains(out, "EncrypType=NONE;") {
		t.Errorf("open:\n%s", out)
	}
	// a key the file lacks is added
	out, _ = patchDat("Default\nSSID1=a\n", map[string]string{"SSID1": "b"}, map[string]string{"PMFMFPC": "1"})
	if out != "Default\nSSID1=b\nPMFMFPC=1\n" {
		t.Errorf("add: %q", out)
	}
}

func TestMdlcfgWiFi(t *testing.T) {
	m := mdlcfgWiFi(config.WiFiRadio{Band: "5g", SSID: "M5", Password: "12345678", Security: "wpa-wpa2", Hidden: true})
	if m["USR_WLAN5G_SSID_0"] != "M5" || m["USR_WLAN5G_ENCRYPTTION_0"] != "3" || m["USR_WLAN5G_BROADCAST_0"] != "0" || m["USR_WLAN5G_CHANNEL"] != "auto" || m["USR_WLAN5G_SWITCH_0"] != "1" || m["USR_WLAN5G_PASSWORD_0"] != "12345678" {
		t.Fatalf("%v", m)
	}
}
