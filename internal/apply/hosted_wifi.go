package apply

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

// Hosted Wi-Fi on MediaTek radios (mt_wifi driver). The firmware lists
// its radios in l1profile.dat; each has a profile (.dat) the driver reads
// when its interfaces come up, a main interface (ra0, rai0) for the first
// network and extra ones (ra1-ra3...) for more networks. The agent only
// manages the first network of each band: it edits those keys in the
// .dat, reloads the radios when something changed, keeps the extra
// networks down, and keeps the main interface in the LAN bridge. The
// values also go to the vendor's own store (mdlcfg) so the firmware
// writes the same .dat at the next boot.

// L1Profile is the MediaTek radio list (a variable for tests).
var L1Profile = "/etc/wireless/l1profile.dat"

type mtkRadio struct {
	Band    string // config.Band2G / Band5G
	Profile string // .dat path
	Main    string // main interface, e.g. ra0
	Ext     string // extra network prefix, e.g. ra
}

// mtkRadios reads l1profile.dat.
func mtkRadios(path string) []mtkRadio {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	kv := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "="); ok {
			kv[k] = v
		}
	}
	var out []mtkRadio
	for i := 0; i < 8; i++ {
		p := "INDEX" + strconv.Itoa(i)
		if _, ok := kv[p]; !ok {
			continue
		}
		r := mtkRadio{Profile: kv[p+"_profile_path"], Main: kv[p+"_main_ifname"], Ext: kv[p+"_ext_ifname"]}
		if r.Profile == "" || r.Main == "" || strings.Contains(r.Main, ";") {
			continue // DBDC cards with "a;b" names are not handled
		}
		ee := strings.ToLower(kv[p+"_EEPROM_name"])
		switch {
		case strings.Contains(ee, "5g") || strings.HasPrefix(r.Main, "rai"):
			r.Band = config.Band5G
		default:
			r.Band = config.Band2G
		}
		out = append(out, r)
	}
	return out
}

// wifiDatValues are the .dat keys of the first network for one radio.
// Keys in firstToken hold one value per network ("a;b;c;d"); only the
// first is changed.
func wifiDatValues(r config.WiFiRadio) (whole, firstToken map[string]string) {
	whole = map[string]string{"SSID1": r.SSID}
	firstToken = map[string]string{}
	sec := r.WiFiSecurity()
	auth := map[string]string{config.WiFiOpen: "OPEN", config.WiFiWPA2: "WPA2PSK", config.WiFiWPAWPA2: "WPAPSKWPA2PSK",
		config.WiFiWPA3: "WPA3PSK", config.WiFiWPA2WPA3: "WPA2PSKWPA3PSK"}[sec]
	enc := "AES"
	switch sec {
	case config.WiFiOpen:
		enc = "NONE"
	case config.WiFiWPAWPA2:
		enc = "TKIPAES"
	}
	if sec != config.WiFiOpen {
		whole["WPAPSK1"] = r.Password
	}
	firstToken["AuthMode"] = auth
	firstToken["EncrypType"] = enc
	pmfc, pmfr := "0", "0"
	if sec == config.WiFiWPA3 || sec == config.WiFiWPA2WPA3 {
		pmfc = "1"
	}
	if sec == config.WiFiWPA3 {
		pmfr = "1"
	}
	firstToken["PMFMFPC"] = pmfc
	firstToken["PMFMFPR"] = pmfr
	hide := "0"
	if r.Hidden {
		hide = "1"
	}
	firstToken["HideSSID"] = hide
	firstToken["Channel"] = strconv.Itoa(r.Channel)
	if r.Channel == 0 {
		firstToken["AutoChannelSelect"] = "1"
	} else {
		firstToken["AutoChannelSelect"] = "0"
	}
	return whole, firstToken
}

// patchDat sets keys in a .dat file's text. Keys that are not in the file
// are added at the end. It reports whether anything changed.
func patchDat(text string, whole, firstToken map[string]string) (string, bool) {
	lines := strings.Split(text, "\n")
	done := map[string]bool{}
	changed := false
	for i, l := range lines {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		if want, ok := whole[k]; ok {
			done[k] = true
			if v != want {
				lines[i] = k + "=" + want
				changed = true
			}
		} else if want, ok := firstToken[k]; ok {
			done[k] = true
			toks := strings.Split(v, ";")
			if toks[0] != want {
				toks[0] = want
				lines[i] = k + "=" + strings.Join(toks, ";")
				changed = true
			}
		}
	}
	// Missing keys: before a trailing empty line, if any.
	var add []string
	for _, m := range []map[string]string{whole, firstToken} {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sortStrings(keys)
		for _, k := range keys {
			if !done[k] {
				add = append(add, k+"="+m[k])
			}
		}
	}
	if len(add) > 0 {
		changed = true
		if n := len(lines); n > 0 && lines[n-1] == "" {
			lines = append(append(lines[:n-1], add...), "")
		} else {
			lines = append(lines, add...)
		}
	}
	return strings.Join(lines, "\n"), changed
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// mdlcfgWiFi are the vendor store's keys for the first network of a band.
func mdlcfgWiFi(r config.WiFiRadio) map[string]string {
	p := "USR_WLAN2G_"
	if r.Band == config.Band5G {
		p = "USR_WLAN5G_"
	}
	on := "1"
	if r.Disabled {
		on = "0"
	}
	bc := "1"
	if r.Hidden {
		bc = "0"
	}
	ch := "auto"
	if r.Channel != 0 {
		ch = strconv.Itoa(r.Channel)
	}
	// The vendor panel's codes: 0 open, 1 WPA, 2 WPA2, 3 WPA/WPA2,
	// 4 WPA3, 5 WPA2/WPA3.
	code := map[string]string{config.WiFiOpen: "0", config.WiFiWPA2: "2", config.WiFiWPAWPA2: "3",
		config.WiFiWPA3: "4", config.WiFiWPA2WPA3: "5"}[r.WiFiSecurity()]
	m := map[string]string{
		p + "SWITCH":        on,
		p + "SWITCH_0":      on,
		p + "SSID_0":        r.SSID,
		p + "ENCRYPTTION_0": code,
		p + "BROADCAST_0":   bc,
		p + "CHANNEL":       ch,
	}
	if r.WiFiSecurity() != config.WiFiOpen {
		m[p+"PASSWORD_0"] = r.Password
	}
	return m
}

// ---- runtime ----

type wifiState struct {
	bridge string
	radios []config.WiFiRadio
}

var (
	wifiMu   sync.Mutex // one reload / fix-up at a time
	wifiCur  *wifiState // what the watch loop keeps in place; nil = Wi-Fi left to the firmware
	wifiCurM sync.Mutex
)

// HostedSyncWiFi brings the radios in line with the config. A config
// without a wifi section leaves the radios to the firmware. The reload
// of the radios (about 20 seconds, clients drop) runs in the background
// and only when a .dat value changed.
func (a *Applier) HostedSyncWiFi(c *config.Config) {
	if c.WiFi == nil {
		wifiCurM.Lock()
		wifiCur = nil
		wifiCurM.Unlock()
		return
	}
	radios := mtkRadios(L1Profile)
	if len(radios) == 0 {
		if a.Log != nil {
			a.Log.Warn("hosted: wifi is set but this firmware has no MediaTek radio list", "file", L1Profile)
		}
		return
	}
	st := &wifiState{bridge: c.WiFiBridge(), radios: append([]config.WiFiRadio(nil), c.WiFi.Radios...)}
	reload := false
	for _, want := range c.WiFi.Radios {
		for _, r := range radios {
			if r.Band != want.Band {
				continue
			}
			data, err := os.ReadFile(r.Profile)
			if err != nil {
				continue
			}
			whole, first := wifiDatValues(want)
			if out, changed := patchDat(string(data), whole, first); changed {
				tmp := r.Profile + ".mr"
				if os.WriteFile(tmp, []byte(out), 0o644) == nil && os.Rename(tmp, r.Profile) == nil {
					reload = true
					if a.Log != nil {
						a.Log.Info("hosted: wifi settings written", "band", r.Band, "file", r.Profile)
					}
				}
			}
			mdlcfgSetAll(mdlcfgWiFi(want))
		}
	}
	wifiCurM.Lock()
	wifiCur = st
	wifiCurM.Unlock()
	log := a.Log
	go func() {
		wifiMu.Lock()
		defer wifiMu.Unlock()
		if reload {
			if log != nil {
				log.Info("hosted: reloading wifi radios")
			}
			_ = exec.Command("wifi", "reload").Run()
		}
		wifiFixup(st, radios)
	}()
}

// wifiKeep re-applies the bridge and up/down state (watch loop). It skips
// while a reload is running.
func wifiKeep() {
	wifiCurM.Lock()
	st := wifiCur
	wifiCurM.Unlock()
	if st == nil || !wifiMu.TryLock() {
		return
	}
	defer wifiMu.Unlock()
	wifiFixup(st, mtkRadios(L1Profile))
}

// wifiFixup: enabled bands have their main interface up and in the
// bridge; disabled bands have it down; the extra networks are down.
func wifiFixup(st *wifiState, radios []mtkRadio) {
	for _, r := range radios {
		var want *config.WiFiRadio
		for i := range st.radios {
			if st.radios[i].Band == r.Band {
				want = &st.radios[i]
			}
		}
		if want == nil {
			continue // band not managed
		}
		for n := 1; n < 16; n++ {
			x := r.Ext + strconv.Itoa(n)
			if x == r.Main {
				continue
			}
			if !linkExists(x) {
				break
			}
			if linkUp(x) {
				_ = exec.Command("ifconfig", x, "down").Run()
			}
		}
		if want.Disabled {
			if linkMaster(r.Main) != "" {
				_ = exec.Command("brctl", "delif", linkMaster(r.Main), r.Main).Run()
			}
			if linkUp(r.Main) {
				_ = exec.Command("ifconfig", r.Main, "down").Run()
			}
			continue
		}
		if !linkUp(r.Main) {
			_ = exec.Command("ifconfig", r.Main, "up").Run()
		}
		if st.bridge != "" && linkMaster(r.Main) != st.bridge {
			_ = exec.Command("brctl", "addif", st.bridge, r.Main).Run()
		}
	}
}

func linkExists(n string) bool {
	_, err := os.Stat(filepath.Join("/sys/class/net", n))
	return err == nil
}

func linkUp(n string) bool {
	b, err := os.ReadFile(filepath.Join("/sys/class/net", n, "flags"))
	if err != nil {
		return false
	}
	v, _ := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(string(b)), "0x"), 16, 32)
	return v&1 == 1
}

func linkMaster(n string) string {
	t, err := os.Readlink(filepath.Join("/sys/class/net", n, "master"))
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

// mdlcfgSetAll writes changed keys to the vendor store and saves once.
// It reports whether any key changed.
func mdlcfgSetAll(m map[string]string) bool {
	bin, err := exec.LookPath("mdlcfg")
	if err != nil {
		return false
	}
	dirty := false
	for k, v := range m {
		out, _ := exec.Command(bin, "-g", k).Output()
		if strings.TrimRight(string(out), "\n") == v {
			continue
		}
		if exec.Command(bin, "-a", k+"="+v).Run() == nil {
			dirty = true
		}
	}
	if dirty {
		_ = exec.Command(bin, "-c").Run()
	}
	return dirty
}

// WiFiRadioState is what a radio broadcasts now, for the panel.
type WiFiRadioState struct {
	config.WiFiRadio
	Interface string `json:"interface"`
	Up        bool   `json:"up"`
	Bridged   string `json:"bridged,omitempty"`
	Clients   int    `json:"clients"`
}

// WiFiCurrent reads the first network of each radio from its .dat file
// and the interface state. Empty when the firmware has no MediaTek radios.
func WiFiCurrent() []WiFiRadioState {
	var out []WiFiRadioState
	for _, r := range mtkRadios(L1Profile) {
		data, err := os.ReadFile(r.Profile)
		if err != nil {
			continue
		}
		kv := map[string]string{}
		for _, l := range strings.Split(string(data), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				kv[k] = v
			}
		}
		first := func(k string) string { return strings.Split(kv[k], ";")[0] }
		sec := map[string]string{"OPEN": config.WiFiOpen, "WPA2PSK": config.WiFiWPA2, "WPAPSKWPA2PSK": config.WiFiWPAWPA2,
			"WPA3PSK": config.WiFiWPA3, "WPA2PSKWPA3PSK": config.WiFiWPA2WPA3}[first("AuthMode")]
		if sec == "" {
			sec = config.WiFiWPA2
		}
		ch, _ := strconv.Atoi(first("Channel"))
		s := WiFiRadioState{
			WiFiRadio: config.WiFiRadio{Band: r.Band, SSID: kv["SSID1"], Security: sec, Hidden: first("HideSSID") == "1", Channel: ch},
			Interface: r.Main, Up: linkUp(r.Main), Bridged: linkMaster(r.Main),
		}
		if sec != config.WiFiOpen {
			s.Password = kv["WPAPSK1"]
		}
		s.Disabled = !s.Up
		s.Clients = wifiClients(r.Main)
		out = append(out, s)
	}
	return out
}

// wifiClients counts associated stations from the driver's table.
func wifiClients(ifname string) int {
	out, err := exec.Command("iwpriv", ifname, "get_mac_table").Output()
	if err != nil {
		return 0
	}
	n := 0
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) > 0 && strings.Count(f[0], ":") == 5 {
			n++
		}
	}
	return n
}
