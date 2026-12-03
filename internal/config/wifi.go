package config

import (
	"strings"
	"unicode/utf8"
)

// WiFi is the built-in access point: one network per band. Hosted mode
// only, on firmwares whose radios the agent knows how to drive (MediaTek
// with /etc/wireless/l1profile.dat).
type WiFi struct {
	// Bridge is the LAN interface the access points join; empty means
	// the first system interface of the LAN list.
	Bridge string      `yaml:"bridge,omitempty" json:"bridge,omitempty"`
	Radios []WiFiRadio `yaml:"radios" json:"radios"`
}

// WiFiRadio is the main network of one band.
type WiFiRadio struct {
	Band     string `yaml:"band" json:"band"` // "2g" or "5g"
	Disabled bool   `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	SSID     string `yaml:"ssid" json:"ssid"`
	Password string `yaml:"password,omitempty" json:"password,omitempty"`
	// Security: open, wpa2 (default), wpa-wpa2, wpa3, wpa2-wpa3.
	Security string `yaml:"security,omitempty" json:"security,omitempty"`
	Hidden   bool   `yaml:"hidden,omitempty" json:"hidden,omitempty"`
	// Channel 0 = automatic.
	Channel int `yaml:"channel,omitempty" json:"channel,omitempty"`
}

// Wi-Fi bands and security modes.
const (
	Band2G = "2g"
	Band5G = "5g"

	WiFiOpen     = "open"
	WiFiWPA2     = "wpa2"
	WiFiWPAWPA2  = "wpa-wpa2"
	WiFiWPA3     = "wpa3"
	WiFiWPA2WPA3 = "wpa2-wpa3"
)

// WiFiSecurity is the security mode with the default filled in.
func (r WiFiRadio) WiFiSecurity() string {
	if r.Security == "" {
		return WiFiWPA2
	}
	return r.Security
}

// WiFiBridge is the interface the access points are bridged into.
func (c *Config) WiFiBridge() string {
	if c.WiFi != nil && c.WiFi.Bridge != "" {
		return c.WiFi.Bridge
	}
	for _, n := range c.InterfaceLists["LAN"] {
		if ifc := c.Interface(n); ifc != nil && ifc.Type == IfSystem && !strings.HasSuffix(n, "+") {
			return n
		}
	}
	return ""
}

var channels5G = map[int]bool{36: true, 40: true, 44: true, 48: true, 52: true, 56: true, 60: true, 64: true,
	100: true, 104: true, 108: true, 112: true, 116: true, 120: true, 124: true, 128: true, 132: true, 136: true, 140: true, 144: true,
	149: true, 153: true, 157: true, 161: true, 165: true}

func (v *validator) wifi(names map[string]*Interface) {
	w := v.c.WiFi
	if w == nil {
		return
	}
	if !Hosted {
		v.add("wifi: only available in hosted mode, on a device with built-in Wi-Fi")
		return
	}
	if w.Bridge != "" {
		if ifc, ok := names[w.Bridge]; !ok || ifc.Type != IfSystem {
			v.add("wifi.bridge: %q is not a system interface", w.Bridge)
		}
	} else if v.c.WiFiBridge() == "" {
		v.add("wifi: no LAN bridge to put the access points in; set wifi.bridge")
	}
	seen := map[string]bool{}
	for i, r := range w.Radios {
		p := "wifi.radios[" + r.Band + "]"
		if r.Band != Band2G && r.Band != Band5G {
			v.add("wifi.radios[%d]: band must be 2g or 5g", i)
			continue
		}
		if seen[r.Band] {
			v.add("%s: second network on the same band", p)
		}
		seen[r.Band] = true
		if n := len(r.SSID); n == 0 || n > 32 {
			v.add("%s: ssid must be 1-32 bytes", p)
		}
		if strings.ContainsAny(r.SSID, "\n\r;") || !utf8.ValidString(r.SSID) {
			v.add("%s: ssid must not contain line breaks or ';'", p)
		}
		switch r.WiFiSecurity() {
		case WiFiOpen:
			if r.Password != "" {
				v.add("%s: an open network takes no password", p)
			}
		case WiFiWPA2, WiFiWPAWPA2, WiFiWPA3, WiFiWPA2WPA3:
			if n := len(r.Password); n < 8 || n > 63 {
				v.add("%s: password must be 8-63 characters", p)
			}
			if strings.ContainsAny(r.Password, "\n\r") {
				v.add("%s: password must not contain line breaks", p)
			}
		default:
			v.add("%s: security %q must be open, wpa2, wpa-wpa2, wpa3 or wpa2-wpa3", p, r.Security)
		}
		if r.Channel != 0 {
			if r.Band == Band2G && (r.Channel < 1 || r.Channel > 13) {
				v.add("%s: channel must be 0 (auto) or 1-13", p)
			}
			if r.Band == Band5G && !channels5G[r.Channel] {
				v.add("%s: channel %d is not a 5 GHz channel", p, r.Channel)
			}
		}
	}
}
