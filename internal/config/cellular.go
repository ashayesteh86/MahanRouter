package config

import (
	"regexp"
	"strings"
)

// Cellular is the built-in 4G/5G modem's data connection (hosted mode on
// a cellular router). Fields left empty keep what the firmware chose: an
// empty APN means the firmware's automatic APN for the SIM, an empty
// network mode means the firmware's mode.
type Cellular struct {
	// DataOff stops the data connection (the radio stays on).
	DataOff bool `yaml:"data_off,omitempty" json:"data_off,omitempty"`
	Roaming bool `yaml:"roaming,omitempty" json:"roaming,omitempty"`
	// NetworkMode: 5g-4g-3g, 5g-4g, 5g-sa, 5g-nsa, 4g, 4g-3g, 3g; empty
	// = leave as is.
	NetworkMode string `yaml:"network_mode,omitempty" json:"network_mode,omitempty"`
	APN         string `yaml:"apn,omitempty" json:"apn,omitempty"`
	Username    string `yaml:"username,omitempty" json:"username,omitempty"`
	Password    string `yaml:"password,omitempty" json:"password,omitempty"`
	// Auth: none (default), pap, chap, pap-chap.
	Auth string `yaml:"auth,omitempty" json:"auth,omitempty"`
	// IPType: ipv4 (default), ipv6, ipv4v6.
	IPType string `yaml:"ip_type,omitempty" json:"ip_type,omitempty"`
	// PIN unlocks the SIM at start when it asks for one. It is tried once
	// per value, so a wrong PIN cannot use up the attempts.
	PIN string `yaml:"pin,omitempty" json:"pin,omitempty"`
}

// CellularModes maps network modes to the firmware's codes (a bit mask:
// 2=3G, 4=4G, 8=5G NSA, 10=5G SA).
var CellularModes = map[string]string{
	"5g-4g-3g": "1E", "5g-4g": "1C", "5g-sa": "10", "5g-nsa": "C",
	"4g": "4", "4g-3g": "6", "3g": "2",
}

var (
	apnRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	pinRe = regexp.MustCompile(`^[0-9]{4,8}$`)
)

func (v *validator) cellular() {
	c := v.c.Cellular
	if c == nil {
		return
	}
	if !Hosted {
		v.add("cellular: only available in hosted mode, on a device with a built-in modem")
		return
	}
	if c.NetworkMode != "" {
		if _, ok := CellularModes[c.NetworkMode]; !ok {
			v.add("cellular.network_mode: %q must be one of 5g-4g-3g, 5g-4g, 5g-sa, 5g-nsa, 4g, 4g-3g, 3g", c.NetworkMode)
		}
	}
	if c.APN != "" && !apnRe.MatchString(c.APN) {
		v.add("cellular.apn: %q is not a valid APN (letters, digits, '.', '-', '_')", c.APN)
	}
	if c.APN == "" && (c.Username != "" || c.Password != "" || c.Auth != "" || c.IPType != "") {
		v.add("cellular: user name, password, auth and ip_type need a manual apn")
	}
	switch c.Auth {
	case "", "none", "pap", "chap", "pap-chap":
	default:
		v.add("cellular.auth: %q must be none, pap, chap or pap-chap", c.Auth)
	}
	switch c.IPType {
	case "", "ipv4", "ipv6", "ipv4v6":
	default:
		v.add("cellular.ip_type: %q must be ipv4, ipv6 or ipv4v6", c.IPType)
	}
	for _, f := range []struct{ name, val string }{{"username", c.Username}, {"password", c.Password}} {
		if len(f.val) > 64 || strings.ContainsAny(f.val, "\n\r\"") {
			v.add("cellular.%s: at most 64 characters, no line breaks or quotes", f.name)
		}
	}
	if c.PIN != "" && !pinRe.MatchString(c.PIN) {
		v.add("cellular.pin: 4-8 digits")
	}
}
