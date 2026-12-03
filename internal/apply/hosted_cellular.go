package apply

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

// Hosted cellular on Tozed/MediaTek firmwares: the vendor's dialer brings
// the data connection up from its config store (mdlcfg) and reads it when
// it starts. The agent writes the keys the panel sets and restarts the
// dialer when one changed. Status comes from AT commands (atcmd).

// mdlcfgCellular is the vendor store's view of a cellular config. Empty
// APN or network mode leave those keys alone.
func mdlcfgCellular(c *config.Cellular) map[string]string {
	m := map[string]string{
		"USR_DATA_ROAMING_SW": boolStr(c.Roaming),
		"USR_NW_AUTO_DIAL":    boolStr(!c.DataOff),
	}
	if code, ok := config.CellularModes[c.NetworkMode]; ok {
		m["USR_NW_MODE_SEL"] = code
	}
	if c.APN != "" {
		auth := map[string]string{"": "0", "none": "0", "pap": "1", "chap": "2", "pap-chap": "3"}[c.Auth]
		pdp := map[string]string{"": "IP", "ipv4": "IP", "ipv6": "IPV6", "ipv4v6": "IPV4V6"}[c.IPType]
		m["USR_APN_SELECT_MODE"] = "1" // manual
		m["USR_APN_NAME"] = c.APN
		m["USR_APN_USERNAME"] = c.Username
		m["USR_APN_PWD"] = c.Password
		m["USR_APN_AUTH_MODE"] = auth
		m["USR_APN_PDP_TYPE"] = pdp
	} else {
		// The firmware picks the APN for the SIM; clear what a manual APN
		// left behind.
		m["USR_APN_SELECT_MODE"] = "0"
		m["USR_APN_USERNAME"] = ""
		m["USR_APN_PWD"] = ""
		m["USR_APN_AUTH_MODE"] = "0"
		m["USR_APN_PDP_TYPE"] = "IP"
	}
	return m
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

var (
	cellMu       sync.Mutex
	cellTriedPIN string // last PIN value sent to the SIM
)

// HostedSyncCellular writes the cellular settings and restarts the dialer
// when they changed. A config without a cellular section leaves the modem
// to the firmware.
func (a *Applier) HostedSyncCellular(c *config.Config) {
	if c.Cellular == nil {
		return
	}
	if _, err := exec.LookPath("mdlcfg"); err != nil {
		if a.Log != nil {
			a.Log.Warn("hosted: cellular is set but this firmware has no mdlcfg")
		}
		return
	}
	cc := *c.Cellular
	changed := mdlcfgSetAll(mdlcfgCellular(&cc))
	log := a.Log
	stateDir := a.StateDir
	go func() {
		cellMu.Lock()
		defer cellMu.Unlock()
		pinDone := cellUnlockPIN(cc.PIN, log)
		stale := cellClearStaleAPN(&cc, stateDir, log)
		if changed || pinDone || stale {
			if log != nil {
				log.Info("hosted: cellular settings changed, restarting the dialer")
			}
			_ = exec.Command("/etc/init.d/dialer", "restart").Run()
		}
		cellStatusCache.Lock()
		cellStatusCache.at = time.Time{} // read fresh next time
		cellStatusCache.Unlock()
	}()
}

// knownAPNs are automatic APN names and the SIM operator (MCC+MNC) they
// belong to, to spot a name left over from another SIM.
var knownAPNs = map[string]string{
	"mtnirancell": "43235", "mcinet": "43211", "rightel": "43220",
	"du": "42403", "etisalat": "42402", "etisalat.ae": "42402",
}

// cellClearStaleAPN empties the stored APN name when it belongs to another
// SIM, in automatic APN mode: the firmware then fills in the right one for
// the SIM in the slot. It remembers the SIM's operator in the state
// directory; for an APN stored before that, it uses knownAPNs.
func cellClearStaleAPN(c *config.Cellular, stateDir string, log interface {
	Info(string, ...any)
	Warn(string, ...any)
}) bool {
	if c.APN != "" || stateDir == "" {
		return false
	}
	if simState(atLines(atcmd("AT+CPIN?"))) != "ready" {
		return false
	}
	sim := simMCCMNC(atcmd("AT+CIMI"))
	if sim == "" {
		return false
	}
	file := filepath.Join(stateDir, "cellular-sim")
	last := ""
	if b, err := os.ReadFile(file); err == nil {
		last = strings.TrimSpace(string(b))
	}
	_ = os.WriteFile(file, []byte(sim+"\n"), 0o600)
	out, _ := exec.Command("mdlcfg", "-g", "USR_APN_NAME").Output()
	stored := strings.TrimSpace(string(out))
	if stored == "" {
		return false
	}
	stale := last != "" && last != sim
	if last == "" {
		if op, ok := knownAPNs[strings.ToLower(stored)]; ok && op != sim {
			stale = true
		}
	}
	if !stale {
		return false
	}
	if exec.Command("mdlcfg", "-a", "USR_APN_NAME=").Run() != nil {
		return false
	}
	_ = exec.Command("mdlcfg", "-c").Run()
	if log != nil {
		log.Info("hosted: APN name was from another SIM; cleared so the firmware picks the one for this SIM", "old", stored, "sim", sim)
	}
	return true
}

// simMCCMNC is the first five digits of the IMSI in an AT+CIMI answer.
func simMCCMNC(out string) string {
	if imsi := atDigits(out, 15); len(imsi) >= 5 {
		return imsi[:5]
	}
	return ""
}

// atDigits returns the first answer line that is all digits (IMSI, IMEI),
// at least min long.
func atDigits(out string, min int) string {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if len(l) >= min && strings.Trim(l, "0123456789") == "" {
			return l
		}
	}
	return ""
}

// cellUnlockPIN sends the PIN when the SIM asks for one, once per value.
func cellUnlockPIN(pin string, log interface {
	Info(string, ...any)
	Warn(string, ...any)
}) bool {
	if pin == "" || pin == cellTriedPIN {
		return false
	}
	st := simState(atLines(atcmd("AT+CPIN?")))
	if st != "pin" {
		return false
	}
	cellTriedPIN = pin
	out := atcmd(`AT+CPIN="` + pin + `"`)
	ok := strings.Contains(out, "\nOK")
	if log != nil {
		if ok {
			log.Info("hosted: SIM unlocked with the PIN")
		} else {
			log.Warn("hosted: SIM refused the PIN; not trying it again until it is changed")
		}
	}
	return ok
}

// atcmd runs one AT command through the firmware's AT daemon.
func atcmd(cmd string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "atcmd", cmd).Output()
	return string(out)
}

// atLines are the "+NAME: value" lines of an answer.
func atLines(out string) []string {
	var l []string
	for _, s := range strings.Split(out, "\n") {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "+") {
			l = append(l, s)
		}
	}
	return l
}

func simState(lines []string) string {
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "+CPIN: READY"):
			return "ready"
		case strings.HasPrefix(l, "+CPIN: SIM PIN"):
			return "pin"
		case strings.HasPrefix(l, "+CPIN: SIM PUK"):
			return "puk"
		case strings.HasPrefix(l, "+CME ERROR: 10"):
			return "absent"
		}
	}
	return "unknown"
}

// CellularState is the live modem state for the panel.
type CellularState struct {
	Available    bool     `json:"available"`
	SIM          string   `json:"sim"` // ready, pin, puk, absent, unknown
	MCCMNC       string   `json:"mcc_mnc,omitempty"`
	Home         string   `json:"home_operator,omitempty"`
	Operator     string   `json:"operator,omitempty"`
	Registration string   `json:"registration"`      // home, roaming, searching, denied, none
	Network      string   `json:"network,omitempty"` // 5G SA, 5G NSA, 4G, 3G, 2G
	RSSI         int      `json:"rssi_dbm,omitempty"`
	RSRP         int      `json:"rsrp_dbm,omitempty"`
	Bars         int      `json:"bars"` // 0-5
	APN          string   `json:"apn,omitempty"`
	Interface    string   `json:"interface,omitempty"`
	Address      string   `json:"address,omitempty"`
	Mode         string   `json:"mode_code,omitempty"`
	Firmware     string   `json:"modem_firmware,omitempty"`
	APNNetwork   string   `json:"apn_network,omitempty"` // as the network reports it
	IMEI         string   `json:"imei,omitempty"`
	IMSI         string   `json:"imsi,omitempty"`
	ICCID        string   `json:"iccid,omitempty"`
	Number       string   `json:"number,omitempty"`
	DNS          []string `json:"dns,omitempty"`
	SINR         int      `json:"sinr_db,omitempty"`
	RSRQ         int      `json:"rsrq_db,omitempty"`
}

var cellStatusCache struct {
	sync.Mutex
	at time.Time
	st CellularState
}

// operatorNames covers the networks the panel is most likely to meet.
var operatorNames = map[string]string{
	"43211": "MCI (Hamrah-e Aval)", "43235": "MTN Irancell", "43220": "RighTel", "43232": "Taliya",
	"42402": "Etisalat (e&)", "42403": "du",
}

var regRe = regexp.MustCompile(`^\+C(?:5G|E)?REG: \d+,(\d+)`)

// CellularStatus reads the modem state (cached for 10 seconds; AT
// commands are slow).
func CellularStatus() CellularState {
	cellStatusCache.Lock()
	defer cellStatusCache.Unlock()
	if time.Since(cellStatusCache.at) < 10*time.Second {
		return cellStatusCache.st
	}
	st := CellularState{Registration: "none"}
	if _, err := exec.LookPath("atcmd"); err != nil {
		cellStatusCache.st, cellStatusCache.at = st, time.Now()
		return st
	}
	st.Available = true
	st.SIM = simState(atLines(atcmd("AT+CPIN?")))
	st.IMEI = atDigits(atcmd("AT+CGSN"), 14)
	st.Firmware = cgmr(atcmd("AT+CGMR"))
	if st.SIM == "ready" {
		st.IMSI = atDigits(atcmd("AT+CIMI"), 6)
		if len(st.IMSI) >= 5 {
			st.MCCMNC = st.IMSI[:5]
			st.Home = operatorNames[st.MCCMNC]
		}
		st.ICCID = iccid(atcmd("AT+ICCID"))
		st.Number = cnum(atcmd("AT+CNUM"))
	}
	// Registration: the best of 5G, 4G and 2G/3G.
	rank := map[string]int{"none": 0, "searching": 1, "denied": 2, "roaming": 3, "home": 4}
	for _, c := range []string{"AT+C5GREG?", "AT+CEREG?", "AT+CREG?"} {
		for _, l := range atLines(atcmd(c)) {
			m := regRe.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			r := map[string]string{"1": "home", "5": "roaming", "2": "searching", "3": "denied"}[m[1]]
			if r == "" {
				r = "none"
			}
			if rank[r] > rank[st.Registration] {
				st.Registration = r
			}
		}
	}
	for _, l := range atLines(atcmd("AT+COPS?")) {
		// +COPS: 0,2,"43235",7
		f := strings.Split(strings.TrimPrefix(l, "+COPS: "), ",")
		if len(f) >= 3 {
			st.Operator = strings.Trim(f[2], `"`)
			if n := operatorNames[st.Operator]; n != "" {
				st.Operator = n
			}
		}
		if len(f) >= 4 {
			st.Network = map[string]string{"0": "2G", "2": "3G", "7": "4G", "13": "5G NSA", "11": "5G SA", "12": "5G SA"}[strings.TrimSpace(f[3])]
		}
	}
	for _, l := range atLines(atcmd("AT+CSQ")) {
		f := strings.Split(strings.TrimPrefix(l, "+CSQ: "), ",")
		if n, err := strconv.Atoi(strings.TrimSpace(f[0])); err == nil && n < 99 {
			st.RSSI = -113 + 2*n
		}
	}
	for _, l := range atLines(atcmd("AT+CESQ")) {
		f := strings.Split(strings.TrimPrefix(l, "+CESQ: "), ",")
		if len(f) >= 6 {
			if n, err := strconv.Atoi(strings.TrimSpace(f[5])); err == nil && n < 255 {
				st.RSRP = n - 141 // 4G RSRP
			}
		}
		if len(f) >= 5 {
			if n, err := strconv.Atoi(strings.TrimSpace(f[4])); err == nil && n < 255 {
				st.RSRQ = n/2 - 20 // 4G RSRQ, 0.5 dB steps from -19.5
			}
		}
		if len(f) >= 9 {
			if n, err := strconv.Atoi(strings.TrimSpace(f[8])); err == nil && n > 0 && n < 255 {
				st.SINR = n/2 - 23 // 5G SS-SINR, 0.5 dB steps from -23
			}
		}
		if st.RSRQ == 0 && len(f) >= 7 {
			if n, err := strconv.Atoi(strings.TrimSpace(f[6])); err == nil && n > 0 && n < 255 {
				st.RSRQ = n/2 - 43 // 5G SS-RSRQ, 0.5 dB steps from -43
			}
		}
		// 5G: ss_rsrp is the 8th field (0-127, dBm = n-157); on 5G NSA the
		// 4G fields can be empty.
		if st.RSRP == 0 && len(f) >= 8 {
			if n, err := strconv.Atoi(strings.TrimSpace(f[7])); err == nil && n > 0 && n < 255 {
				st.RSRP = n - 157
			}
		}
	}
	st.Bars = signalBars(st.RSRP, st.RSSI)
	if ctx := atcmd("AT+CGCONTRDP"); ctx != "" {
		st.APNNetwork = networkAPN(ctx)
		st.DNS = parseCGCONTRDP(ctx)
	}
	if out, err := exec.Command("mdlcfg", "-g", "USR_APN_NAME").Output(); err == nil {
		st.APN = strings.TrimSpace(string(out))
	}
	if out, err := exec.Command("mdlcfg", "-g", "USR_NW_MODE_SEL").Output(); err == nil {
		st.Mode = strings.TrimSpace(string(out))
	}
	st.Interface, st.Address = cellularAddress()
	cellStatusCache.st, cellStatusCache.at = st, time.Now()
	return st
}

func signalBars(rsrp, rssi int) int {
	switch {
	case rsrp != 0:
		for i, t := range []int{-120, -110, -100, -90, -80} {
			if rsrp < t {
				return i
			}
		}
		return 5
	case rssi != 0:
		for i, t := range []int{-105, -95, -85, -75, -65} {
			if rssi < t {
				return i
			}
		}
		return 5
	}
	return 0
}

// cellularAddress is the first cellular data interface with an IPv4
// address.
func cellularAddress() (string, string) {
	m, _ := filepath.Glob("/sys/class/net/ccmni*")
	for _, p := range m {
		n := filepath.Base(p)
		for _, a := range readIPv4Addresses(n) {
			return n, a
		}
	}
	if _, err := os.Stat("/sys/class/net/wwan0"); err == nil {
		for _, a := range readIPv4Addresses("wwan0") {
			return "wwan0", a
		}
	}
	return "", ""
}

var apnSuffix = regexp.MustCompile(`(?i)\.MNC\d+\.MCC\d+\.GPRS$`)

// networkAPN is the APN of the first data context as the network reports
// it, without the ".MNCxxx.MCCyyy.GPRS" operator part.
func networkAPN(out string) string {
	for _, l := range atLines(out) {
		if !strings.HasPrefix(l, "+CGCONTRDP:") {
			continue
		}
		f := strings.SplitN(l, ",", 4)
		if len(f) >= 3 {
			return apnSuffix.ReplaceAllString(strings.Trim(f[2], `"`), "")
		}
	}
	return ""
}

// iccid reads +ICCID: / +CCID: (BCD padding "f" removed).
func iccid(out string) string {
	for _, l := range atLines(out) {
		if _, v, ok := strings.Cut(l, ":"); ok {
			v = strings.TrimRight(strings.Trim(strings.TrimSpace(v), `"`), "fF")
			if len(v) >= 18 && strings.Trim(v, "0123456789") == "" {
				return v
			}
		}
	}
	return ""
}

// cnum reads the SIM's own number (+CNUM: "",+971...,145); often empty.
func cnum(out string) string {
	for _, l := range atLines(out) {
		f := strings.Split(strings.TrimPrefix(l, "+CNUM:"), ",")
		if len(f) >= 2 {
			if n := strings.Trim(strings.TrimSpace(f[1]), `"`); n != "" {
				return n
			}
		}
	}
	return ""
}

// cgmr reads the modem firmware version (+CGMR: x or a bare line).
func cgmr(out string) string {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "+CGMR:") {
			return strings.TrimSpace(strings.TrimPrefix(l, "+CGMR:"))
		}
	}
	return ""
}
