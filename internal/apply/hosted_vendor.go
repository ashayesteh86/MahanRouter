package apply

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tozed firmwares answer their web page through one CGI program that
// reads a JSON request on stdin. The agent runs it locally (the vendor web
// server stays off) for what only the firmware knows: the radio's cell
// details and USSD. It signs in with the firmware's own user account from
// mdlcfg, like the page does.

// VendorCGI is the firmware's CGI program.
var VendorCGI = "/tzwww/cgi-bin/http.cgi"

var vendor struct {
	sync.Mutex
	session string
	at      time.Time
}

func vendorRaw(req map[string]any) (map[string]any, error) {
	if _, err := os.Stat(VendorCGI); err != nil {
		return nil, errors.New("this firmware has no Tozed CGI")
	}
	body, _ := json.Marshal(req)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, VendorCGI)
	cmd.Dir = "/tzwww/cgi-bin"
	cmd.Env = append(os.Environ(), "REQUEST_METHOD=POST", "CONTENT_TYPE=application/json",
		"CONTENT_LENGTH="+strconv.Itoa(len(body)), "REMOTE_ADDR="+vendorRemoteAddr())
	cmd.Stdin = strings.NewReader(string(body))
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return nil, err
	}
	i := strings.Index(string(out), "{")
	if i < 0 {
		return nil, errors.New("no answer from the firmware")
	}
	var m map[string]any
	if err := json.Unmarshal(out[i:], &m); err != nil {
		return nil, err
	}
	return m, nil
}

// vendorRemoteAddr is the address the CGI is told the request comes
// from. It answers nothing for loopback, so use the LAN bridge's own
// address.
func vendorRemoteAddr() string {
	m, _ := filepath.Glob("/sys/class/net/*/bridge")
	for _, p := range m {
		for _, a := range readIPv4Addresses(filepath.Base(filepath.Dir(p))) {
			if ip, _, err := net.ParseCIDR(a); err == nil {
				return ip.String()
			}
		}
	}
	return "192.168.0.100"
}

func vendorLogin() (string, error) {
	tok, err := vendorRaw(map[string]any{"cmd": 232, "method": "GET", "sessionId": ""})
	if err != nil {
		return "", err
	}
	user, pass := mdlcfgGet("SYS_USER_LOGIN_NAME"), mdlcfgGet("SYS_USER_LOGIN_PWD")
	if user == "" {
		user, pass = "admin", "admin"
	}
	h := sha256.Sum256([]byte(str(tok["token"]) + pass))
	var sid [32]byte
	_, _ = rand.Read(sid[:])
	r, err := vendorRaw(map[string]any{"cmd": 100, "method": "POST", "sessionId": hex.EncodeToString(sid[:]),
		"username": user, "passwd": hex.EncodeToString(h[:]), "isAutoUpgrade": "0", "subcmd": 0})
	if err != nil {
		return "", err
	}
	if s := str(r["sessionId"]); s != "" && str(r["login_fail"]) == "" {
		return s, nil
	}
	return "", errors.New("the firmware refused its own account")
}

// vendorCall sends one request with a session, signing in again when the
// session is older than 10 minutes or refused.
func vendorCall(req map[string]any) (map[string]any, error) {
	vendor.Lock()
	defer vendor.Unlock()
	for try := 0; try < 2; try++ {
		if vendor.session == "" || time.Since(vendor.at) > 10*time.Minute {
			s, err := vendorLogin()
			if err != nil {
				return nil, err
			}
			vendor.session, vendor.at = s, time.Now()
		}
		req["sessionId"] = vendor.session
		r, err := vendorRaw(req)
		if err != nil {
			return nil, err
		}
		if b, ok := r["success"].(bool); ok && !b && strings.Contains(strings.ToLower(str(r["message"])), "session") {
			vendor.session = ""
			continue
		}
		return r, nil
	}
	return nil, errors.New("no session with the firmware")
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func mdlcfgGet(k string) string {
	out, err := exec.Command("mdlcfg", "-g", k).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// ---- cell details ----

// CellInfo is the serving cell as the firmware reports it.
type CellInfo struct {
	Network   string  `json:"network,omitempty"` // 4G, 5G NSA, ...
	Operator  string  `json:"operator,omitempty"`
	PLMN      string  `json:"plmn,omitempty"`
	Band      string  `json:"band,omitempty"`
	Bandwidth string  `json:"bandwidth_mhz,omitempty"`
	EARFCN    string  `json:"earfcn,omitempty"`
	PCI       string  `json:"pci,omitempty"`
	CellID    string  `json:"cell_id,omitempty"`
	ENodeB    string  `json:"enodeb_id,omitempty"`
	TAC       string  `json:"tac,omitempty"`
	RSRP      string  `json:"rsrp,omitempty"`
	RSRQ      string  `json:"rsrq,omitempty"`
	RSSI      string  `json:"rssi,omitempty"`
	SINR      string  `json:"sinr,omitempty"`
	CQI       string  `json:"cqi,omitempty"`
	NR        *NRCell `json:"nr,omitempty"`
	CA        string  `json:"ca,omitempty"` // carrier aggregation summary
}

// NRCell is the 5G leg (5G NSA or SA).
type NRCell struct {
	Band      string `json:"band,omitempty"`
	Bandwidth string `json:"bandwidth_mhz,omitempty"`
	ARFCN     string `json:"arfcn,omitempty"`
	PCI       string `json:"pci,omitempty"`
	CellID    string `json:"cell_id,omitempty"`
	RSRP      string `json:"rsrp,omitempty"`
	RSRQ      string `json:"rsrq,omitempty"`
	SINR      string `json:"sinr,omitempty"`
	CQI       string `json:"cqi,omitempty"`
}

var cellInfoCache struct {
	sync.Mutex
	at time.Time
	ci *CellInfo
}

// CellularCellInfo reads the serving cell (cached for 10 seconds).
func CellularCellInfo() (*CellInfo, error) {
	cellInfoCache.Lock()
	defer cellInfoCache.Unlock()
	if cellInfoCache.ci != nil && time.Since(cellInfoCache.at) < 10*time.Second {
		return cellInfoCache.ci, nil
	}
	r, err := vendorCall(map[string]any{"cmd": 205, "method": "GET"})
	if err != nil {
		return nil, err
	}
	ci := cellInfoFrom(r)
	cellInfoCache.ci, cellInfoCache.at = ci, time.Now()
	return ci, nil
}

func cellInfoFrom(r map[string]any) *CellInfo {
	g := func(k string) string { return strings.TrimSpace(str(r[k])) }
	ci := &CellInfo{
		Network: g("network_type_str"), Operator: g("network_operator"), PLMN: g("PLMN"),
		Band: g("currentband"), Bandwidth: g("bandwidth"), EARFCN: g("FREQ"), PCI: g("PCI"),
		CellID: g("CELL_ID"), ENodeB: g("ENODEBID"), TAC: g("tac_4g"),
		RSRP: g("RSRP"), RSRQ: g("RSRQ"), RSSI: g("RSSI"), SINR: g("SINR"), CQI: g("CQI"),
	}
	if ci.Band != "" && !strings.HasPrefix(strings.ToUpper(ci.Band), "B") {
		ci.Band = "B" + ci.Band
	}
	if g("PCI_5G") != "" || g("RSRP_5G") != "" || g("currentband_5g") != "" {
		nr := &NRCell{Band: g("currentband_5g"), Bandwidth: g("bandwidth_5g"), ARFCN: g("FREQ_5G"), PCI: g("PCI_5G"),
			CellID: g("CELL_ID_5G"), RSRP: g("RSRP_5G"), RSRQ: g("RSRQ_5G"), SINR: g("SINR_5G"), CQI: g("CQI_5G")}
		if nr.Band != "" && !strings.HasPrefix(strings.ToLower(nr.Band), "n") {
			nr.Band = "n" + nr.Band
		}
		ci.NR = nr
	}
	if f := g("ca_freq"); f != "" {
		ci.CA = f
		if p := g("ca_pci"); p != "" {
			ci.CA += " (PCI " + p + ")"
		}
	}
	return ci
}

// ---- USSD ----

// USSDReply is the network's answer to a USSD request.
type USSDReply struct {
	Text      string `json:"text"`
	NeedReply bool   `json:"need_reply"` // a menu waits for an answer
}

var ussdMu sync.Mutex

// USSDSend sends a USSD code (or a menu answer) and waits up to 30
// seconds for the network's reply.
func USSDSend(code string) (*USSDReply, error) {
	code = strings.TrimSpace(code)
	if code == "" || len(code) > 182 || strings.Trim(code, "0123456789*#+") != "" {
		return nil, errors.New("a USSD code has only digits, * and #")
	}
	ussdMu.Lock()
	defer ussdMu.Unlock()
	r, err := vendorCall(map[string]any{"cmd": 350, "method": "POST", "subcmd": "0", "ussd_code": code})
	if err != nil {
		return nil, err
	}
	if m := str(r["message"]); m != "0" {
		return nil, ussdError(m)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Second)
		r, err := vendorCall(map[string]any{"cmd": 350, "method": "GET"})
		if err != nil {
			return nil, err
		}
		m := str(r["message"])
		switch m {
		case "", "0", "507":
			continue // no answer yet
		case "506":
			return nil, ussdError(m)
		}
		return &USSDReply{Text: DecodeUSSD(m), NeedReply: str(r["need_reply"]) == "1"}, nil
	}
	return nil, errors.New("the network did not answer in 30 seconds")
}

// USSDCancel ends an open USSD menu.
func USSDCancel() error {
	ussdMu.Lock()
	defer ussdMu.Unlock()
	r, err := vendorCall(map[string]any{"cmd": 350, "method": "POST", "subcmd": "1"})
	if err != nil {
		return err
	}
	if m := str(r["message"]); m != "0" {
		return ussdError(m)
	}
	return nil
}

func ussdError(code string) error {
	switch code {
	case "506":
		return errors.New("the network refused the USSD request")
	case "507":
		return errors.New("no answer from the network (timeout)")
	}
	return fmt.Errorf("USSD failed (code %s)", code)
}

// DecodeUSSD peels the firmware's hex layers off a USSD answer: UCS-2 hex,
// ASCII hex, nested once or twice, down to readable text.
func DecodeUSSD(s string) string {
	for i := 0; i < 4; i++ {
		t := strings.TrimSpace(s)
		if len(t) < 4 || strings.Trim(strings.ToLower(t), "0123456789abcdef") != "" {
			break
		}
		// The firmware cuts long answers to a fixed size, so the hex can
		// end in the middle of a character: drop the broken tail.
		t = t[:len(t)-len(t)%2]
		b, err := hex.DecodeString(t)
		if err != nil {
			break
		}
		var next string
		if looksUCS2(b[:len(b)-len(b)%2]) {
			b = b[:len(b)-len(b)%2]
			u := make([]rune, 0, len(b)/2)
			for j := 0; j+1 < len(b); j += 2 {
				u = append(u, rune(uint16(b[j])<<8|uint16(b[j+1])))
			}
			next = string(fixSurrogates(u))
		} else {
			next = string(b)
		}
		if next == s {
			break
		}
		s = next
	}
	return s
}

// looksUCS2: UCS-2 of Latin or Arabic-script text has many zero or 0x06
// high bytes.
func looksUCS2(b []byte) bool {
	hi := 0
	for j := 0; j < len(b); j += 2 {
		if b[j] == 0x00 || b[j] == 0x06 || b[j] == 0xFB || b[j] == 0xFE || b[j] == 0x20 {
			hi++
		}
	}
	return hi*2 >= len(b)/2
}

func fixSurrogates(u []rune) []rune {
	out := make([]rune, 0, len(u))
	for i := 0; i < len(u); i++ {
		if u[i] >= 0xD800 && u[i] <= 0xDBFF && i+1 < len(u) && u[i+1] >= 0xDC00 && u[i+1] <= 0xDFFF {
			out = append(out, (u[i]-0xD800)<<10+(u[i+1]-0xDC00)+0x10000)
			i++
			continue
		}
		out = append(out, u[i])
	}
	return out
}
