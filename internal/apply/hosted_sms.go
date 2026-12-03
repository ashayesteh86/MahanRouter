package apply

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ashayesteh86/MahanRouter/internal/smspdu"
)

// SMS on the SIM, through AT commands in PDU mode. Long messages are
// joined from their parts; deleting one removes all its parts.

// SMS is one message as the panel shows it.
type SMS struct {
	IDs      []int     `json:"ids"` // SIM storage indexes of all parts
	From     string    `json:"from"`
	Time     time.Time `json:"time"`
	Text     string    `json:"text"`
	Unread   bool      `json:"unread"`
	Complete bool      `json:"complete"` // false while parts are missing
}

// SMSStore is the SIM storage use.
type SMSStore struct {
	Used  int `json:"used"`
	Total int `json:"total"`
}

var smsMu sync.Mutex

// SMSList reads all messages on the SIM, newest first.
func SMSList() ([]SMS, SMSStore, error) {
	smsMu.Lock()
	defer smsMu.Unlock()
	var st SMSStore
	for _, l := range atLines(atcmd("AT+CPMS?")) {
		// +CPMS: "SM", 1, 70, ...
		f := strings.Split(strings.TrimPrefix(l, "+CPMS:"), ",")
		if len(f) >= 3 {
			st.Used, _ = strconv.Atoi(strings.TrimSpace(f[1]))
			st.Total, _ = strconv.Atoi(strings.TrimSpace(f[2]))
		}
	}
	atcmd("AT+CMGF=0")
	out := atcmd("AT+CMGL=4")
	if strings.Contains(out, "timeout") && !strings.Contains(out, "+CMGL") {
		return nil, st, errors.New("the modem did not answer")
	}
	return parseCMGL(out), st, nil
}

type smsPart struct {
	idx    int
	unread bool
	m      *smspdu.Message
}

// parseCMGL reads "+CMGL: idx,stat,,len" lines, each followed by its PDU,
// and joins the parts of long messages.
func parseCMGL(out string) []SMS {
	lines := strings.Split(out, "\n")
	var parts []smsPart
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(l, "+CMGL:") {
			continue
		}
		f := strings.Split(strings.TrimPrefix(l, "+CMGL:"), ",")
		if len(f) < 2 {
			continue
		}
		idx, err := strconv.Atoi(strings.TrimSpace(f[0]))
		if err != nil {
			continue
		}
		stat := strings.TrimSpace(f[1])
		// next non-empty line is the PDU
		pdu := ""
		for j := i + 1; j < len(lines); j++ {
			if t := strings.TrimSpace(lines[j]); t != "" {
				pdu, i = t, j
				break
			}
		}
		m, err := smspdu.Decode(pdu)
		if err != nil {
			continue // sent messages (SUBMIT) and broken PDUs are left out
		}
		parts = append(parts, smsPart{idx: idx, unread: stat == "0", m: m})
	}
	type key struct {
		from       string
		ref, parts int
	}
	groups := map[key][]smsPart{}
	var order []key
	var out2 []SMS
	for _, p := range parts {
		if p.m.Parts <= 1 {
			out2 = append(out2, SMS{IDs: []int{p.idx}, From: p.m.From, Time: p.m.Time, Text: p.m.Text, Unread: p.unread, Complete: true})
			continue
		}
		k := key{p.m.From, p.m.Ref, p.m.Parts}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], p)
	}
	for _, k := range order {
		g := groups[k]
		sort.Slice(g, func(a, b int) bool { return g[a].m.Part < g[b].m.Part })
		var b strings.Builder
		s := SMS{From: k.from, Time: g[0].m.Time}
		seen := map[int]bool{}
		for _, p := range g {
			s.IDs = append(s.IDs, p.idx)
			if !seen[p.m.Part] {
				b.WriteString(p.m.Text)
				seen[p.m.Part] = true
			}
			s.Unread = s.Unread || p.unread
			if p.m.Time.After(s.Time) {
				s.Time = p.m.Time
			}
		}
		s.Text, s.Complete = b.String(), len(seen) == k.parts
		out2 = append(out2, s)
	}
	sort.SliceStable(out2, func(a, b int) bool { return out2[a].Time.After(out2[b].Time) })
	return out2
}

// SMSDelete removes messages by SIM storage index.
func SMSDelete(ids []int) error {
	smsMu.Lock()
	defer smsMu.Unlock()
	var errs []string
	for _, id := range ids {
		if id < 0 || id > 1000 {
			continue
		}
		if out := atcmd("AT+CMGD=" + strconv.Itoa(id)); !strings.Contains(out, "OK") {
			errs = append(errs, strconv.Itoa(id))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("could not delete message %s", strings.Join(errs, ", "))
	}
	return nil
}

// SMSSend sends a text to a number (long and Persian texts included) and
// returns the number of parts sent.
func SMSSend(number, text string) (int, error) {
	var ref [1]byte
	_, _ = rand.Read(ref[:])
	parts, err := smspdu.Encode(number, text, ref[0])
	if err != nil {
		return 0, err
	}
	if len(parts) > 6 {
		return 0, errors.New("message too long (more than 6 parts)")
	}
	smsMu.Lock()
	defer smsMu.Unlock()
	atcmd("AT+CMGF=0")
	for i, p := range parts {
		out := atcmd(fmt.Sprintf(`AT+CMGS=%d,"%s"`, p.TPDULen, p.PDU))
		if !strings.Contains(out, "+CMGS") && !strings.Contains(out, "OK") {
			return i, fmt.Errorf("part %d of %d was not sent: %s", i+1, len(parts), strings.TrimSpace(strings.ReplaceAll(out, "recv:", "")))
		}
	}
	return len(parts), nil
}
