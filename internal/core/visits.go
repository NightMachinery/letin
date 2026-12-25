package core

import (
	"bufio"
	"encoding/json"
	"os"
	"sort"
	"sync"
	"time"
)

// quietAfter ends a visit: this long without any connection from that machine.
const quietAfter = 30 * time.Minute

const maxLogBytes = 1 << 20

// Event is one line of the log.
type Event struct {
	Time        time.Time `json:"time"`
	Event       string    `json:"event"` // on, off, visit-start, visit-end, refused
	Machine     string    `json:"machine,omitempty"`
	Start       time.Time `json:"start,omitzero"`
	Until       time.Time `json:"until,omitzero"`
	Connections int       `json:"connections,omitempty"`
	Reason      string    `json:"reason,omitempty"`
}

var logMu sync.Mutex

func appendLog(d Dirs, e Event) {
	logMu.Lock()
	defer logMu.Unlock()
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	e.Time = e.Time.Round(time.Second)
	p := d.state(fileLog)
	if st, err := os.Stat(p); err == nil && st.Size() > maxLogBytes {
		os.Rename(p, p+".old")
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(e)
	f.Write(append(b, '\n'))
}

func ReadLog(d Dirs) []Event {
	var out []Event
	for _, p := range []string{d.state(fileLog) + ".old", d.state(fileLog)} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		s := bufio.NewScanner(f)
		for s.Scan() {
			var e Event
			if json.Unmarshal(s.Bytes(), &e) == nil {
				out = append(out, e)
			}
		}
		f.Close()
	}
	return out
}

// visits groups connections: many agent commands in a row are one visit. Each
// machine has its own.
type visits struct {
	mu    sync.Mutex
	open  map[string]*visit
	start func(machine string, at time.Time)
	end   func(machine string, v visit)
	now   func() time.Time
}

type visit struct {
	Start, Last time.Time
	Live, Total int
}

func newVisits(start func(string, time.Time), end func(string, visit)) *visits {
	return &visits{open: map[string]*visit{}, start: start, end: end, now: func() time.Time { return time.Now().Round(0) }}
}

func (v *visits) connect(machine string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	x := v.open[machine]
	if x != nil && x.Live == 0 && v.now().Sub(x.Last) >= quietAfter {
		v.finish(machine, x)
		x = nil
	}
	if x == nil {
		x = &visit{Start: v.now()}
		v.open[machine] = x
		v.start(machine, x.Start)
	}
	x.Live++
	x.Total++
	x.Last = v.now()
}

func (v *visits) disconnect(machine string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if x := v.open[machine]; x != nil {
		x.Live--
		x.Last = v.now()
	}
}

func (v *visits) finish(machine string, x *visit) {
	delete(v.open, machine)
	v.end(machine, *x)
}

// sweep ends the visits that went quiet; all ends every one.
func (v *visits) sweep(all bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for m, x := range v.open {
		if all || (x.Live == 0 && v.now().Sub(x.Last) >= quietAfter) {
			if x.Live > 0 {
				x.Last = v.now()
			}
			v.finish(m, x)
		}
	}
}

func (v *visits) machines() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []string
	for m, x := range v.open {
		if x.Live > 0 {
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}
