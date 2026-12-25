package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const warnBefore = 10 * time.Minute

// tryEarlier is how often a Mac on a later relay tries the earlier ones.
var tryEarlier = time.Minute

// Status is what `letin status` and the menu bar icon show. When access is no
// longer on but the background process still runs, it is closing connections.
type Status struct {
	On          bool       `json:"on"`
	Until       time.Time  `json:"until,omitzero"`
	Running     bool       `json:"running"`         // the background process answers
	Relay       string     `json:"relay,omitempty"` // empty while not reachable
	Problem     string     `json:"problem,omitempty"`
	Connections []ConnInfo `json:"connections"`
}

// agent is the background process. It exists only while access is on.
type agent struct {
	d    Dirs
	door *door
	vis  *visits

	mu       sync.Mutex
	cfg      MacConfig
	access   Access
	budget   budget
	relay    string
	problem  string
	notified time.Time // the end time the owner was already warned about
	links    map[*relayConn]int
	changed  chan struct{} // closed and replaced when access changes
	stop     context.CancelFunc
	reason   string

	refusedAt time.Time // used by watchClock, and at the end
}

// RunAgent serves until access ends. It returns at once when access is off.
func RunAgent(d Dirs) error {
	a := &agent{d: d, links: map[*relayConn]int{}, changed: make(chan struct{})}
	if a.access = LoadAccess(d); !a.access.On() {
		return nil
	}
	var err error
	if a.cfg, err = LoadMac(d); err != nil {
		return err
	}
	if err := writeSSHD(d, a.cfg, a.access.Until); err != nil {
		return err
	}
	a.vis = newVisits(a.visitStart, a.visitEnd)
	a.door = newDoor(d.conf(fileSSHD), a.cfg.Visitors, a.vis)

	l, err := listenControl(d)
	if err != nil {
		return err
	}
	defer l.Close()
	// An `off` that came before the socket existed could not reach us.
	if a.access = LoadAccess(d); !a.access.On() {
		os.Remove(d.conf(fileAllowed))
		return nil
	}

	a.budget = openBudget(d, a.access)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	a.stop = cancel
	go a.serveControl(l)

	var wg sync.WaitGroup
	wg.Go(func() { a.watchClock(ctx) })
	wg.Go(func() { a.tunnel(ctx) })
	<-ctx.Done()
	a.door.shut()
	a.closeLinks()
	wg.Wait()
	a.vis.sweep(true)
	a.logRefused(true)
	a.mu.Lock()
	reason := a.reason
	a.mu.Unlock()
	if reason != "" {
		appendLog(d, Event{Event: "off", Reason: reason})
	}
	return nil
}

func (a *agent) visitStart(m string, at time.Time) {
	appendLog(a.d, Event{Time: at, Event: "visit-start", Machine: m})
	a.mu.Lock()
	on := a.cfg.Notify.Visits
	a.mu.Unlock()
	if on {
		go notify("Someone connected to this Mac", fmt.Sprintf("From %s. To stop it: letin off", m))
	}
}

func (a *agent) visitEnd(m string, v visit) {
	appendLog(a.d, Event{Time: v.Last, Event: "visit-end", Machine: m, Start: v.Start.Round(time.Second), Connections: v.Total})
}

// finish ends the process, and with it all access.
func (a *agent) finish(reason string) {
	a.mu.Lock()
	if a.reason == "" {
		a.reason = reason
	}
	a.mu.Unlock()
	a.stop()
}

// watchClock compares with the wall clock every few seconds instead of setting
// one long timer, because timers stand still while the Mac sleeps.
func (a *agent) watchClock(ctx context.Context) {
	t := time.NewTicker(time.Second)
	saved := time.Now()
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.mu.Lock()
		acc, told, ending := a.access, a.notified, a.cfg.Notify.Ending
		on, left := a.onLocked(), a.budget.left()
		if !on || time.Since(saved) > time.Minute {
			a.budget.save(a.d)
			saved = time.Now()
		}
		a.mu.Unlock()
		if !on {
			a.finish("time was up")
			return
		}
		// The file decides, even if a message about it never arrived.
		if !LoadAccess(a.d).On() {
			a.finish("turned off")
			return
		}
		a.vis.sweep(false)
		a.logRefused(false)
		lead := warnBefore
		if acc.Until.Sub(acc.Since) <= 2*warnBefore {
			lead = time.Minute
		}
		if left = min(left, time.Until(acc.Until.Round(0))); left <= lead {
			msg := fmt.Sprintf("Access to this Mac ends at %s.", acc.Until.Local().Format("15:04"))
			if a.door.warn(msg+" To extend it, its owner can run: letin on 1d") && !told.Equal(acc.Until) {
				a.mu.Lock()
				a.notified = acc.Until
				a.mu.Unlock()
				if ending {
					go notify("The connection to this Mac ends soon", msg+" To extend it: letin on 1d")
				}
			}
		}
	}
}

// logRefused writes how many connections were turned away: one line per ten
// minutes at most, so a flood cannot push the visits out of the log.
func (a *agent) logRefused(last bool) {
	if !last && time.Since(a.refusedAt) < 10*time.Minute {
		return
	}
	if n := a.door.takeRefused(); n > 0 {
		a.refusedAt = time.Now()
		appendLog(a.d, Event{Event: "refused", Connections: n})
	}
}

var errEnding = errors.New("access is just ending")

// reload applies a new end time or changed settings without cutting anyone.
func (a *agent) reload() error {
	a.mu.Lock()
	ending := a.reason != ""
	a.mu.Unlock()
	if ending {
		return errEnding
	}
	acc := LoadAccess(a.d)
	if !acc.On() {
		a.finish("turned off")
		return nil
	}
	cfg, err := LoadMac(a.d)
	if err != nil {
		return err
	}
	if err := writeSSHD(a.d, cfg, acc.Until); err != nil {
		return err
	}
	a.door.setVisitors(cfg.Visitors)
	a.door.resetWarnings()
	a.mu.Lock()
	a.cfg, a.access, a.budget = cfg, acc, openBudget(a.d, acc)
	close(a.changed)
	a.changed = make(chan struct{})
	a.mu.Unlock()
	return nil
}

// onLocked needs both clocks to agree that there is time left.
func (a *agent) onLocked() bool { return a.access.On() && a.budget.left() > 0 }

func (a *agent) status() Status {
	conns := a.door.list()
	a.mu.Lock()
	defer a.mu.Unlock()
	return Status{On: a.onLocked() && a.reason == "", Until: a.access.Until, Running: true, Relay: a.relay, Problem: a.problem, Connections: conns}
}

// --- the connection to a relay ---

// tunnel keeps this Mac connected to one relay: the first in the list that
// answers. While on a later one it keeps trying the earlier ones.
func (a *agent) tunnel(ctx context.Context) {
	key, err := loadKey(a.d.conf(fileTunnelKey))
	if err != nil {
		a.setRelay("", err.Error())
		log.Print(err)
		<-ctx.Done()
		return
	}
	wait := time.Second
	for ctx.Err() == nil {
		a.mu.Lock()
		cfg := a.cfg
		a.mu.Unlock()
		relays := cfg.Relays
		retryPending(a.d, cfg)
		cur, at, err := a.connectBest(ctx, relays, key)
		if cur == nil {
			a.setRelay("", explain(err))
			sleep(ctx, wait)
			wait = min(wait*2, 30*time.Second)
			continue
		}
		wait = time.Second
		began := time.Now()
		for cur != nil {
			a.setRelay(relays[at].Name, "")
			cur, at = a.hold(ctx, relays, key, cur, at)
		}
		a.setRelay("", "reconnecting")
		if time.Since(began) < 10*time.Second {
			sleep(ctx, 5*time.Second) // do not hammer a relay that hangs up at once
		}
	}
}

// hold serves one connection until it fails (returns nil) or an earlier relay
// becomes reachable (returns the new connection).
func (a *agent) hold(ctx context.Context, relays []RelayConfig, key ssh.Signer, cur *relayConn, at int) (*relayConn, int) {
	retry := time.NewTicker(tryEarlier)
	defer retry.Stop()
	for {
		a.mu.Lock()
		changed := a.changed
		a.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, 0
		case <-cur.done:
			return nil, 0
		case <-changed:
			a.mu.Lock()
			until := a.access.Until
			a.mu.Unlock()
			if _, err := hello(cur, until); err != nil {
				cur.Close()
			}
		case <-retry.C:
			a.mu.Lock()
			cfg := a.cfg
			a.mu.Unlock()
			retryPending(a.d, cfg)
			if at == 0 {
				continue
			}
			if better, i, _ := a.connectBest(ctx, relays[:at], key); better != nil {
				go a.drain(cur)
				return better, i
			}
		}
	}
}

// drain lets the visits in progress finish before it hangs up.
func (a *agent) drain(c *relayConn) {
	for {
		a.mu.Lock()
		n, there := a.links[c]
		a.mu.Unlock()
		if n == 0 || !there {
			c.Close()
			return
		}
		select {
		case <-c.done:
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (a *agent) connectBest(ctx context.Context, relays []RelayConfig, key ssh.Signer) (*relayConn, int, error) {
	var last error = errors.New("no relay is configured")
	for i, r := range relays {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		c, err := dialRelay(r.Address, r.Fingerprint, userMac, ssh.PublicKeys(key))
		if err != nil {
			last = err
			continue
		}
		a.mu.Lock()
		until := a.access.Until
		a.links[c] = 0
		a.mu.Unlock()
		go a.receive(c)
		if _, err := hello(c, until); err != nil {
			last = err
			c.Close()
			continue
		}
		if ctx.Err() != nil {
			c.Close()
			return nil, 0, ctx.Err()
		}
		go keepAlive(c, c.done)
		return c, i, nil
	}
	return nil, 0, last
}

func hello(c ssh.Conn, until time.Time) (helloReply, error) {
	var r helloReply
	var u int64
	if !until.IsZero() {
		u = until.Unix()
	}
	err := call(c, reqHello, helloMsg{Until: u}, &r)
	return r, err
}

// receive accepts the visits a relay passes on.
func (a *agent) receive(c *relayConn) {
	defer func() { a.mu.Lock(); delete(a.links, c); a.mu.Unlock() }()
	for ch := range c.chans {
		if ch.ChannelType() != chanVisit {
			ch.Reject(ssh.UnknownChannelType, "not here")
			continue
		}
		a.mu.Lock()
		on := a.onLocked()
		a.mu.Unlock()
		if !on {
			ch.Reject(ssh.ConnectionFailed, "access is off")
			continue
		}
		a.mu.Lock()
		a.links[c]++
		a.mu.Unlock()
		go func() {
			a.visit(ch)
			a.mu.Lock()
			if _, there := a.links[c]; there {
				a.links[c]--
			}
			a.mu.Unlock()
		}()
	}
}

// visit joins one connection to an SSH server of its own.
func (a *agent) visit(ch ssh.NewChannel) {
	sock, ended, err := a.door.open()
	if err != nil {
		ch.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	defer sock.Close()
	s, reqs, err := ch.Accept()
	if err != nil {
		return
	}
	defer s.Close()
	go ssh.DiscardRequests(reqs)
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		if _, err := io.Copy(s, sock); err != nil {
			sock.Close()
		}
		s.CloseWrite()
	}()
	go func() {
		io.Copy(sock, s)
		sock.CloseWrite()
	}()
	// The server's end decides, not the relay: a relay that never closes its
	// side must not use up this Mac's resources.
	<-ended
	select {
	case <-sent:
	case <-time.After(20 * time.Second):
	}
}

func (a *agent) closeLinks() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for c := range a.links {
		c.Close()
	}
}

func (a *agent) setRelay(name, problem string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.relay, a.problem = name, problem
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// --- control socket ---

func listenControl(d Dirs) (net.Listener, error) {
	p := d.state(fileSock)
	if c, err := net.DialTimeout("unix", p, time.Second); err == nil {
		c.Close()
		return nil, errors.New("letin is already running")
	}
	os.Remove(p)
	l, err := net.Listen("unix", p)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(p, 0o600) // the directory is 0700 already
}

func (a *agent) serveControl(l net.Listener) {
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(10 * time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			switch strings.TrimSpace(line) {
			case "status":
				json.NewEncoder(c).Encode(a.status())
			case "reload":
				if err := a.reload(); err != nil {
					fmt.Fprintf(c, "%s\n", err)
					return
				}
				fmt.Fprintln(c, "ok")
			}
		}()
	}
}

// errNotRunning means that surely no background process listens. Any other
// error leaves that open: it may be stuck.
var errNotRunning = errors.New("letin is not running in the background")

func control(d Dirs, cmd string) (string, error) {
	c, err := net.DialTimeout("unix", d.state(fileSock), 2*time.Second)
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
		return "", errNotRunning
	}
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintln(c, cmd)
	return bufio.NewReader(c).ReadString('\n')
}

// GetStatus asks the background process, or reads the stored state without it.
func GetStatus(d Dirs) Status {
	var s Status
	if out, err := control(d, "status"); err == nil && json.Unmarshal([]byte(out), &s) == nil {
		return s
	}
	a := LoadAccess(d)
	return Status{On: a.On(), Until: a.Until, Connections: []ConnInfo{}}
}

// notify shows a macOS notification. The text goes in as arguments, never as code.
func notify(title, text string) {
	if runtime.GOOS != "darwin" {
		return
	}
	exec.Command("/usr/bin/osascript",
		"-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run",
		title, text).Run()
}
