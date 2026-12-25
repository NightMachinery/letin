package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Relay joins visitors to Macs. It can run nothing: there is no shell, no file
// access and no way to reach any address. It sees only the encrypted SSH
// traffic between the two ends and holds no key to either.
type Relay struct {
	dir    string
	signer ssh.Signer
	admins []ssh.PublicKey

	mu     sync.Mutex
	st     relayState
	online map[string]*macLink          // where new visits go
	links  map[string]map[*macLink]bool // every connection of a Mac, also older ones with visits
	joins  map[net.Conn]string          // connections that have not logged in yet, and from where
	perKey map[string]int               // connections that have
}

type relayState struct {
	Macs    []relayMac    `json:"macs"`
	Invites []relayInvite `json:"invites"`
}

type relayMac struct {
	Name      string   `json:"name"`
	TunnelKey string   `json:"tunnel_key"`
	Visitors  []string `json:"visitors"`
	Sealed    []byte   `json:"sealed"`
	LastSeen  int64    `json:"last_seen"`
}

type relayInvite struct {
	inviteMsg
	UsedBy string `json:"used_by,omitempty"` // tunnel key; lets the same Mac retry a lost answer
}

type macLink struct {
	conn   ssh.Conn
	until  int64
	visits int
}

const (
	maxWaiting      = 512 // connections that have not logged in yet
	maxWaitingFrom  = 32  // the same, from one address
	maxPerKey       = 128
	maxVisitsPerMac = 64
	maxInvites      = 100
	loginTime       = 10 * time.Second
)

func NewRelay(dir string) (*Relay, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s, err := loadOrCreateKey(filepath.Join(dir, "host_key"), "letin relay")
	if err != nil {
		return nil, err
	}
	r := &Relay{dir: dir, signer: s, online: map[string]*macLink{},
		links: map[string]map[*macLink]bool{}, joins: map[net.Conn]string{}, perKey: map[string]int{}}
	if err := readJSON(filepath.Join(dir, "relay.json"), &r.st); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "admins"))
	if err != nil {
		return nil, fmt.Errorf("the relay needs a file %s with the public keys allowed to manage it: %w", filepath.Join(dir, "admins"), err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l == "" || l[0] == '#' {
			continue
		}
		k, err := parseKeyLine(l)
		if err != nil {
			return nil, fmt.Errorf("admins: %w", err)
		}
		r.admins = append(r.admins, k)
	}
	return r, nil
}

func (r *Relay) Fingerprint() string { return ssh.FingerprintSHA256(r.signer.PublicKey()) }

// change applies f to a copy of the list, stores it, and only then uses it. If
// anything fails, the list stays as it was, in memory and on disk.
func (r *Relay) change(f func(st *relayState) error) error {
	st := relayState{Macs: slices.Clone(r.st.Macs), Invites: slices.Clone(r.st.Invites)}
	if err := f(&st); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(r.dir, "relay.json"), st); err != nil {
		log.Print(err)
		return errors.New("the relay could not store the change; nothing was changed")
	}
	r.st = st
	return nil
}

const notRegistered = "not registered here"

func (r *Relay) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(100 * time.Millisecond) // out of files, most likely
			continue
		}
		r.makeRoom(c)
		go func() {
			defer c.Close()
			r.handle(c)
		}()
	}
}

// origin is the part of an address one person cannot change at will.
func origin(a net.Addr) string {
	h, _, _ := net.SplitHostPort(a.String())
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return h
	}
	if ip = ip.Unmap(); ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// makeRoom registers a connection that has yet to log in. When there are too
// many it drops another one at random, not the new one: idle connections then
// cannot lock out the others, which log in within a moment.
func (r *Relay) makeRoom(c net.Conn) {
	from := origin(c.RemoteAddr())
	r.mu.Lock()
	defer r.mu.Unlock()
	same := 0
	for _, f := range r.joins {
		if f == from {
			same++
		}
	}
	if same >= maxWaitingFrom || len(r.joins) >= maxWaiting {
		for x, f := range r.joins { // Go visits a map in random order
			if same < maxWaitingFrom || f == from {
				delete(r.joins, x)
				x.Close()
				break
			}
		}
	}
	r.joins[c] = from
}

var errDenied = errors.New("denied")

func (r *Relay) serverConfig() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		Config:        clientAlgos,
		MaxAuthTries:  3,
		ServerVersion: versionString,
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			line := KeyLine(k)
			r.mu.Lock()
			defer r.mu.Unlock()
			switch m.User() {
			case userMac:
				for _, h := range r.st.Macs {
					if h.TunnelKey == line {
						return &ssh.Permissions{Extensions: map[string]string{"mac": h.Name, "key": line}}, nil
					}
				}
			case userVisit:
				p := &ssh.Permissions{Extensions: map[string]string{"key": line}}
				if slices.ContainsFunc(r.admins, func(a ssh.PublicKey) bool { return sameKey(a, k) }) {
					p.Extensions["admin"] = "yes"
					return p, nil
				}
				for _, h := range r.st.Macs {
					if slices.Contains(h.Visitors, line) {
						return p, nil
					}
				}
			}
			return nil, errDenied
		},
		PasswordCallback: func(m ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if m.User() != userJoin {
				return nil, errDenied
			}
			h := hashCode(string(pw))
			r.mu.Lock()
			defer r.mu.Unlock()
			for _, i := range r.st.Invites {
				if i.CodeHash == h && time.Now().Unix() <= i.Expires {
					return &ssh.Permissions{Extensions: map[string]string{"invite": h}}, nil
				}
			}
			return nil, errDenied
		},
	}
	cfg.AddHostKey(r.signer)
	return cfg
}

func (r *Relay) handle(nc net.Conn) {
	nc.SetDeadline(time.Now().Add(loginTime))
	c, chans, reqs, err := ssh.NewServerConn(nc, r.serverConfig())
	r.mu.Lock()
	delete(r.joins, nc)
	r.mu.Unlock()
	if err != nil {
		return
	}
	nc.SetDeadline(time.Time{})
	defer c.Close()
	done := make(chan struct{})
	defer close(done)
	go keepAlive(c, done)

	e := c.Permissions.Extensions
	who := e["key"] + e["invite"]
	r.mu.Lock()
	r.perKey[who]++
	full := r.perKey[who] > maxPerKey
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.perKey[who]--; r.perKey[who] <= 0 {
			delete(r.perKey, who)
		}
	}()
	if full {
		return
	}
	switch {
	case e["invite"] != "":
		time.AfterFunc(30*time.Second, func() { c.Close() })
		go refuseChannels(chans)
		for q := range reqs {
			r.answer(q, func() (any, error) {
				if q.Type != reqEnroll {
					return nil, errors.New("only enrolling is possible with a code")
				}
				return nil, r.enroll(e["invite"], q.Payload)
			})
		}
	case e["mac"] != "":
		go refuseChannels(chans)
		r.serveMac(c, e["mac"], e["key"], reqs)
	default:
		go r.serveVisits(c, e["key"], chans)
		for q := range reqs {
			r.answer(q, func() (any, error) { return r.manage(q, e["key"], e["admin"] == "yes") })
		}
	}
}

func refuseChannels(chans <-chan ssh.NewChannel) {
	for ch := range chans {
		ch.Reject(ssh.Prohibited, "not here")
	}
}

func (r *Relay) answer(q *ssh.Request, f func() (any, error)) {
	if q.Type == reqPing {
		q.Reply(true, nil)
		return
	}
	if len(q.Payload) > maxPayload {
		q.Reply(false, plainErr("the request is too large"))
		return
	}
	out, err := f()
	if err != nil {
		q.Reply(false, plainErr("%v", err))
		return
	}
	b, _ := json.Marshal(out)
	q.Reply(true, b)
}

func (r *Relay) enroll(codeHash string, payload []byte) error {
	var m enrollMsg
	if err := json.Unmarshal(payload, &m); err != nil {
		return errors.New("bad request")
	}
	k, err := parseKeyLine(m.TunnelKey)
	if err != nil {
		return err
	}
	key := KeyLine(k)
	r.mu.Lock()
	defer r.mu.Unlock()
	drop := ""
	err = r.change(func(st *relayState) error {
		n := slices.IndexFunc(st.Invites, func(i relayInvite) bool { return i.CodeHash == codeHash })
		if n < 0 {
			return errors.New("this invite was withdrawn")
		}
		inv := &st.Invites[n]
		if inv.UsedBy != "" && inv.UsedBy != key {
			return errors.New("this invite was already used by another machine; ask for a new one")
		}
		if slices.ContainsFunc(st.Macs, func(h relayMac) bool { return h.TunnelKey == key && h.Name != inv.Name }) {
			return errors.New("this machine is already registered under another name")
		}
		if at := slices.IndexFunc(st.Macs, func(h relayMac) bool { return h.Name == inv.Name }); at >= 0 {
			if inv.UsedBy == "" && !inv.Replace {
				return errors.New("a machine with this name is already registered")
			}
			if st.Macs[at].TunnelKey != key {
				drop = inv.Name
			}
			st.Macs = slices.Delete(st.Macs, at, at+1)
		}
		inv.UsedBy = key
		st.Macs = append(st.Macs, relayMac{Name: inv.Name, TunnelKey: key, Visitors: inv.Visitors, Sealed: m.Sealed, LastSeen: time.Now().Unix()})
		return nil
	})
	if err == nil && drop != "" {
		r.dropLocked(drop)
	}
	return err
}

// dropLocked cuts a Mac's connections, and with them every visit in progress.
func (r *Relay) dropLocked(name string) {
	delete(r.online, name)
	for l := range r.links[name] {
		go l.conn.Close()
	}
}

func (r *Relay) serveMac(c ssh.Conn, name, key string, reqs <-chan *ssh.Request) {
	link := &macLink{conn: c}
	for q := range reqs {
		r.answer(q, func() (any, error) {
			if q.Type != reqHello {
				return nil, errors.New("unknown request")
			}
			var m helloMsg
			if err := json.Unmarshal(q.Payload, &m); err != nil {
				return nil, errors.New("bad request")
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			// The registration may have been removed since this login.
			if !slices.ContainsFunc(r.st.Macs, func(h relayMac) bool { return h.Name == name && h.TunnelKey == key }) {
				go c.Close()
				return nil, errors.New("this machine is no longer registered")
			}
			link.until = m.Until
			if m.Until > 0 { // 0 only asks whether the relay knows this Mac
				// An older connection may still carry visits; it ends by itself.
				if r.links[name] == nil {
					r.links[name] = map[*macLink]bool{}
				}
				r.links[name][link] = true
				r.online[name] = link
			}
			return helloReply{Now: time.Now().Unix()}, nil
		})
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.links[name], link)
	if len(r.links[name]) == 0 {
		delete(r.links, name)
	}
	if r.online[name] == link {
		delete(r.online, name)
		r.change(func(st *relayState) error {
			for i := range st.Macs {
				if st.Macs[i].Name == name {
					st.Macs[i].LastSeen = time.Now().Unix()
				}
			}
			return nil
		})
	}
}

func (r *Relay) serveVisits(c ssh.Conn, key string, chans <-chan ssh.NewChannel) {
	for ch := range chans {
		if ch.ChannelType() != chanDial {
			ch.Reject(ssh.UnknownChannelType, "only connections to registered machines are possible")
			continue
		}
		var d struct {
			Host  string
			Port  uint32
			From  string
			FPort uint32
		}
		if err := ssh.Unmarshal(ch.ExtraData(), &d); err != nil {
			ch.Reject(ssh.ConnectionFailed, "bad request")
			continue
		}
		link, err := r.reserve(d.Host, key)
		if err != nil {
			ch.Reject(ssh.ConnectionFailed, err.Error())
			continue
		}
		go func() {
			defer func() { r.mu.Lock(); link.visits--; r.mu.Unlock() }()
			up, upReqs, err := link.conn.OpenChannel(chanVisit, nil)
			if err != nil {
				ch.Reject(ssh.ConnectionFailed, "the machine refused the connection")
				return
			}
			go ssh.DiscardRequests(upReqs)
			down, downReqs, err := ch.Accept()
			if err != nil {
				up.Close()
				return
			}
			go ssh.DiscardRequests(downReqs)
			splice(up, down)
		}()
	}
}

// reserve finds a Mac this key may visit. A Mac the key may not visit gets the
// same answer as one that does not exist.
func (r *Relay) reserve(name, key string) (*macLink, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.ContainsFunc(r.st.Macs, func(h relayMac) bool { return h.Name == name && slices.Contains(h.Visitors, key) }) {
		return nil, errors.New("no such machine")
	}
	l := r.online[name]
	if l == nil {
		return nil, errors.New("not connected")
	}
	if l.visits >= maxVisitsPerMac {
		return nil, errors.New("too many connections")
	}
	l.visits++
	return l, nil
}

func (r *Relay) manage(q *ssh.Request, key string, admin bool) (any, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if q.Type == reqList {
		out := []ListEntry{}
		for _, h := range r.st.Macs {
			if !admin && !slices.Contains(h.Visitors, key) {
				continue
			}
			e := ListEntry{Name: h.Name, LastSeen: h.LastSeen, Sealed: h.Sealed}
			if l := r.online[h.Name]; l != nil {
				e.Online, e.Until = true, l.until
			}
			out = append(out, e)
		}
		for _, i := range r.st.Invites {
			if admin && i.UsedBy == "" && time.Now().Unix() <= i.Expires {
				out = append(out, ListEntry{Name: i.Name, Invite: true, Expires: i.Expires})
			}
		}
		return out, nil
	}
	if !admin {
		return nil, errors.New("this key may not manage the relay")
	}
	switch q.Type {
	case reqInvite:
		var m inviteMsg
		if err := json.Unmarshal(q.Payload, &m); err != nil {
			return nil, errors.New("bad request")
		}
		if err := checkName(m.Name); err != nil {
			return nil, err
		}
		if len(m.CodeHash) != 64 {
			return nil, errors.New("bad request")
		}
		if err := cleanKeys(m.Visitors); err != nil {
			return nil, err
		}
		if !m.Replace && slices.ContainsFunc(r.st.Macs, func(h relayMac) bool { return h.Name == m.Name }) {
			return nil, fmt.Errorf("%s is already registered; use --replace to register it again", m.Name)
		}
		return nil, r.change(func(st *relayState) error {
			// A new invite for a name withdraws the older ones; stale ones go too.
			st.Invites = slices.DeleteFunc(st.Invites, func(i relayInvite) bool {
				return i.Name == m.Name || time.Now().Unix() > i.Expires
			})
			if len(st.Invites) >= maxInvites {
				return errors.New("too many open invites")
			}
			st.Invites = append(st.Invites, relayInvite{inviteMsg: m})
			return nil
		})
	case reqGrant:
		var m grantMsg
		if err := json.Unmarshal(q.Payload, &m); err != nil {
			return nil, errors.New("bad request")
		}
		if err := cleanKeys(m.Visitors); err != nil {
			return nil, err
		}
		return nil, r.change(func(st *relayState) error {
			n := slices.IndexFunc(st.Macs, func(h relayMac) bool { return h.Name == m.Name })
			if n < 0 {
				return errors.New(notRegistered)
			}
			st.Macs[n].Visitors = m.Visitors
			return nil
		})
	case reqRemove:
		var m removeMsg
		if err := json.Unmarshal(q.Payload, &m); err != nil {
			return nil, errors.New("bad request")
		}
		err := r.change(func(st *relayState) error {
			before := len(st.Macs) + len(st.Invites)
			st.Macs = slices.DeleteFunc(st.Macs, func(h relayMac) bool { return h.Name == m.Name })
			st.Invites = slices.DeleteFunc(st.Invites, func(i relayInvite) bool { return i.Name == m.Name })
			if before == len(st.Macs)+len(st.Invites) {
				return errors.New(notRegistered)
			}
			return nil
		})
		if err == nil {
			r.dropLocked(m.Name)
		}
		return nil, err
	}
	return nil, errors.New("unknown request")
}

func cleanKeys(keys []string) error {
	if len(keys) == 0 || len(keys) > 32 {
		return errors.New("expected 1 to 32 keys")
	}
	for i, v := range keys {
		k, err := parseKeyLine(v)
		if err != nil {
			return err
		}
		keys[i] = KeyLine(k)
	}
	return nil
}
