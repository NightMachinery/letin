package core

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/ssh"
)

const (
	fileVisitor    = "visitor.toml"
	fileVisitorKey = "visitor_key"
	fileInvites    = "invites.json"
	fileKnown      = "known_hosts"
	fileSSHConfig  = "ssh_config"
)

// VisitorConfig is visitor.toml on a machine that visits others.
type VisitorConfig struct {
	Relays   []RelayConfig  `toml:"relay"`   // in order of preference
	Visitors []VisitorEntry `toml:"visitor"` // machines that new invites let in
	Macs     []MacEntry     `toml:"mac"`
}

// MacEntry is a Mac this machine can visit, with the identity it must prove.
type MacEntry struct {
	Name    string `toml:"name"`
	User    string `toml:"user"`
	HostKey string `toml:"host_key"`
}

func LoadVisitor(d Dirs) (VisitorConfig, error) {
	var c VisitorConfig
	_, err := toml.DecodeFile(d.conf(fileVisitor), &c)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	return c, err
}

// Save also rewrites the files that ssh reads.
func (c VisitorConfig) Save(d Dirs) error {
	if err := d.Ensure(); err != nil {
		return err
	}
	if err := saveTOML(d.conf(fileVisitor), "# letin: the machines this one can visit.\n\n", c); err != nil {
		return err
	}
	var known, conf strings.Builder
	conf.WriteString("# Written by letin; changes here are overwritten.\n")
	q := func(p string) string { return `"` + strings.ReplaceAll(p, "%", "%%") + `"` }
	for _, m := range c.Macs {
		fmt.Fprintf(&known, "letin-%s %s\n", m.Name, m.HostKey)
		fmt.Fprintf(&conf, `
Host %s
  User %s
  HostKeyAlias letin-%s
  ProxyCommand %s proxy %s
  IdentityFile %s
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile %s
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  UpdateHostKeys no
  ForwardAgent no
  ForwardX11 no
  ServerAliveInterval 30
  ControlMaster auto
  ControlPath %s
  ControlPersist 10m
`, m.Name, m.User, m.Name, strings.ReplaceAll(shellQuote(selfPath()), "%", "%%"), m.Name,
			q(d.conf(fileVisitorKey)), q(d.conf(fileKnown)), `"`+strings.ReplaceAll(d.state("cm-"), "%", "%%")+`%C"`)
	}
	if err := writeFile(d.conf(fileKnown), []byte(known.String())); err != nil {
		return err
	}
	return writeFile(d.conf(fileSSHConfig), []byte(conf.String()))
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func SSHConfigPath(d Dirs) string { return d.conf(fileSSHConfig) }

// VisitorKey returns this machine's own key, made on first use. Nothing else
// uses it, and it never leaves the machine.
func VisitorKey(d Dirs) (ssh.Signer, error) {
	if err := d.Ensure(); err != nil {
		return nil, err
	}
	return loadOrCreateKey(d.conf(fileVisitorKey), "letin visitor")
}

func (c VisitorConfig) mac(name string) *MacEntry {
	for i := range c.Macs {
		if c.Macs[i].Name == name {
			return &c.Macs[i]
		}
	}
	return nil
}

type openInvite struct {
	Name    string `json:"name"`
	Secret  []byte `json:"secret"`
	Expires int64  `json:"expires"`
}

// eachRelay runs f on every relay at once and collects the errors by relay.
func eachRelay(d Dirs, c VisitorConfig, f func(i int, conn *relayConn) error) (errs []error, err error) {
	if len(c.Relays) == 0 {
		return nil, errors.New("no relay is configured; see: letin relay add")
	}
	key, err := VisitorKey(d)
	if err != nil {
		return nil, err
	}
	errs = make([]error, len(c.Relays))
	var wg sync.WaitGroup
	for i, r := range c.Relays {
		wg.Go(func() {
			conn, err := dialRelay(r.Address, r.Fingerprint, userVisit, ssh.PublicKeys(key))
			if err != nil {
				errs[i] = err
				return
			}
			defer conn.Close()
			errs[i] = f(i, conn)
		})
	}
	wg.Wait()
	return errs, nil
}

// MakeInvite registers a single-use code with every relay and returns the
// string for the new Mac.
func MakeInvite(d Dirs, name string, valid time.Duration, replace bool) (inv Invite, warnings []string, err error) {
	if err := checkName(name); err != nil {
		return inv, nil, err
	}
	c, err := LoadVisitor(d)
	if err != nil {
		return inv, nil, err
	}
	if len(c.Visitors) == 0 {
		return inv, nil, errors.New("no machine is listed to be let in; see: letin visitor add")
	}
	inv = Invite{Name: name, Code: randomBytes(24), Secret: randomBytes(32), Expires: time.Now().Add(valid).Unix()}
	var keys []string
	for _, v := range c.Visitors {
		inv.Visitors = append(inv.Visitors, InviteKey(v))
		keys = append(keys, v.Key)
	}
	// The secret is stored first: an invite nobody can check later is worthless.
	var open []openInvite
	if err := readJSON(d.conf(fileInvites), &open); err != nil {
		return inv, nil, err
	}
	open = slices.DeleteFunc(open, func(o openInvite) bool { return o.Expires < time.Now().Add(-MaxAccess).Unix() })
	mine := func(o openInvite) bool { return string(o.Secret) == string(inv.Secret) }
	open = append(open, openInvite{Name: name, Secret: inv.Secret, Expires: inv.Expires})
	if err := writeJSON(d.conf(fileInvites), open); err != nil {
		return inv, nil, err
	}
	errs, err := eachRelay(d, c, func(i int, conn *relayConn) error {
		return call(conn, reqInvite, inviteMsg{
			Name: name, CodeHash: hashCode(relayCode(inv.Code, c.Relays[i].Fingerprint)),
			Visitors: keys, Expires: inv.Expires, Replace: replace,
		}, nil)
	})
	if err != nil {
		return inv, nil, err
	}
	for i, r := range c.Relays {
		if errs[i] != nil {
			warnings = append(warnings, fmt.Sprintf("relay %s: %s", r.Name, explain(errs[i])))
			continue
		}
		inv.Relays = append(inv.Relays, InviteRelay(r))
	}
	// Once a relay took it, it withdraws the older ones for this name, here as
	// there. Otherwise the older ones stay as they were.
	open = slices.DeleteFunc(open, func(o openInvite) bool {
		return o.Name == name && mine(o) == (len(inv.Relays) == 0)
	})
	if err := writeJSON(d.conf(fileInvites), open); err != nil {
		return inv, nil, err
	}
	if len(inv.Relays) == 0 {
		return inv, nil, errors.New(strings.Join(warnings, "\n"))
	}
	return inv, warnings, nil
}

// MacStatus is one line of `letin list`.
type MacStatus struct {
	Name     string    `json:"name"`
	State    string    `json:"state"` // on, off, invited
	Relays   []string  `json:"relays"`
	Online   string    `json:"online,omitempty"` // the relay it is connected to
	Until    time.Time `json:"until,omitzero"`
	LastSeen time.Time `json:"last_seen,omitzero"`
	Ready    bool      `json:"ready"` // its identity was confirmed here
}

// ListMacs asks every relay, and confirms the identity of newly enrolled Macs.
func ListMacs(d Dirs) (out []MacStatus, warnings []string, err error) {
	c, err := LoadVisitor(d)
	if err != nil {
		return nil, nil, err
	}
	lists := make([][]ListEntry, len(c.Relays))
	errs, err := eachRelay(d, c, func(i int, conn *relayConn) error { return call(conn, reqList, struct{}{}, &lists[i]) })
	if err != nil {
		return nil, nil, err
	}
	var open []openInvite
	if err := readJSON(d.conf(fileInvites), &open); err != nil {
		return nil, nil, err
	}
	byName := map[string]*MacStatus{}
	sealed := map[string][][]byte{}
	silent := false
	for i, r := range c.Relays {
		if errs[i] != nil {
			warnings = append(warnings, fmt.Sprintf("relay %s: %s", r.Name, explain(errs[i])))
			silent = true
		}
		for _, e := range lists[i] {
			if checkName(e.Name) != nil { // the relay is not trusted with our files
				continue
			}
			s := byName[e.Name]
			if s == nil {
				s = &MacStatus{Name: e.Name, State: "off"}
				if e.Invite {
					s.State = "invited"
				}
				byName[e.Name] = s
			}
			s.Relays = append(s.Relays, r.Name)
			if e.Invite {
				if s.Until.IsZero() {
					s.Until = time.Unix(e.Expires, 0)
				}
				continue
			}
			if s.State == "invited" {
				s.State, s.Until = "off", time.Time{}
			}
			if seen := time.Unix(e.LastSeen, 0); e.LastSeen > 0 && seen.After(s.LastSeen) {
				s.LastSeen = seen
			}
			if e.Online && s.Online == "" {
				s.State, s.Online, s.Until = "on", r.Name, time.Unix(e.Until, 0)
			}
			sealed[e.Name] = append(sealed[e.Name], e.Sealed)
		}
	}
	changed := false
	for _, o := range slices.Clone(open) {
		m, err := confirm(o, sealed[o.Name])
		if err != nil {
			warnings = append(warnings, err.Error())
		}
		if m == nil {
			continue
		}
		if silent {
			warnings = append(warnings, o.Name+" is new, and not every relay could be asked whether the invite was used only once")
		}
		c.setMac(*m)
		open = slices.DeleteFunc(open, func(x openInvite) bool { return x.Name == o.Name })
		changed = true
	}
	if changed {
		if err := c.Save(d); err != nil {
			return nil, nil, err
		}
		if err := writeJSON(d.conf(fileInvites), open); err != nil {
			return nil, nil, err
		}
	}
	for _, s := range byName {
		s.Ready = c.mac(s.Name) != nil
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b MacStatus) int { return cmp.Compare(a.Name, b.Name) })
	return out, warnings, nil
}

// confirm opens the sealed details of a new Mac with the invite's secret. Only
// a machine that got the invite can have sealed them. If two machines used it,
// one at each relay, the invite leaked, and neither is accepted.
func confirm(o openInvite, sealed [][]byte) (*MacEntry, error) {
	var found *MacEntry
	for _, x := range sealed {
		b, err := unseal(o.Secret, x, o.Name)
		if err != nil {
			continue
		}
		var s sealedDetails
		if json.Unmarshal(b, &s) != nil || !userRE(s.User) {
			return nil, fmt.Errorf("%s sent unusable details", o.Name)
		}
		k, err := parseKeyLine(s.HostKey)
		if err != nil {
			return nil, fmt.Errorf("%s sent an unusable key", o.Name)
		}
		m := MacEntry{Name: o.Name, User: s.User, HostKey: KeyLine(k)}
		if found != nil && *found != m {
			return nil, fmt.Errorf("two different machines used the invite for %s, so someone else has it; run letin remove %s and make a new one", o.Name, o.Name)
		}
		found = &m
	}
	return found, nil
}

func (c *VisitorConfig) setMac(m MacEntry) {
	if old := c.mac(m.Name); old != nil {
		*old = m
	} else {
		c.Macs = append(c.Macs, m)
	}
}

// userRE accepts account names that are safe in a settings file.
func userRE(s string) bool {
	if s == "" || len(s) > 64 || s[0] == '-' {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return !(r == '.' || r == '_' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	})
}

// Grant tells the relays to pass every machine in visitor.toml on to a Mac. The
// Mac still decides by its own list.
func Grant(d Dirs, name string) (warnings []string, err error) {
	c, err := LoadVisitor(d)
	if err != nil {
		return nil, err
	}
	var keys []string
	for _, v := range c.Visitors {
		keys = append(keys, v.Key)
	}
	errs, err := eachRelay(d, c, func(_ int, conn *relayConn) error { return call(conn, reqGrant, grantMsg{name, keys}, nil) })
	if err != nil {
		return nil, err
	}
	for i, e := range errs {
		if e != nil {
			warnings = append(warnings, fmt.Sprintf("relay %s: %s", c.Relays[i].Name, explain(e)))
		}
	}
	if len(warnings) == len(c.Relays) {
		return warnings, errors.New("no relay was changed")
	}
	return warnings, nil
}

// RemoveMac takes a Mac off the relays and forgets it here.
func RemoveMac(d Dirs, name string) (warnings []string, err error) {
	c, err := LoadVisitor(d)
	if err != nil {
		return nil, err
	}
	errs, err := eachRelay(d, c, func(_ int, conn *relayConn) error { return call(conn, reqRemove, removeMsg{name}, nil) })
	if err != nil {
		return nil, err
	}
	for i, e := range errs {
		if e != nil && e.Error() != notRegistered { // gone already is fine
			warnings = append(warnings, fmt.Sprintf("relay %s: %s", c.Relays[i].Name, explain(e)))
		}
	}
	if len(warnings) > 0 { // keep it in the list, so that it is not forgotten
		return warnings, fmt.Errorf("%s is not removed everywhere; run this again when every relay can be reached", name)
	}
	c.Macs = slices.DeleteFunc(c.Macs, func(m MacEntry) bool { return m.Name == name })
	var open []openInvite
	if err := readJSON(d.conf(fileInvites), &open); err != nil {
		return warnings, err
	}
	open = slices.DeleteFunc(open, func(o openInvite) bool { return o.Name == name })
	if err := writeJSON(d.conf(fileInvites), open); err != nil {
		return warnings, err
	}
	return warnings, c.Save(d)
}

func dialData(name string) []byte {
	return ssh.Marshal(struct {
		Host  string
		Port  uint32
		From  string
		FPort uint32
	}{name, 22, "127.0.0.1", 0})
}

type stdio struct {
	io.Reader
	io.Writer
}

func (stdio) Close() error      { os.Stdin.Close(); return os.Stdout.Close() }
func (stdio) CloseWrite() error { return os.Stdout.Close() }

// Proxy carries one SSH connection to a Mac over standard input and output,
// through the first relay the Mac is connected to.
func Proxy(d Dirs, name string) error {
	c, err := LoadVisitor(d)
	if err != nil {
		return err
	}
	key, err := loadKey(d.conf(fileVisitorKey))
	if err != nil {
		return err
	}
	if len(c.Relays) == 0 {
		return errors.New("no relay is configured; see: letin relay add")
	}
	var why []string
	for _, r := range c.Relays {
		conn, err := dialRelay(r.Address, r.Fingerprint, userVisit, ssh.PublicKeys(key))
		if err != nil {
			why = append(why, r.Name+": "+explain(err))
			continue
		}
		// The Mac may let a crowd wait for up to 23 seconds.
		slow := time.AfterFunc(35*time.Second, func() { conn.Close() })
		ch, reqs, err := conn.OpenChannel(chanDial, dialData(name))
		slow.Stop()
		if err != nil {
			conn.Close()
			var oe *ssh.OpenChannelError
			if errors.As(err, &oe) {
				err = errors.New(oe.Message)
			}
			why = append(why, r.Name+": "+explain(err))
			continue
		}
		go ssh.DiscardRequests(reqs)
		go keepAlive(conn, conn.done)
		splice(ch, stdio{os.Stdin, os.Stdout})
		conn.Close()
		return nil
	}
	return fmt.Errorf("%s cannot be reached; access may be off, or the Mac asleep or offline (%s)", name, strings.Join(why, "; "))
}

// AddRelay and the functions below edit visitor.toml.
func AddRelay(d Dirs, r RelayConfig) error {
	if err := checkName(r.Name); err != nil {
		return err
	}
	if !strings.HasPrefix(r.Fingerprint, "SHA256:") {
		return errors.New("the relay's fingerprint starts with SHA256:")
	}
	c, err := LoadVisitor(d)
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(c.Relays, func(x RelayConfig) bool { return x.Name == r.Name }); i >= 0 {
		c.Relays[i] = r
	} else {
		c.Relays = append(c.Relays, r)
	}
	return c.Save(d)
}

func AddVisitor(d Dirs, name, key string) error {
	if err := checkName(name); err != nil {
		return err
	}
	k, err := parseKeyLine(key)
	if err != nil {
		return err
	}
	c, err := LoadVisitor(d)
	if err != nil {
		return err
	}
	e := VisitorEntry{name, KeyLine(k)}
	if i := slices.IndexFunc(c.Visitors, func(x VisitorEntry) bool { return x.Name == name }); i >= 0 {
		c.Visitors[i] = e
	} else {
		c.Visitors = append(c.Visitors, e)
	}
	return c.Save(d)
}

type exported struct {
	MacEntry
	Relays []RelayConfig
}

// ExportMac and ImportMac carry a confirmed Mac to another of your machines.
func ExportMac(d Dirs, name string) (string, error) {
	c, err := LoadVisitor(d)
	if err != nil {
		return "", err
	}
	m := c.mac(name)
	if m == nil {
		return "", fmt.Errorf("%s is not known here; see: letin list", name)
	}
	b, err := json.Marshal(exported{*m, c.Relays})
	return string(b), err
}

func ImportMac(d Dirs, line string) (string, error) {
	var x exported
	if err := json.Unmarshal([]byte(line), &x); err != nil {
		return "", errors.New("this is not the output of letin export")
	}
	m := x.MacEntry
	if err := checkName(m.Name); err != nil {
		return "", err
	}
	k, err := parseKeyLine(m.HostKey)
	if err != nil {
		return "", err
	}
	if !userRE(m.User) {
		return "", errors.New("unusable account name")
	}
	m.HostKey = KeyLine(k)
	c, err := LoadVisitor(d)
	if err != nil {
		return "", err
	}
	for _, r := range x.Relays { // those it does not know yet
		if checkName(r.Name) == nil && !slices.ContainsFunc(c.Relays, func(o RelayConfig) bool { return o.Name == r.Name }) {
			c.Relays = append(c.Relays, r)
		}
	}
	c.setMac(m)
	return m.Name, c.Save(d)
}

// SSHArgs returns the command line for ssh, after learning a new Mac if needed.
func SSHArgs(d Dirs, args []string) ([]string, error) {
	c, err := LoadVisitor(d)
	if err != nil {
		return nil, err
	}
	known := func() bool { return slices.ContainsFunc(args, func(a string) bool { return c.mac(a) != nil }) }
	if !known() {
		if _, _, err := ListMacs(d); err != nil {
			return nil, err
		}
		if c, err = LoadVisitor(d); err != nil {
			return nil, err
		}
		if !known() {
			return nil, errors.New("none of these is a machine known here; see: letin list")
		}
	}
	return append([]string{"ssh", "-F", filepath.Clean(d.conf(fileSSHConfig))}, args...), nil
}
