package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/BurntSushi/toml"
	"golang.org/x/crypto/ssh"
)

// MacConfig is config.toml on the Mac that lets others in.
type MacConfig struct {
	Name     string         `toml:"name"`
	Notify   NotifyConfig   `toml:"notify"`
	Relays   []RelayConfig  `toml:"relay"`
	Visitors []VisitorEntry `toml:"visitor"`
}

type NotifyConfig struct {
	Visits bool `toml:"visits"` // a notification when a visit starts
	Ending bool `toml:"ending"` // a warning 10 minutes before a visit is cut off
}

type RelayConfig struct {
	Name        string `toml:"name"`
	Address     string `toml:"address"`
	Fingerprint string `toml:"fingerprint"`
}

type VisitorEntry struct {
	Name string `toml:"name"`
	Key  string `toml:"key"`
}

const (
	fileConfig    = "config.toml"
	fileHostKey   = "host_key"
	fileTunnelKey = "tunnel_key"
	fileAllowed   = "allowed_keys"
	fileSSHD      = "sshd_config"
	filePending   = "pending.json"
	fileAccess    = "access.json"
	fileLog       = "log.jsonl"
	fileSock      = "ctl.sock"
)

var ErrNotSetUp = errors.New("letin is not set up on this Mac yet; run: letin setup")

func LoadMac(d Dirs) (MacConfig, error) {
	c := MacConfig{Notify: NotifyConfig{Ending: true}}
	_, err := toml.DecodeFile(d.conf(fileConfig), &c)
	if errors.Is(err, fs.ErrNotExist) {
		return c, ErrNotSetUp
	}
	if err != nil {
		return c, fmt.Errorf("%s: %w", d.conf(fileConfig), err)
	}
	for _, v := range c.Visitors {
		if err := checkName(v.Name); err != nil {
			return c, err
		}
		if _, err := parseKeyLine(v.Key); err != nil {
			return c, fmt.Errorf("key of %s: %w", v.Name, err)
		}
	}
	return c, nil
}

func (c MacConfig) Save(d Dirs) error {
	return saveTOML(d.conf(fileConfig), "# letin on this Mac. Change it with the letin command, or here and then run: letin on\n\n", c)
}

func saveTOML(path, header string, v any) error {
	var b bytes.Buffer
	b.WriteString(header)
	e := toml.NewEncoder(&b)
	e.Indent = ""
	if err := e.Encode(v); err != nil {
		return err
	}
	return writeFile(path, b.Bytes())
}

// Access is the whole on/off state: on until a moment, or off.
type Access struct {
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
}

// On compares wall-clock time, so time spent asleep counts. A clock that now
// shows a time before the start was set back, which must not extend access.
func (a Access) On() bool {
	now := time.Now().Round(0)
	return now.Before(a.Until) && now.After(a.Since.Add(-5*time.Minute))
}

func LoadAccess(d Dirs) Access {
	var a Access
	if readJSON(d.state(fileAccess), &a) != nil {
		return Access{} // unreadable means off
	}
	if a.Until.After(time.Now().Add(MaxAccess+time.Hour)) || spent(d, a) {
		return Access{}
	}
	return a
}

// writeSSHD writes the settings and the list of allowed keys for the private
// SSH server. Each key carries the end time, so the server itself refuses it
// afterwards even if everything else failed.
func writeSSHD(d Dirs, c MacConfig, until time.Time) error {
	if _, err := loadOrCreateKey(d.conf(fileHostKey), "letin "+c.Name); err != nil {
		return err
	}
	var keys strings.Builder
	for _, v := range c.Visitors {
		k, err := parseKeyLine(v.Key)
		if err != nil {
			return err
		}
		keys.WriteString(allowedLine(k, v.Name, until))
	}
	if err := writeFile(d.conf(fileAllowed), []byte(keys.String())); err != nil {
		return err
	}
	return writeSSHDConfig(d, d.conf(fileSSHD), d.conf(fileAllowed))
}

func allowedLine(k ssh.PublicKey, name string, until time.Time) string {
	return fmt.Sprintf("expiry-time=\"%s\" %s %s\n", until.UTC().Format("20060102150405Z"), KeyLine(k), name)
}

func writeSSHDConfig(d Dirs, path, allowed string) error {
	u, err := user.Current()
	if err != nil {
		return err
	}
	return writeFile(path, fmt.Appendf(nil, `# Written by letin; changes here are overwritten.
HostKey "%s"
AuthorizedKeysFile "%s"
AllowUsers %s
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes yes
PermitUserEnvironment no
DisableForwarding yes
MaxAuthTries 3
LoginGraceTime 20
ClientAliveInterval 30
ClientAliveCountMax 4
PidFile none
LogLevel VERBOSE
Subsystem sftp internal-sftp
`, d.conf(fileHostKey), strings.ReplaceAll(allowed, "%", "%%"), u.Username))
}

type sealedDetails struct {
	User    string `json:"user"`
	HostKey string `json:"host_key"`
}

type pendingEnroll struct {
	Code   []byte   `json:"code"`
	Sealed []byte   `json:"sealed"`
	Relays []string `json:"relays"` // fingerprints still to do
}

// Setup stores an invite's settings, makes this Mac's keys and registers with
// every relay it can reach. It succeeds if one relay accepted.
func Setup(d Dirs, inv Invite) (warnings []string, err error) {
	if err := d.Ensure(); err != nil {
		return nil, err
	}
	if inv.Expired() {
		return nil, errors.New("this invite has expired; ask for a new one")
	}
	u, err := user.Current()
	if err != nil {
		return nil, err
	}
	hk, err := loadOrCreateKey(d.conf(fileHostKey), "letin "+inv.Name)
	if err != nil {
		return nil, err
	}
	details, _ := json.Marshal(sealedDetails{User: u.Username, HostKey: KeyLine(hk.PublicKey())})
	sealed, err := seal(inv.Secret, details, inv.Name)
	if err != nil {
		return nil, err
	}
	c := MacConfig{Name: inv.Name, Notify: NotifyConfig{Ending: true}}
	if old, err := LoadMac(d); err == nil {
		c.Notify = old.Notify
	}
	p := pendingEnroll{Code: inv.Code, Sealed: sealed}
	for _, r := range inv.Relays {
		c.Relays = append(c.Relays, RelayConfig(r))
		p.Relays = append(p.Relays, r.Fingerprint)
	}
	for _, v := range inv.Visitors {
		c.Visitors = append(c.Visitors, VisitorEntry(v))
	}
	left, errs := enrollAll(d, c, p)
	if len(left.Relays) == len(c.Relays) {
		return nil, fmt.Errorf("could not register this Mac:\n  %s", strings.Join(errs, "\n  "))
	}
	if err := c.Save(d); err != nil {
		return nil, err
	}
	if err := savePending(d, left); err != nil {
		return nil, err
	}
	return errs, nil
}

func savePending(d Dirs, p pendingEnroll) error {
	if len(p.Relays) == 0 {
		err := os.Remove(d.conf(filePending))
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	return writeJSON(d.conf(filePending), p)
}

// retryPending registers with relays that could not be reached during setup.
func retryPending(d Dirs, c MacConfig) {
	var p pendingEnroll
	if readJSON(d.conf(filePending), &p) != nil || len(p.Relays) == 0 {
		return
	}
	if left, _ := enrollAll(d, c, p); len(left.Relays) != len(p.Relays) {
		savePending(d, left)
	}
}

func enrollAll(d Dirs, c MacConfig, p pendingEnroll) (left pendingEnroll, errs []string) {
	left = pendingEnroll{Code: p.Code, Sealed: p.Sealed}
	tk, err := loadOrCreateKey(d.conf(fileTunnelKey), "letin tunnel")
	if err != nil {
		return p, []string{err.Error()}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, r := range c.Relays {
		if !contains(p.Relays, r.Fingerprint) {
			continue
		}
		wg.Go(func() {
			err := enrollOne(r, p, tk)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				left.Relays = append(left.Relays, r.Fingerprint)
				errs = append(errs, fmt.Sprintf("relay %s: %s", r.Name, explain(err)))
			}
		})
	}
	wg.Wait()
	return left, errs
}

func enrollOne(r RelayConfig, p pendingEnroll, tk ssh.Signer) error {
	c, err := dialRelay(r.Address, r.Fingerprint, userJoin, ssh.Password(relayCode(p.Code, r.Fingerprint)))
	if err != nil {
		if strings.Contains(err.Error(), "unable to authenticate") {
			return errors.New("the relay does not accept this invite; it was withdrawn, replaced or has expired")
		}
		return err
	}
	defer c.Close()
	return call(c, reqEnroll, enrollMsg{TunnelKey: KeyLine(tk.PublicKey()), Sealed: p.Sealed}, nil)
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// explain turns the common network errors into plain words.
func explain(err error) string {
	s := printable(err.Error())
	for _, e := range [][2]string{
		{"operation timed out", "no answer; the network may block it, or the relay is down"},
		{"i/o timeout", "no answer; the network may block it, or the relay is down"},
		{"connection refused", "refused; the relay is not running"},
		{"no such host", "its name could not be looked up; is this Mac online?"},
		{"network is unreachable", "this Mac is offline"},
		{"no route to host", "this Mac is offline, or the network blocks it"},
		{"unable to authenticate", "the relay does not know this machine"},
		{"connection reset", "the connection was cut; the network may block it"},
		{"EOF", "the connection was cut; the network may block it"},
	} {
		if strings.Contains(s, e[0]) {
			return e[1]
		}
	}
	return s
}

// printable keeps text from a relay from controlling the terminal.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "..."
	}
	return s
}

func selfPath() string {
	p, err := os.Executable()
	if err != nil {
		return "letin"
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}
