package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Check is one line of `letin doctor`.
type Check struct {
	OK     bool
	Text   string
	Advice string
}

// Doctor tests each step a visit needs, and says what to do about a failure.
func Doctor(d Dirs) []Check {
	var out []Check
	add := func(ok bool, good, bad, advice string) bool {
		if ok {
			out = append(out, Check{OK: true, Text: good})
		} else {
			out = append(out, Check{Text: bad, Advice: advice})
		}
		return ok
	}
	cfg, err := LoadMac(d)
	if !add(err == nil, "letin is set up on this Mac as "+cfg.Name, fmt.Sprint(err), "Run letin setup with an invite.") {
		return out
	}

	home, _ := os.UserHomeDir()
	for _, p := range []string{home, filepath.Join(home, ".config"), d.Config} {
		if st, err := os.Stat(p); err == nil && st.Mode().Perm()&0o022 != 0 {
			add(false, "", "Other accounts can write to "+p+", so the SSH server refuses to use it", "Run: chmod go-w "+shellQuote(p))
		}
	}

	err = selfTest(d, cfg)
	add(err == nil, "The private SSH server lets an allowed key in, and refuses it when its time is up",
		fmt.Sprintf("The private SSH server does not work: %v", err), "Send this whole output to the person who invited you.")

	st := GetStatus(d)
	if st.On {
		add(true, fmt.Sprintf("Access is on, until %s", HumanTime(st.Until)), "", "")
		add(st.Running, "letin is running in the background", "letin is not running in the background although access is on", "Run letin on again.")
	} else {
		out = append(out, Check{OK: true, Text: "Access is off"})
	}

	key, err := loadKey(d.conf(fileTunnelKey))
	if !add(err == nil, "This Mac's key for the relays is there", fmt.Sprint(err), "Ask for a new invite and run letin setup.") {
		return out
	}
	type res struct {
		err  error
		skew time.Duration
	}
	results := make([]res, len(cfg.Relays))
	retryPending(d, cfg)
	var wg sync.WaitGroup
	for i, r := range cfg.Relays {
		wg.Go(func() {
			c, err := dialRelay(r.Address, r.Fingerprint, userMac, ssh.PublicKeys(key))
			if err != nil {
				results[i].err = err
				return
			}
			defer c.Close()
			rep, err := hello(c, time.Time{})
			results[i] = res{err, time.Since(time.Unix(rep.Now, 0))}
		})
	}
	wg.Wait()
	for i, r := range cfg.Relays {
		e := results[i].err
		if e == nil {
			add(true, "Relay "+r.Name+" answers and knows this Mac", "", "")
			if s := results[i].skew.Abs(); s > 2*time.Minute {
				add(false, "", "This Mac's clock is off by "+HumanDuration(s)+", so access would end at the wrong time",
					"In System Settings, General, Date & Time, turn on setting the time automatically.")
			}
			continue
		}
		advice := "Try another network, or a VPN. One working relay is enough."
		if errors.Is(e, errWrongRelay) {
			advice = "Do not use this network for now, and tell the person who invited you."
		} else if strings.Contains(e.Error(), "unable to authenticate") {
			advice = "Ask for a new invite and run letin setup."
		}
		add(false, "", "Relay "+r.Name+": "+explain(e), advice)
	}
	if st.On && st.Running {
		add(st.Relay != "", "Reachable now, through "+st.Relay, "Not reachable right now: "+st.Problem, "Wait a minute and run letin doctor again.")
	}
	return out
}

// selfTest runs the SSH server with a throwaway key: the key must get in, and
// must not once its time is up; a stranger's key must not get in at all.
func selfTest(d Dirs, cfg MacConfig) error {
	hk, err := loadOrCreateKey(d.conf(fileHostKey), "letin "+cfg.Name)
	if err != nil {
		return err
	}
	allowed, settings := d.conf("test_allowed_keys"), d.conf("test_sshd_config")
	defer os.Remove(allowed)
	defer os.Remove(settings)
	if err := writeSSHDConfig(d, settings, allowed); err != nil {
		return err
	}
	if out, err := exec.Command(sshdPath, "-t", "-f", settings).CombinedOutput(); err != nil {
		return errors.New(printable(string(out)))
	}
	var keys [2]ssh.Signer
	for i := range keys {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return err
		}
		if keys[i], err = ssh.NewSignerFromKey(k); err != nil {
			return err
		}
	}
	try := func(k ssh.Signer, until time.Time) error {
		if err := writeFile(allowed, []byte(allowedLine(keys[0].PublicKey(), "test", until))); err != nil {
			return err
		}
		return tryLogin(settings, hk.PublicKey(), k)
	}
	if err := try(keys[0], time.Now().Add(time.Hour)); err != nil {
		return fmt.Errorf("an allowed key does not get in: %w", err)
	}
	if err := try(keys[0], time.Now().Add(-time.Minute)); !errors.Is(err, errDenied) {
		return fmt.Errorf("a key whose time is up is not refused (%v)", err)
	}
	if err := try(keys[1], time.Now().Add(time.Hour)); !errors.Is(err, errDenied) {
		return fmt.Errorf("a stranger's key is not refused (%v)", err)
	}
	return nil
}

func tryLogin(settings string, host ssh.PublicKey, k ssh.Signer) error {
	door := newDoor(settings, nil, newVisits(func(string, time.Time) {}, func(string, visit) {}))
	door.names[ssh.FingerprintSHA256(k.PublicKey())] = "test"
	defer door.shut()
	sock, _, err := door.open()
	if err != nil {
		return err
	}
	defer sock.Close()
	sock.SetDeadline(time.Now().Add(15 * time.Second))
	u, err := user.Current()
	if err != nil {
		return err
	}
	c, chans, reqs, err := ssh.NewClientConn(sock, "self", &ssh.ClientConfig{
		User: u.Username, Auth: []ssh.AuthMethod{ssh.PublicKeys(k)},
		HostKeyAlgorithms: []string{keyAlgo}, HostKeyCallback: ssh.FixedHostKey(host),
	})
	if err != nil {
		if strings.Contains(err.Error(), "unable to authenticate") {
			return errDenied
		}
		return err
	}
	cl := ssh.NewClient(c, chans, reqs)
	defer cl.Close()
	s, err := cl.NewSession()
	if err != nil {
		return err
	}
	return s.Run("true")
}
