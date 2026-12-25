package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// TurnOn allows access for a while, starting now, or moves the end of a period
// that is already running.
func TurnOn(d Dirs, dur time.Duration) (Status, error) {
	c, err := LoadMac(d)
	if err != nil {
		return Status{}, err
	}
	if len(c.Visitors) == 0 {
		return Status{}, errors.New("no machine is allowed in; see: letin allowed")
	}
	if dur > MaxAccess || dur < minAccess {
		return Status{}, errors.New("choose between 1 minute and 30 days")
	}
	now := time.Now().Round(0)
	a := Access{Since: now, Until: now.Add(dur)}
	if err := d.Ensure(); err != nil {
		return Status{}, err
	}
	if err := writeSSHD(d, c, a.Until); err != nil {
		return Status{}, err
	}
	if err := writeJSON(d.state(fileAccess), a); err != nil {
		return Status{}, err
	}
	appendLog(d, Event{Event: "on", Until: a.Until.Round(time.Second)})
	if out, err := control(d, "reload"); err == nil {
		switch out = strings.TrimSpace(out); out {
		case "ok":
			return GetStatus(d), nil
		case errEnding.Error(): // the old period ends this very moment
			waitStopped(d)
		default:
			return Status{}, errors.New(out)
		}
	} else if !errors.Is(err, errNotRunning) { // stuck
		if err := unloadJob(labelAgent); err != nil {
			return Status{}, err
		}
	}
	for try := 0; ; try++ {
		if err := startJob(labelAgent, []string{selfPath(), "agent"}, d); err != nil {
			return Status{}, fmt.Errorf("could not start letin in the background: %w", err)
		}
		for range 30 {
			if s := GetStatus(d); s.Running {
				return s, nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		if try == 1 {
			return Status{}, fmt.Errorf("letin did not start in the background; see %s", d.state("error.log"))
		}
	}
}

// waitStopped reports whether the background process is surely gone.
func waitStopped(d Dirs) bool {
	for end := time.Now().Add(12 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if _, err := control(d, "status"); errors.Is(err, errNotRunning) {
			return true
		}
	}
	return false
}

// WaitReachable gives the background process a moment to reach a relay.
func WaitReachable(d Dirs, limit time.Duration) Status {
	end := time.Now().Add(limit)
	for {
		s := GetStatus(d)
		if s.Relay != "" || time.Now().After(end) {
			return s
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// TurnOff ends access and every open connection before it returns.
func TurnOff(d Dirs) error {
	was := LoadAccess(d).On()
	err := os.Remove(d.state(fileAccess))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Two locks: the allowed keys go, and the process that uses them stops.
	if err := os.Remove(d.conf(fileAllowed)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := control(d, "reload"); err == nil && waitStopped(d) {
		return nil
	}
	// It is not running, only just starting, or stuck: macOS makes sure.
	if err := unloadJob(labelAgent); err != nil {
		return fmt.Errorf("access may still be on: %w. Restart the Mac to be sure; it stays off after that", err)
	}
	if _, err := control(d, "status"); !errors.Is(err, errNotRunning) {
		return errors.New("access may still be on: letin does not stop. Restart the Mac to be sure; it stays off after that")
	}
	if was {
		appendLog(d, Event{Event: "off", Reason: "turned off"})
	}
	return nil
}

// SetMenuBar shows or hides the menu bar icon.
func SetMenuBar(d Dirs, on bool) error {
	if !on {
		return removeJob(labelMenu)
	}
	p := filepath.Join(filepath.Dir(selfPath()), "letin-menubar")
	if !exists(p) {
		return fmt.Errorf("%s is missing", p)
	}
	if err := d.Ensure(); err != nil {
		return err
	}
	return startJob(labelMenu, []string{p}, d)
}

const rcMark = "# added by letin"

func rcPath() string {
	dir := os.Getenv("ZDOTDIR")
	if dir == "" {
		dir, _ = os.UserHomeDir()
	}
	return filepath.Join(dir, ".zshrc")
}

// Install copies the two programs to ~/.local/bin and puts that on the path.
func Install() (dir string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir = filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	from := filepath.Dir(selfPath())
	if from != dir {
		if err := replacePrograms(programs(), from, dir); err != nil {
			return "", err
		}
	}
	if contains(filepath.SplitList(os.Getenv("PATH")), dir) {
		return dir, nil
	}
	rc, err := os.ReadFile(rcPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if strings.Contains(string(rc), rcMark) {
		return dir, nil
	}
	f, err := os.OpenFile(rcPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return "", err
	}
	defer f.Close()
	nl := ""
	if len(rc) > 0 && rc[len(rc)-1] != '\n' {
		nl = "\n"
	}
	_, err = fmt.Fprintf(f, "%sexport PATH=\"$HOME/.local/bin:$PATH\" %s\n", nl, rcMark)
	return dir, err
}

func programs() []string {
	if runtime.GOOS == "darwin" {
		return []string{"letin", "letin-menubar"}
	}
	return []string{"letin"}
}

// replacePrograms first puts every new file beside the old one, and only then
// swaps them, so a full disk cannot leave half an update. A running copy is not
// disturbed.
func replacePrograms(names []string, from, to string) error {
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(from, n))
		if err == nil {
			err = os.WriteFile(filepath.Join(to, n+".new"), b, 0o755)
		}
		if err != nil {
			for _, x := range names {
				os.Remove(filepath.Join(to, x+".new"))
			}
			return err
		}
	}
	for _, n := range names {
		if err := os.Rename(filepath.Join(to, n+".new"), filepath.Join(to, n)); err != nil {
			return err
		}
	}
	return nil
}

// Uninstall ends access and removes what letin put on this Mac. On a machine that
// also visits others it keeps the program and that part, and reports so.
func Uninstall(d Dirs) (kept bool, err error) {
	if err := TurnOff(d); err != nil {
		return false, err
	}
	for _, l := range []string{labelAgent, labelMenu} {
		if err := removeJob(l); err != nil {
			return false, err
		}
	}
	if b, err := os.ReadFile(rcPath()); err == nil && strings.Contains(string(b), rcMark) {
		var keep []string
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasSuffix(l, rcMark) {
				keep = append(keep, l)
			}
		}
		// Written in place: the file may be a link into a dotfiles folder.
		if err := os.WriteFile(rcPath(), []byte(strings.Join(keep, "\n")), 0o644); err != nil {
			return false, err
		}
	}
	if exists(d.conf(fileVisitor)) { // this machine also visits others; keep that part
		var errs []error
		for _, n := range []string{fileConfig, fileHostKey, fileTunnelKey, fileAllowed, fileSSHD, filePending} {
			errs = append(errs, os.Remove(d.conf(n)))
		}
		for _, n := range []string{fileAccess, fileBudget, fileLog, fileLog + ".old", "error.log"} {
			errs = append(errs, os.Remove(d.state(n)))
		}
		for _, err := range errs {
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return false, err
			}
		}
		return true, nil
	}
	for _, p := range []string{d.Config, d.State} {
		if err := os.RemoveAll(p); err != nil {
			return false, err
		}
	}
	dir := filepath.Dir(selfPath())
	if err := os.Remove(filepath.Join(dir, "letin-menubar")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return false, os.Remove(filepath.Join(dir, "letin"))
}

// AllowVisitor lets one more machine in, on this Mac and while access is on.
// The relays need to know the machine too: the visitor's side does that with
// letin grant.
func AllowVisitor(d Dirs, name, key string) error {
	if err := checkName(name); err != nil {
		return err
	}
	k, err := parseKeyLine(key)
	if err != nil {
		return err
	}
	return editMac(d, func(c *MacConfig) error {
		c.Visitors = append(without(c.Visitors, name), VisitorEntry{name, KeyLine(k)})
		return nil
	})
}

func DisallowVisitor(d Dirs, name string) error {
	return editMac(d, func(c *MacConfig) error {
		n := len(c.Visitors)
		if c.Visitors = without(c.Visitors, name); len(c.Visitors) == n {
			return fmt.Errorf("%s is not allowed in anyway", name)
		}
		return nil
	})
}

func without(vs []VisitorEntry, name string) (out []VisitorEntry) {
	for _, v := range vs {
		if v.Name != name {
			out = append(out, v)
		}
	}
	return
}

func SetNotify(d Dirs, on bool) error {
	return editMac(d, func(c *MacConfig) error { c.Notify.Visits = on; return nil })
}

// editMac changes the settings and tells the background process, if it runs.
func editMac(d Dirs, f func(*MacConfig) error) error {
	c, err := LoadMac(d)
	if err != nil {
		return err
	}
	if err := f(&c); err != nil {
		return err
	}
	if err := c.Save(d); err != nil {
		return err
	}
	if out, err := control(d, "reload"); err == nil && strings.TrimSpace(out) != "ok" {
		return errors.New(strings.TrimSpace(out))
	}
	return nil
}
