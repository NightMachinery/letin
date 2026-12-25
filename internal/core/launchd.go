package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var (
	labelAgent = label("io.github.nightmachinery.letin")
	labelMenu  = label("io.github.nightmachinery.letin.menubar")
)

// label keeps a second setup (LETIN_DIR) from replacing the first one's jobs.
func label(base string) string {
	if d := os.Getenv("LETIN_DIR"); d != "" {
		return fmt.Sprintf("%s.%x", base, sha256.Sum256([]byte(d)))[:len(base)+9]
	}
	return base
}

func plistPath(label string) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "LaunchAgents", label+".plist")
}

func plist(label string, args []string, env map[string]string, logPath string) []byte {
	esc := func(s string) string { var b bytes.Buffer; xml.EscapeText(&b, []byte(s)); return b.String() }
	var a, e strings.Builder
	for _, x := range args {
		fmt.Fprintf(&a, "    <string>%s</string>\n", esc(x))
	}
	for k, v := range env {
		fmt.Fprintf(&e, "    <key>%s</key><string>%s</string>\n", esc(k), esc(v))
	}
	// KeepAlive restarts it after a crash only; it ends by itself when access is off.
	return fmt.Appendf(nil, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>%s</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
  <key>EnvironmentVariables</key>
  <dict>
%s  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardErrorPath</key><string>%s</string>
</dict>
</plist>
`, esc(label), a.String(), e.String(), esc(logPath))
}

func launchctl(args ...string) error {
	out, err := exec.Command("/bin/launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %s", args[0], strings.TrimSpace(string(out)))
	}
	return nil
}

// launchDomain is the desktop session, or the user's background one when nobody
// is logged in at the screen.
func launchDomain() string {
	gui := fmt.Sprintf("gui/%d", os.Getuid())
	if exec.Command("/bin/launchctl", "print", gui).Run() == nil {
		return gui
	}
	return fmt.Sprintf("user/%d", os.Getuid())
}

// jobLoaded asks macOS about a job. An error means that it did not say.
func jobLoaded(label string) (bool, error) {
	out, err := exec.Command("/bin/launchctl", "print", launchDomain()+"/"+label).CombinedOutput()
	if err == nil {
		return true, nil
	}
	var x *exec.ExitError
	if errors.As(err, &x) && (x.ExitCode() == 113 || strings.Contains(string(out), "Could not find service")) {
		return false, nil
	}
	return false, fmt.Errorf("macOS does not say whether %s runs: %v %s", label, err, printable(string(out)))
}

// startJob installs a job and starts it now. It also starts at every login.
func startJob(label string, args []string, d Dirs) error {
	p := plistPath(label)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	env := map[string]string{}
	if v := os.Getenv("LETIN_DIR"); v != "" {
		env["LETIN_DIR"] = v
	}
	want := plist(label, args, env, d.state("error.log"))
	have, _ := os.ReadFile(p)
	loaded, err := jobLoaded(label)
	if err != nil {
		return err
	}
	if !bytes.Equal(want, have) {
		if err := writeFile(p, want); err != nil {
			return err
		}
		if loaded {
			if err := unloadJob(label); err != nil {
				return err
			}
			loaded = false
		}
	}
	dom := launchDomain()
	if !loaded {
		launchctl("enable", dom+"/"+label)
		if err := launchctl("bootstrap", dom, p); err != nil {
			return err
		}
	}
	return launchctl("kickstart", dom+"/"+label) // no effect if already running
}

func unloadJob(label string) error {
	var stopErr error
	for try := range 350 { // macOS gives it 20 seconds to end the open connections
		loaded, err := jobLoaded(label)
		if err != nil {
			return err
		}
		if !loaded {
			return nil
		}
		if try == 0 {
			stopErr = launchctl("bootout", launchDomain()+"/"+label)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("macOS did not stop %s (%v)", label, stopErr)
}

// removeJob deletes the file first: the menu bar program asks for its own
// removal, and stops together with its job.
func removeJob(label string) error {
	if err := os.Remove(plistPath(label)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return unloadJob(label)
}
