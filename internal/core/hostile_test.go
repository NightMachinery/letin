//go:build darwin

package core

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Tests for a hostile relay, a hostile stranger, and access that must end
// whatever else goes wrong.

// goodbye is a login attempt that ends at once with a message of our choice.
func goodbye(text string) []byte {
	msg := ssh.Marshal(struct {
		R    uint32 `sshtype:"1"`
		M, L string
	}{11, text, ""})
	pad := 8 - (5+len(msg))%8
	if pad < 4 {
		pad += 8
	}
	n := 1 + len(msg) + pad
	p := append([]byte("SSH-2.0-x\r\n"), byte(n>>24), byte(n>>16), byte(n>>8), byte(n), byte(pad))
	return append(append(p, msg...), make([]byte, pad)...)
}

func (w *world) knocker(t *testing.T) (knock func(text string)) {
	t.Helper()
	k, _ := VisitorKey(w.me)
	c, err := dialRelay(w.relays[0].addr, w.relays[0].r.Fingerprint(), userVisit, ssh.PublicKeys(k))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return func(text string) {
		ch, reqs, err := c.OpenChannel(chanDial, dialData("her-mac"))
		if err != nil {
			t.Error(err)
			return
		}
		go ssh.DiscardRequests(reqs)
		ch.Write(goodbye(text)) // and never closes its side
		b := make([]byte, 4096)
		for {
			if _, err := ch.Read(b); err != nil {
				return
			}
		}
	}
}

func openFiles() int { e, _ := os.ReadDir("/dev/fd"); return len(e) }

func TestKnocksCannotForgeVisitsOrUseUpFiles(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.allow(t, time.Hour)
	k, _ := VisitorKey(w.me)
	knock := w.knocker(t)
	knock("warm up")
	time.Sleep(time.Second)
	before := openFiles()
	var wg sync.WaitGroup
	for range 25 {
		wg.Go(func() {
			knock("bye\nAccepted publickey for a from b port 1 ssh2: ECDSA " + ssh.FingerprintSHA256(k.PublicKey()) + "\r\n")
		})
	}
	wg.Wait()
	for end := time.Now().Add(8 * time.Second); openFiles() > before+4 && time.Now().Before(end); {
		time.Sleep(100 * time.Millisecond)
	}
	if n := openFiles(); n > before+4 {
		t.Errorf("open files went from %d to %d", before, n)
	}
	if events(w.mac, "visit-start") != 0 {
		t.Error("a visit was forged")
	}
	if n := events(w.mac, "refused"); n > 1 {
		t.Errorf("%d lines about refused connections; want them counted in one", n)
	}
}

func TestOffWhileStarting(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	for i := range 30 {
		now := time.Now()
		writeJSON(w.mac.state(fileAccess), Access{now, now.Add(time.Hour)})
		done := make(chan error, 1)
		go func() { done <- RunAgent(w.mac) }()
		time.Sleep(time.Duration(i) * 600 * time.Microsecond)
		os.Remove(w.mac.state(fileAccess))
		os.Remove(w.mac.conf(fileAllowed))
		control(w.mac, "reload")
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			t.Fatalf("still on after off, %d", i)
		}
	}
}

// Even if no message arrives, removing the file is enough.
func TestOffWithoutMessage(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	ended := w.allow(t, time.Hour)
	os.Remove(w.mac.state(fileAccess))
	select {
	case <-ended:
	case <-time.After(6 * time.Second):
		t.Error("still on")
	}
}

func TestPausedTerminalsDoNotStopTheClock(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.learn(t)
	ended := w.allow(t, 16*time.Second)
	for range 6 {
		c := w.ssh("-tt", "her-mac", "yes")
		pr, pw, _ := os.Pipe() // the visitor's window is paused: nobody reads
		t.Cleanup(func() { pr.Close() })
		c.Stdout = pw
		c.StdinPipe()
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		pw.Close()
		t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	}
	began := time.Now()
	select {
	case <-ended:
		if el := time.Since(began); el > 24*time.Second {
			t.Errorf("ended after %s", el)
		}
	case <-time.After(30 * time.Second):
		t.Error("still running long after the end")
	}
}

func TestManyAtOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.learn(t)
	w.allow(t, time.Hour)
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() {
			if out, err := w.ssh("her-mac", "true").CombinedOutput(); err != nil {
				t.Errorf("%v %s", err, out)
			}
		})
	}
	wg.Wait()
}

func TestSilentCrowdDoesNotLockOthersOut(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for range 200 {
		c, err := net.Dial("tcp", w.relays[0].addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	for range 5 {
		if _, warn, err := ListMacs(w.me); err != nil || len(warn) > 0 {
			t.Error(warn, err)
		}
	}
	w.relays[0].r.mu.Lock()
	defer w.relays[0].r.mu.Unlock()
	if n := len(w.relays[0].r.joins); n > maxWaitingFrom {
		t.Errorf("%d connections wait from one address", n)
	}
}

func TestReplacedKeyIsCutOff(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.learn(t)
	w.allow(t, time.Hour)
	c := w.ssh("her-mac", "sleep 300")
	c.Start()
	for i := 0; len(GetStatus(w.mac).Connections) != 1; i++ {
		if i > 100 {
			t.Fatal("not connected")
		}
		time.Sleep(50 * time.Millisecond)
	}
	k, _ := loadOrCreateKey(t.TempDir()+"/k", "")
	if err := AllowVisitor(w.mac, "laptop", KeyLine(k.PublicKey())); err != nil {
		t.Fatal(err)
	}
	gone := make(chan error, 1)
	go func() { gone <- c.Wait() }()
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Error("the old key is still connected")
	}
}

func TestLeakedInvite(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	inv, _, err := MakeInvite(w.me, "her-mac", time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	// One machine at each relay, both with the real invite.
	other := Dirs{w.mac.Config + "2", w.mac.State + "2"}
	one, two := inv, inv
	one.Relays, two.Relays = inv.Relays[:1], inv.Relays[1:]
	if _, err := Setup(w.mac, one); err != nil {
		t.Fatal(err)
	}
	if _, err := Setup(other, two); err != nil {
		t.Fatal(err)
	}
	macs, warn, err := ListMacs(w.me)
	if err != nil || macs[0].Ready || len(warn) != 1 || !strings.Contains(warn[0], "someone else") {
		t.Errorf("%v %v %v", macs, warn, err)
	}
}

func TestWithdrawnInviteIsForgotten(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	old, _, _ := MakeInvite(w.me, "her-mac", time.Hour, false)
	if _, _, err := MakeInvite(w.me, "her-mac", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	var open []openInvite
	readJSON(w.me.conf(fileInvites), &open)
	if len(open) != 1 || string(open[0].Secret) == string(old.Secret) {
		t.Errorf("%d open invites", len(open))
	}
	if _, err := Setup(w.mac, old); err == nil {
		t.Error("a withdrawn invite worked")
	}
}

func TestClockSetBackDoesNotExtend(t *testing.T) {
	now := time.Now()
	ahead := now.Add(10 * 24 * time.Hour)
	if (Access{ahead, ahead.Add(2 * time.Hour)}).On() {
		t.Error("access that starts in ten days is on")
	}
	if !(Access{now.Add(time.Minute), now.Add(time.Hour)}).On() {
		t.Error("a small correction of the clock ended access")
	}
}

func TestRelayTextCannotControlTheTerminal(t *testing.T) {
	if s := printable("\x1b]0;x\a\x1b[2J\r\nAccess is off\u202e." + strings.Repeat("é", 500)); strings.ContainsAny(s, "\x1b\a\r\n\u202e") || len(s) > 310 {
		t.Errorf("%q", s)
	}
}

// Nobody can check a stuck process, so it must not count as stopped.
func TestStuckProcessIsNotCalledStopped(t *testing.T) {
	t.Parallel()
	d := Dirs{tempHomeDir(t), tempHomeDir(t)}
	if _, err := control(d, "status"); err != errNotRunning {
		t.Errorf("nothing runs, but: %v", err)
	}
	l, err := net.Listen("unix", d.state(fileSock)) // accepts, and never answers
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := control(d, "status"); err == nil || err == errNotRunning {
		t.Errorf("a stuck process gave %v", err)
	}
}

func TestLaunchctlSaysNo(t *testing.T) {
	if on, err := jobLoaded("io.github.nightmachinery.letin.no-such-job"); on || err != nil {
		t.Errorf("%v %v", on, err)
	}
}

func TestStatusWhileEnding(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.learn(t)
	ended := w.allow(t, time.Hour)
	c := w.ssh("her-mac", "trap '' HUP TERM; sleep 300")
	c.Start()
	for i := 0; len(GetStatus(w.mac).Connections) != 1; i++ {
		if i > 100 {
			t.Fatal("not connected")
		}
		time.Sleep(50 * time.Millisecond)
	}
	os.Remove(w.mac.state(fileAccess))
	control(w.mac, "reload")
	if s := GetStatus(w.mac); s.On || !s.Running {
		t.Errorf("while closing connections: %+v", s)
	}
	<-ended
	if s := GetStatus(w.mac); s.On || s.Running {
		t.Errorf("afterwards: %+v", s)
	}
	c.Wait()
}

// The wall clock is set back while access is on: the time that really passed
// still counts.
func TestTimeUsedUpEndsAccess(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	now := time.Now().Round(0)
	acc := Access{now.Add(-2 * time.Minute), now.Add(time.Hour)}
	writeJSON(w.mac.state(fileAccess), acc)
	// 4 seconds are left by the steady clock, an hour by the wall clock.
	writeJSON(w.mac.state(fileBudget), budget{Since: acc.Since, Boot: bootID(), At: steadyClock(), Left: 4 * time.Second})
	began := time.Now()
	if err := RunAgent(w.mac); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(began); el < 3*time.Second || el > 9*time.Second {
		t.Errorf("lasted %s", el)
	}
	if LoadAccess(w.mac).On() {
		t.Error("shown as on afterwards")
	}
	if err := RunAgent(w.mac); err != nil || time.Since(began) > 12*time.Second {
		t.Error("a restart gave more time")
	}
	acc = Access{now, now.Add(time.Hour)} // turned on again
	writeJSON(w.mac.state(fileAccess), acc)
	if !LoadAccess(w.mac).On() {
		t.Error("cannot be turned on again")
	}
	// After a restart of the Mac the time left carries over.
	writeJSON(w.mac.state(fileBudget), budget{Since: acc.Since, Boot: "earlier", At: 1 << 60, Left: time.Minute})
	if l := openBudget(w.mac, acc).left(); l > time.Minute || l < 50*time.Second {
		t.Errorf("%s left after a restart", l)
	}
}

func TestSteadyClock(t *testing.T) {
	a := steadyClock()
	time.Sleep(200 * time.Millisecond)
	if d := steadyClock() - a; d < 190*time.Millisecond || d > 2*time.Second || bootID() == "" {
		t.Errorf("%s, boot %q", d, bootID())
	}
}

func TestFailedInviteKeepsTheEarlierOne(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	old, _, err := MakeInvite(w.me, "her-mac", time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range w.relays {
		r.stop()
	}
	if _, _, err := MakeInvite(w.me, "her-mac", time.Hour, false); err == nil {
		t.Fatal("made an invite without a relay")
	}
	for _, r := range w.relays {
		r.start(t)
		t.Cleanup(r.stop)
	}
	if _, err := Setup(w.mac, old); err != nil {
		t.Fatal(err)
	}
	w.learn(t)
}

func TestRelayStoresBeforeItActs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.learn(t)
	r := w.relays[0]
	os.Chmod(r.dir, 0o500) // a disk that takes nothing
	defer os.Chmod(r.dir, 0o700)
	if _, err := RemoveMac(w.me, "her-mac"); err == nil {
		t.Error("a removal that one relay could not store was called done")
	}
	r.r.mu.Lock()
	n := len(r.r.st.Macs)
	r.r.mu.Unlock()
	if n != 1 {
		t.Error("the relay forgot the Mac in memory only")
	}
	if c, _ := LoadVisitor(w.me); c.mac("her-mac") == nil {
		t.Error("forgotten here although it is still registered")
	}
	os.Chmod(r.dir, 0o700)
	if _, err := RemoveMac(w.me, "her-mac"); err != nil { // one relay has removed it already
		t.Error(err)
	}
}

func TestNoRelayMeansNoSuccess(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.learn(t)
	for _, r := range w.relays {
		r.stop()
	}
	if _, err := Grant(w.me, "her-mac"); err == nil {
		t.Error("grant")
	}
	if _, err := RemoveMac(w.me, "her-mac"); err == nil {
		t.Error("remove")
	}
}

func TestExportCarriesTheRelays(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.learn(t)
	line, err := ExportMac(w.me, "her-mac")
	if err != nil {
		t.Fatal(err)
	}
	second := Dirs{w.me.Config + "2", w.me.State + "2"}
	if _, err := ImportMac(second, line); err != nil {
		t.Fatal(err)
	}
	if c, _ := LoadVisitor(second); c.mac("her-mac") == nil || len(c.Relays) != 2 {
		t.Errorf("%+v", c)
	}
}

func TestUpdateIsAllOrNothing(t *testing.T) {
	var z bytes.Buffer
	g := gzip.NewWriter(&z)
	a := tar.NewWriter(g)
	a.WriteHeader(&tar.Header{Name: "letin", Mode: 0o755, Size: 1, Typeflag: tar.TypeReg})
	a.Write([]byte("x"))
	a.Close()
	g.Close()
	if _, err := unpack(z.Bytes(), t.TempDir()); err == nil {
		t.Error("an archive without the menu bar program was accepted")
	}
	from, to := t.TempDir(), t.TempDir()
	os.WriteFile(from+"/letin", []byte("new"), 0o755)
	os.WriteFile(to+"/letin", []byte("old"), 0o755)
	if err := replacePrograms([]string{"letin", "letin-menubar"}, from, to); err == nil {
		t.Error("a missing program went unnoticed")
	}
	if b, _ := os.ReadFile(to + "/letin"); string(b) != "old" {
		t.Error("half an update was installed")
	}
	if e, _ := os.ReadDir(to); len(e) != 1 {
		t.Error("left files behind")
	}
}
