//go:build darwin

package core

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// These tests run the real parts together: relays, this Mac's own SSH server
// and ssh itself. The proxy command is this test program (see TestMain).
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "proxy" {
		if err := Proxy(UserDirs(), os.Args[2]); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(1)
		}
		os.Exit(0)
	}
	tryEarlier = 3 * time.Second
	os.Exit(m.Run())
}

type relayUnderTest struct {
	r    *Relay
	addr string
	l    *trackingListener
	dir  string
}

// trackingListener can cut every connection, like a crashed relay.
type trackingListener struct {
	net.Listener
	mu sync.Mutex
	cs []net.Conn
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.cs = append(l.cs, c)
		l.mu.Unlock()
	}
	return c, err
}

func (r *relayUnderTest) stop() {
	r.l.Close()
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	for _, c := range r.l.cs {
		c.Close()
	}
}

func (r *relayUnderTest) start(t *testing.T) {
	t.Helper()
	var err error
	if r.r, err = NewRelay(r.dir); err != nil {
		t.Fatal(err)
	}
	addr := r.addr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	r.l = &trackingListener{Listener: l}
	r.addr = l.Addr().String()
	go r.r.Serve(r.l)
}

type world struct {
	mac, me Dirs
	relays  []*relayUnderTest
}

func tempHomeDir(t *testing.T) string {
	home, _ := os.UserHomeDir() // sshd refuses files below world-writable /tmp
	dir, err := os.MkdirTemp(home, ".letin-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // a relay may still be writing its list
		for i := 0; exists(dir) && i < 20; i++ {
			os.RemoveAll(dir)
			time.Sleep(50 * time.Millisecond)
		}
	})
	return dir
}

func newWorld(t *testing.T) *world {
	base := tempHomeDir(t)
	w := &world{mac: Dirs{base + "/mac/config", base + "/mac/state"}, me: Dirs{base + "/me/config", base + "/me/state"}}
	k, err := VisitorKey(w.me)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"first", "second"} {
		r := &relayUnderTest{dir: filepath.Join(base, n)}
		os.MkdirAll(r.dir, 0o700)
		os.WriteFile(r.dir+"/admins", []byte("# me\n"+KeyLine(k.PublicKey())+" me\n"), 0o600)
		r.start(t)
		w.relays = append(w.relays, r)
		t.Cleanup(r.stop)
		if err := AddRelay(w.me, RelayConfig{n, r.addr, r.r.Fingerprint()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := AddVisitor(w.me, "laptop", KeyLine(k.PublicKey())); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) enroll(t *testing.T) Invite {
	t.Helper()
	inv, warn, err := MakeInvite(w.me, "her-mac", time.Hour, false)
	if err != nil || len(warn) > 0 {
		t.Fatal(err, warn)
	}
	if inv, err = ParseInvite(inv.String()); err != nil {
		t.Fatal(err)
	}
	if warn, err := Setup(w.mac, inv); err != nil || len(warn) > 0 {
		t.Fatal(err, warn)
	}
	return inv
}

// allow does what `letin on` does, without launchd.
func (w *world) allow(t *testing.T, dur time.Duration) (ended chan error) {
	t.Helper()
	now := time.Now()
	if err := writeJSON(w.mac.state(fileAccess), Access{now, now.Add(dur)}); err != nil {
		t.Fatal(err)
	}
	ended = make(chan error, 1)
	go func() { ended <- RunAgent(w.mac); close(ended) }()
	t.Cleanup(func() {
		os.Remove(w.mac.state(fileAccess))
		control(w.mac, "reload")
		for range ended {
		}
	})
	w.waitRelay(t, "first", 10*time.Second)
	return ended
}

func (w *world) waitRelay(t *testing.T, name string, limit time.Duration) {
	t.Helper()
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if GetStatus(w.mac).Relay == name {
			return
		}
	}
	t.Fatalf("not connected to relay %q: %+v", name, GetStatus(w.mac))
}

func (w *world) ssh(args ...string) *exec.Cmd {
	c := exec.Command("/usr/bin/ssh", append([]string{"-F", SSHConfigPath(w.me), "-S", "none", "-o", "ControlMaster=no"}, args...)...)
	c.Env = append(os.Environ(), "LETIN_DIR="+filepath.Dir(w.me.Config))
	return c
}

func (w *world) learn(t *testing.T) {
	t.Helper()
	macs, warn, err := ListMacs(w.me)
	if err != nil || len(warn) > 0 || len(macs) != 1 || !macs[0].Ready {
		t.Fatal(macs, warn, err)
	}
}

func events(d Dirs, kind string) (n int) {
	for _, e := range ReadLog(d) {
		if e.Event == kind {
			n++
		}
	}
	return
}

func TestVisitCopyAndOff(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.learn(t)

	if out, err := w.ssh("her-mac", "true").CombinedOutput(); err == nil {
		t.Fatalf("got in while access was off: %s", out)
	}
	ended := w.allow(t, time.Hour)

	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			out, err := w.ssh("her-mac", "echo in; exit 7").CombinedOutput()
			if x, ok := err.(*exec.ExitError); !ok || x.ExitCode() != 7 || string(out) != "in\n" {
				t.Errorf("%q %v", out, err)
			}
		})
	}
	wg.Go(func() { // a few megabytes both ways, intact
		data := randomBytes(8 << 20)
		c := w.ssh("her-mac", "cat")
		c.Stdin = bytes.NewReader(data)
		if out, err := c.Output(); err != nil || !bytes.Equal(out, data) {
			t.Errorf("copied %d bytes, %v", len(out), err)
		}
	})
	wg.Wait()

	dir := filepath.Dir(w.me.Config)
	os.WriteFile(dir+"/from", []byte("file"), 0o600)
	c := exec.Command("/usr/bin/scp", "-F", SSHConfigPath(w.me), "-o", "ControlMaster=no", "-o", "ControlPath=none", dir+"/from", "her-mac:"+dir+"/to")
	c.Env = append(os.Environ(), "LETIN_DIR="+dir)
	if out, err := c.CombinedOutput(); err != nil {
		t.Errorf("scp: %s", out)
	}
	if b, _ := os.ReadFile(dir + "/to"); string(b) != "file" {
		t.Error("scp did not copy the file")
	}

	// No port forwarding through the Mac.
	fw := w.ssh("-W", "127.0.0.1:22", "her-mac")
	if out, _ := fw.CombinedOutput(); !strings.Contains(string(out), "prohibited") {
		t.Errorf("forwarding: %q", out)
	}

	// Turning it off ends an open session and what it started.
	mark := "31" + time.Now().Format("150405")
	open := w.ssh("-tt", "her-mac", "sleep "+mark+" & sleep "+mark)
	open.StdinPipe()
	if err := open.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; len(GetStatus(w.mac).Connections) != 1; i++ {
		if i > 100 {
			t.Fatal("the open session does not show")
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	os.Remove(w.mac.state(fileAccess))
	control(w.mac, "reload")
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	gone := make(chan error, 1)
	go func() { gone <- open.Wait() }()
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Error("the open session survived")
	}
	if out, _ := exec.Command("/bin/ps", "-axo", "command").Output(); strings.Contains(string(out), "sleep "+mark) {
		t.Error("a command survived")
	}
	if out, err := w.ssh("her-mac", "true").CombinedOutput(); err == nil {
		t.Errorf("got in after off: %s", out)
	}
	if s, e := events(w.mac, "visit-start"), events(w.mac, "visit-end"); s != 1 || e != 1 {
		t.Errorf("%d visits started, %d ended; want one", s, e)
	}
}

func TestTimeRunsOut(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.learn(t)
	ended := w.allow(t, 15*time.Second)
	c := w.ssh("-tt", "her-mac", "sleep 300")
	c.StdinPipe()
	var out bytes.Buffer
	c.Stdout = &out
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	select {
	case <-ended:
	case <-time.After(30 * time.Second):
		t.Fatal("still on")
	}
	c.Wait()
	if el := time.Since(began); el > 25*time.Second {
		t.Errorf("ended after %s", el)
	}
	if !strings.Contains(out.String(), "[letin] Access to this Mac ends at") {
		t.Errorf("no warning in the terminal: %q", out.String())
	}
	if out, err := w.ssh("her-mac", "true").CombinedOutput(); err == nil {
		t.Errorf("got in afterwards: %s", out)
	}
}

func TestSecondRelayOnlyWhileFirstIsAway(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.learn(t)
	w.allow(t, time.Hour)
	if n := len(w.relays[1].r.online); n != 0 {
		t.Error("connected to the second relay without need")
	}
	w.relays[0].stop()
	w.waitRelay(t, "second", 20*time.Second)
	if out, err := w.ssh("her-mac", "echo via second").CombinedOutput(); err != nil {
		t.Errorf("%s", out)
	}
	w.relays[0].start(t)
	t.Cleanup(w.relays[0].stop)
	w.waitRelay(t, "first", 20*time.Second)
	if out, err := w.ssh("her-mac", "echo via first").CombinedOutput(); err != nil {
		t.Errorf("%s", out)
	}
	for range 100 {
		w.relays[1].r.mu.Lock()
		n := len(w.relays[1].r.online)
		w.relays[1].r.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("still connected to the second relay")
}

func TestInviteWorksOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	inv := w.enroll(t)
	if _, err := Setup(w.mac, inv); err != nil {
		t.Errorf("the same Mac cannot repeat setup: %v", err)
	}
	other := Dirs{w.mac.Config + "2", w.mac.State + "2"}
	if _, err := Setup(other, inv); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Errorf("a second machine used the invite: %v", err)
	}
	if _, _, err := MakeInvite(w.me, "her-mac", time.Hour, false); err == nil {
		t.Error("an invite for a registered name needs --replace")
	}
	again, _, err := MakeInvite(w.me, "her-mac", time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Setup(other, again); err != nil {
		t.Errorf("replacing: %v", err)
	}
}

func TestRelayRefusesStrangers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	inv := w.enroll(t)
	w.allow(t, time.Hour)
	r := w.relays[0]
	fp := r.r.Fingerprint()
	stranger, _ := loadOrCreateKey(t.TempDir()+"/k", "")
	for _, u := range []string{userMac, userVisit, userJoin, "root"} {
		if c, err := dialRelay(r.addr, fp, u, ssh.PublicKeys(stranger)); err == nil {
			c.Close()
			t.Errorf("a stranger logged in as %s", u)
		}
	}
	// The code of one relay is useless at the other, and as a visitor.
	code := relayCode(inv.Code, w.relays[1].r.Fingerprint())
	if _, err := dialRelay(r.addr, fp, userJoin, ssh.Password(code)); err == nil {
		t.Error("the other relay's code worked")
	}
	if _, err := dialRelay(r.addr, fp, userVisit, ssh.Password(relayCode(inv.Code, fp))); err == nil {
		t.Error("a code logged in as a visitor")
	}
	if _, err := dialRelay(r.addr, w.relays[1].r.Fingerprint(), userJoin, ssh.Password(code)); err != errWrongRelay {
		t.Errorf("a wrong relay identity gave %v", err)
	}
	// Her Mac's own key cannot visit or manage anything.
	tk, _ := loadKey(w.mac.conf(fileTunnelKey))
	c, err := dialRelay(r.addr, fp, userMac, ssh.PublicKeys(tk))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, q := range []string{reqInvite, reqList, reqRemove, reqGrant} {
		if err := call(c, q, struct{}{}, nil); err == nil {
			t.Errorf("a Mac's key may %s", q)
		}
	}
	for _, ch := range []string{chanDial, "session"} {
		if _, _, err := c.OpenChannel(ch, nil); err == nil {
			t.Errorf("a Mac's key may open %s", ch)
		}
	}
	// A visitor who is no admin sees and manages only what is theirs.
	guest, _ := loadOrCreateKey(t.TempDir()+"/g", "")
	r.r.mu.Lock()
	r.r.st.Macs = append(r.r.st.Macs, relayMac{Name: "theirs", Visitors: []string{KeyLine(guest.PublicKey())}})
	r.r.mu.Unlock()
	g, err := dialRelay(r.addr, fp, userVisit, ssh.PublicKeys(guest))
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	var l []ListEntry
	if err := call(g, reqList, struct{}{}, &l); err != nil || len(l) != 1 || l[0].Name != "theirs" {
		t.Errorf("a guest sees %v, %v", l, err)
	}
	if err := call(g, reqRemove, removeMsg{"her-mac"}, nil); err == nil {
		t.Error("a guest removed a Mac")
	}
	if _, _, err := g.OpenChannel(chanDial, dialData("her-mac")); err == nil {
		t.Error("a guest reached a Mac that is not theirs")
	}
	if _, _, err := g.OpenChannel(chanDial, dialData("127.0.0.1")); err == nil {
		t.Error("the relay connected to an address")
	}
	if _, _, err := g.OpenChannel("session", nil); err == nil {
		t.Error("the relay opened a session")
	}
}

// A relay that lies about a Mac's identity is caught by ssh, and one that makes
// up enrollment details is ignored.
func TestLyingRelay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	fake, _ := loadOrCreateKey(t.TempDir()+"/k", "")
	bad, _ := seal(randomBytes(32), []byte(`{"user":"x","host_key":"`+KeyLine(fake.PublicKey())+`"}`), "her-mac")
	for _, r := range w.relays {
		r.r.mu.Lock()
		r.r.st.Macs[0].Sealed = bad
		r.r.mu.Unlock()
	}
	if macs, _, err := ListMacs(w.me); err != nil || macs[0].Ready {
		t.Errorf("believed the relay: %v %v", macs, err)
	}
	ImportMac(w.me, `{"Name":"her-mac","User":"`+os.Getenv("USER")+`","HostKey":"`+KeyLine(fake.PublicKey())+`"}`)
	w.allow(t, time.Hour)
	if out, err := w.ssh("her-mac", "true").CombinedOutput(); err == nil || !strings.Contains(string(out), "verification failed") {
		t.Errorf("connected to a Mac with another identity: %s", out)
	}
}

func TestExpiredKeyIsRefusedBySSHD(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	w.learn(t)
	w.allow(t, time.Hour)
	c, _ := LoadMac(w.mac)
	if err := writeSSHD(w.mac, c, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if out, err := w.ssh("her-mac", "true").CombinedOutput(); err == nil || !strings.Contains(string(out), "Permission denied") {
		t.Errorf("%s", out)
	}
	for end := time.Now().Add(6 * time.Second); events(w.mac, "refused") == 0 && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
	if events(w.mac, "refused") == 0 {
		t.Error("the refusal is not in the log")
	}
}

func TestRemovingAMachineCutsIt(t *testing.T) {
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
	if err := DisallowVisitor(w.mac, "laptop"); err != nil {
		t.Fatal(err)
	}
	gone := make(chan error, 1)
	go func() { gone <- c.Wait() }()
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Error("still connected")
	}
	if out, err := w.ssh("her-mac", "true").CombinedOutput(); err == nil {
		t.Errorf("got in: %s", out)
	}
}

func TestDoctorSelfTest(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.enroll(t)
	for _, c := range Doctor(w.mac) {
		if !c.OK {
			t.Errorf("%s (%s)", c.Text, c.Advice)
		}
	}
	w.relays[1].stop()
	bad := 0
	for _, c := range Doctor(w.mac) {
		if !c.OK {
			bad++
			if !strings.Contains(c.Text, "second") {
				t.Error(c.Text)
			}
		}
	}
	if bad != 1 {
		t.Errorf("%d problems", bad)
	}
}
