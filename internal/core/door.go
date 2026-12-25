package core

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	sshdPath       = "/usr/sbin/sshd"
	maxKnocking    = 10 // connections that have not logged in yet
	maxConnections = 64
)

// door runs the Mac's own SSH server, one process per connection. Nothing
// listens for connections: the server exists only while someone is connected.
type door struct {
	cfgPath string
	visits  *visits

	mu       sync.Mutex
	closed   bool
	names    map[string]string // key fingerprint to machine name
	conns    map[*session]bool
	waiting  int
	refused  int       // since the last takeRefused
	knocks   int       // turned away since knocksAt
	knocksAt time.Time // start of the current minute of counting
}

type session struct {
	cmd     *exec.Cmd
	sock    net.Conn
	key     string // fingerprint; empty until logged in
	machine string
	since   time.Time
	warned  bool
}

func newDoor(cfgPath string, visitors []VisitorEntry, v *visits) *door {
	d := &door{cfgPath: cfgPath, visits: v, conns: map[*session]bool{}}
	d.setVisitors(visitors)
	return d
}

// setVisitors changes who may come in, and cuts off a key that no longer may.
func (d *door) setVisitors(vs []VisitorEntry) {
	d.mu.Lock()
	d.names = map[string]string{}
	for _, v := range vs {
		if k, err := parseKeyLine(v.Key); err == nil {
			d.names[ssh.FingerprintSHA256(k)] = v.Name
		}
	}
	var out []*session
	for s := range d.conns {
		if s.key != "" && d.names[s.key] != s.machine {
			out = append(out, s)
		}
	}
	d.mu.Unlock()
	go end(out)
}

func (d *door) takeRefused() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := d.refused
	d.refused = 0
	return n
}

// loopbackPair is a connected pair of TCP sockets. The SSH server needs a real
// network connection. The listener lives for an instant and only accepts our own
// connection.
func loopbackPair() (ours, theirs *net.TCPConn, err error) {
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, nil, err
	}
	defer l.Close()
	ours, err = net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if err != nil {
		return nil, nil, err
	}
	l.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		theirs, err = l.AcceptTCP()
		if err != nil {
			ours.Close()
			return nil, nil, err
		}
		if theirs.RemoteAddr().String() == ours.LocalAddr().String() {
			return ours, theirs, nil
		}
		theirs.Close() // another program on this Mac got in first
	}
}

var (
	acceptedRE = regexp.MustCompile(`^Accepted publickey for \S+ from \S+ port \d+ ssh2: \S+ (SHA256:[A-Za-z0-9+/=]+)\s*$`)
	errClosed  = errors.New("access is off")
	errBusy    = errors.New("too many connections at once")
)

// admit waits for a free place; it is called with the lock held. After many refused knocks it slows down, so
// whoever knocks cannot keep the Mac busy.
func (d *door) admit() error {
	if d.waiting >= maxConnections {
		return errBusy
	}
	d.waiting++
	defer func() { d.waiting-- }()
	pause := func(t time.Duration) { d.mu.Unlock(); time.Sleep(t); d.mu.Lock() }
	if time.Since(d.knocksAt) > time.Minute {
		d.knocks, d.knocksAt = 0, time.Now()
	}
	if d.knocks > 30 {
		pause(3 * time.Second)
	}
	for end := time.Now().Add(20 * time.Second); ; pause(50 * time.Millisecond) {
		if d.closed {
			return errClosed
		}
		knocking := 0
		for s := range d.conns {
			if s.key == "" {
				knocking++
			}
		}
		if knocking < maxKnocking && len(d.conns) < maxConnections {
			return nil
		}
		if time.Now().After(end) {
			return errBusy
		}
	}
}

// open starts an SSH server for one connection. It returns our end of the
// connection and a channel that closes when the server has ended.
func (d *door) open() (*net.TCPConn, <-chan struct{}, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.admit(); err != nil {
		return nil, nil, err
	}
	ours, theirs, err := loopbackPair()
	if err != nil {
		return nil, nil, err
	}
	defer theirs.Close()
	f, err := theirs.File()
	if err != nil {
		ours.Close()
		return nil, nil, err
	}
	defer f.Close()
	syscall.SetNonblock(int(f.Fd()), false)
	msgs, msgsTheirs, err := messagePair()
	if err != nil {
		ours.Close()
		return nil, nil, err
	}
	defer msgsTheirs.Close()
	cmd := exec.Command(sshdPath, "-i", "-e", "-f", d.cfgPath)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = f, f, msgsTheirs
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		msgs.Close()
		ours.Close()
		return nil, nil, err
	}
	s := &session{cmd: cmd, sock: ours, since: time.Now()}
	d.conns[s] = true
	ended := make(chan struct{})
	go d.watch(s, msgs, ended)
	return ours, ended, nil
}

// messagePair is a pair of datagram sockets for the server's messages. Unlike a
// pipe it keeps every message apart. That matters: a message can quote text
// from someone who has not logged in, line breaks included, and in a pipe such
// text could pass for a message of the server's own.
func messagePair() (ours, theirs *os.File, err error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return nil, nil, err
	}
	for _, fd := range fds {
		syscall.CloseOnExec(fd)
	}
	syscall.SetNonblock(fds[0], true) // so that Close ends a waiting Read
	return os.NewFile(uintptr(fds[0]), "messages"), os.NewFile(uintptr(fds[1]), "messages"), nil
}

func (d *door) watch(s *session, msgs *os.File, ended chan struct{}) {
	read := make(chan struct{})
	go func() {
		defer close(read)
		buf := make([]byte, 8192)
		for {
			n, err := msgs.Read(buf)
			if err != nil || n == 0 {
				return
			}
			if m := acceptedRE.FindSubmatch(buf[:n]); m != nil {
				d.loggedIn(s, string(m[1]))
			}
		}
	}()
	s.cmd.Wait()
	msgs.SetReadDeadline(time.Now().Add(100 * time.Millisecond)) // what is still queued
	<-read
	msgs.Close()
	d.mu.Lock()
	delete(d.conns, s)
	m := s.machine
	if s.key == "" && !d.closed {
		d.refused++
		d.knocks++
	}
	d.mu.Unlock()
	if m != "" {
		d.visits.disconnect(m)
	}
	close(ended)
}

func (d *door) loggedIn(s *session, key string) {
	d.mu.Lock()
	if s.key != "" {
		d.mu.Unlock()
		return
	}
	s.key, s.machine = key, d.names[key]
	m := s.machine
	d.mu.Unlock()
	if m == "" { // the key was removed while it was logging in
		end([]*session{s})
		return
	}
	d.visits.connect(m)
}

type ConnInfo struct {
	Machine string    `json:"machine"`
	Since   time.Time `json:"since"`
}

func (d *door) list() []ConnInfo {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []ConnInfo{}
	for s := range d.conns {
		if s.machine != "" {
			out = append(out, ConnInfo{s.machine, s.since})
		}
	}
	return out
}

// warn writes to every open terminal that has not been warned yet and reports
// whether anyone is connected.
func (d *door) warn(msg string) (connected bool) {
	d.mu.Lock()
	var pids []int
	for s := range d.conns {
		if s.machine != "" {
			connected = true
			if !s.warned {
				s.warned = true
				pids = append(pids, s.cmd.Process.Pid)
			}
		}
	}
	d.mu.Unlock()
	if len(pids) == 0 {
		return
	}
	seen := map[string]bool{}
	for _, p := range descendants(pids) {
		if p.tty == "" || seen[p.tty] {
			continue
		}
		seen[p.tty] = true
		// Straight to the system: a terminal whose reader has stopped must not
		// hold up the clock, so a full one is skipped.
		fd, err := syscall.Open("/dev/"+p.tty, syscall.O_WRONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		syscall.Write(fd, []byte("\r\n\a[letin] "+msg+"\r\n"))
		syscall.Close(fd)
	}
	return
}

func (d *door) resetWarnings() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for s := range d.conns {
		s.warned = false
	}
}

// shut refuses new connections and ends the open ones with everything they
// started that still belongs to them.
func (d *door) shut() {
	d.mu.Lock()
	d.closed = true
	var open []*session
	for s := range d.conns {
		open = append(open, s)
	}
	d.mu.Unlock()
	end(open)
	for range 20 {
		d.mu.Lock()
		n := len(d.conns)
		d.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// end stops sessions and everything below them, politely first.
func end(sessions []*session) {
	if len(sessions) == 0 {
		return
	}
	var pids []int
	for _, s := range sessions {
		pids = append(pids, s.cmd.Process.Pid)
	}
	procs := descendants(pids)
	for _, s := range sessions { // enough by itself to end the connection
		s.sock.Close()
	}
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGTERM, syscall.SIGKILL} {
		alive := false
		for _, p := range procs {
			if startOf(p.pid) == p.start && syscall.Kill(p.pid, sig) == nil {
				alive = true
			}
		}
		if !alive {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
}

type proc struct {
	pid, ppid int
	tty       string
	start     string // tells a process from a later one that got its number
}

func processTable(args ...string) []proc {
	cmd := exec.Command("/bin/ps", append(args, "-o", "pid=,ppid=,tty=,lstart=")...)
	cmd.Env = []string{"LC_ALL=C"}
	b, _ := cmd.Output()
	var out []proc
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		pid, _ := strconv.Atoi(f[0])
		ppid, _ := strconv.Atoi(f[1])
		tty := f[2]
		if !strings.HasPrefix(tty, "tty") && !strings.HasPrefix(tty, "pts/") {
			tty = ""
		}
		out = append(out, proc{pid, ppid, tty, strings.Join(f[3:], " ")})
	}
	return out
}

func startOf(pid int) string {
	if t := processTable("-p", strconv.Itoa(pid)); len(t) == 1 {
		return t[0].start
	}
	return ""
}

// descendants returns the given processes and everything below them.
func descendants(roots []int) []proc {
	in := map[int]bool{}
	for _, r := range roots {
		in[r] = true
	}
	all := processTable("-ax")
	for grew := true; grew; {
		grew = false
		for _, p := range all {
			if !in[p.pid] && in[p.ppid] {
				in[p.pid] = true
				grew = true
			}
		}
	}
	var out []proc
	for _, p := range all {
		if in[p.pid] {
			out = append(out, p)
		}
	}
	return out
}
