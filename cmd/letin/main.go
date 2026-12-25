// letin lets people you choose reach your Mac over SSH, for a limited time.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/NightMachinery/letin/internal/core"
)

const usage = `letin lets people you choose reach your Mac over SSH, for a limited time.

On the Mac that lets others in:
  letin on [TIME]        allow access: 2h, 2d, 1w (default 1 day, at most 30 days)
                         again, to extend or shorten it from now
  letin off              stop now, and end every open connection
  letin status           on or off, until when, who is connected
  letin log              past visits
  letin allowed          who may come in; also: allowed add NAME KEY, allowed remove NAME
  letin notify on|off    a notification when a visit starts (off at first)
  letin menubar on|off   the menu bar icon
  letin doctor           check every step and say what is wrong
  letin setup [INVITE]   register this Mac with the invite you were given
  letin update           install the latest release
  letin uninstall        remove everything

On the machine that visits:
  letin list                       your Macs: on or off, until when
  letin ssh NAME [COMMAND]         connect; takes the options ssh takes
  letin ssh-config                 how to make plain ssh, scp and rsync work
  letin invite NAME [--valid 30d]  make a single-use invite for a new Mac
  letin remove NAME                take a Mac off the relays
  letin key                        show this machine's public key
  letin visitor add NAME KEY       let a machine in on future invites
  letin grant NAME                 tell the relays about newly added machines
  letin relay add NAME ADDRESS FINGERPRINT
  letin export NAME, letin import  copy a known Mac to another of your machines

On a server:
  letin relay serve --dir DIR --listen :7022
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "letin:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	d := core.UserDirs()
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	cmd, args := args[0], args[1:]
	if runtime.GOOS != "darwin" && slices.Contains([]string{"on", "off", "setup", "agent", "menubar", "uninstall", "install", "doctor"}, cmd) {
		return fmt.Errorf("%s works on a Mac only", cmd)
	}
	switch cmd {
	case "help", "-h", "--help":
		fmt.Print(usage)
	case "version", "--version":
		fmt.Println("letin", core.Version)
	case "on", "extend":
		return turnOn(d, args)
	case "off", "stop":
		if err := core.TurnOff(d); err != nil {
			return err
		}
		fmt.Println("Access is off. Nobody can connect.")
	case "status":
		s := core.GetStatus(d)
		if slices.Contains(args, "--json") {
			return json.NewEncoder(os.Stdout).Encode(s)
		}
		if _, err := core.LoadMac(d); err != nil {
			return err
		}
		printStatus(s)
	case "log":
		return printLog(d)
	case "allowed":
		return allowed(d, args)
	case "notify":
		return notify(d, args)
	case "menubar":
		on, err := onOff(args, "menubar")
		if err != nil {
			return err
		}
		if err := core.SetMenuBar(d, on); err != nil {
			return err
		}
		fmt.Println(map[bool]string{true: "The menu bar icon is shown.", false: "The menu bar icon is hidden."}[on])
	case "doctor":
		return doctor(d)
	case "setup":
		return setup(d, args)
	case "install":
		dir, err := core.Install()
		if err != nil {
			return err
		}
		fmt.Println("Installed in", dir)
	case "update":
		msg, err := core.Update(d)
		if msg != "" {
			fmt.Println(msg)
		}
		return err
	case "uninstall":
		if !confirm("Remove letin, its settings and its log from this Mac?") {
			return nil
		}
		kept, err := core.Uninstall(d)
		if err != nil {
			return fmt.Errorf("not everything was removed: %w", err)
		}
		if kept {
			fmt.Println("Nobody can visit this Mac any more. The letin command and the list of Macs you visit stay.")
		} else {
			fmt.Println("letin is gone from this Mac.")
		}
	case "agent":
		return core.RunAgent(d)

	case "list":
		return list(d, args)
	case "ssh":
		return ssh(d, args)
	case "proxy":
		if len(args) != 1 {
			return fmt.Errorf("usage: letin proxy NAME")
		}
		return core.Proxy(d, args[0])
	case "ssh-config":
		fmt.Printf("Put this line at the very top of ~/.ssh/config, and `ssh NAME`, scp and rsync work:\n\nInclude %q\n", core.SSHConfigPath(d))
	case "invite":
		return invite(d, args)
	case "remove":
		if len(args) != 1 {
			return fmt.Errorf("usage: letin remove NAME")
		}
		warn, err := core.RemoveMac(d, args[0])
		printWarnings(warn)
		return err
	case "grant":
		if len(args) != 1 {
			return fmt.Errorf("usage: letin grant NAME")
		}
		warn, err := core.Grant(d, args[0])
		printWarnings(warn)
		return err
	case "key":
		k, err := core.VisitorKey(d)
		if err != nil {
			return err
		}
		fmt.Println(core.KeyLine(k.PublicKey()))
	case "visitor":
		if len(args) < 3 || args[0] != "add" {
			return fmt.Errorf("usage: letin visitor add NAME KEY")
		}
		return core.AddVisitor(d, args[1], strings.Join(args[2:], " "))
	case "relay":
		return relay(d, args)
	case "export":
		if len(args) != 1 {
			return fmt.Errorf("usage: letin export NAME")
		}
		s, err := core.ExportMac(d, args[0])
		if err != nil {
			return err
		}
		fmt.Println(s)
	case "import":
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		name, err := core.ImportMac(d, line)
		if err != nil {
			return err
		}
		fmt.Println("Added", name)
	default:
		return fmt.Errorf("there is no command %q; run letin help", cmd)
	}
	return nil
}

func turnOn(d core.Dirs, args []string) error {
	dur := core.DefaultAccess
	if len(args) > 0 {
		var err error
		if dur, err = core.ParseAccess(strings.Join(args, " ")); err != nil {
			return err
		}
	}
	s, err := core.TurnOn(d, dur)
	if err != nil {
		return err
	}
	if s.Relay == "" {
		s = core.WaitReachable(d, 20*time.Second)
	}
	printStatus(s)
	if s.Relay == "" {
		fmt.Println("If this does not change in a minute, run: letin doctor")
	}
	return nil
}

func printStatus(s core.Status) {
	if !s.On && s.Running {
		fmt.Printf("Access is ending: nobody new can connect, and %d open connection%s being closed.\n",
			len(s.Connections), map[bool]string{true: " is", false: "s are"}[len(s.Connections) == 1])
		return
	}
	if !s.On {
		fmt.Println("Access is off. Nobody can connect.")
		return
	}
	fmt.Printf("Access is ON until %s (%s left). To stop it: letin off\n", core.HumanTime(s.Until), core.HumanDuration(time.Until(s.Until)))
	switch {
	case !s.Running:
		fmt.Println("But letin is not running in the background. Run letin on again.")
	case s.Relay != "":
		fmt.Println("Reachable through", s.Relay+".")
	default:
		fmt.Println("Not reachable yet:", s.Problem)
	}
	if len(s.Connections) == 0 {
		fmt.Println("Nobody is connected.")
		return
	}
	count := map[string]int{}
	since := map[string]time.Time{}
	for _, c := range s.Connections {
		count[c.Machine]++
		if t := since[c.Machine]; t.IsZero() || c.Since.Before(t) {
			since[c.Machine] = c.Since
		}
	}
	for _, m := range sortedKeys(count) {
		fmt.Printf("Connected: %s, %d connection%s, since %s\n", m, count[m], plural(count[m]), core.HumanTime(since[m]))
	}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func sortedKeys(m map[string]int) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	slices.Sort(k)
	return k
}

func printLog(d core.Dirs) error {
	if _, err := core.LoadMac(d); err != nil {
		return err
	}
	refused := 0
	flush := func() {
		if refused > 0 {
			fmt.Printf("%17s  %d connection%s without an allowed key, refused\n", "", refused, plural(refused))
			refused = 0
		}
	}
	events := core.ReadLog(d)
	ended := map[string]bool{} // visits whose end is in the log are shown by that line
	for _, e := range events {
		if e.Event == "visit-end" {
			ended[e.Machine+e.Start.Format(time.RFC3339)] = true
		}
	}
	for _, e := range events {
		if e.Event == "refused" {
			refused += max(e.Connections, 1)
			continue
		}
		flush()
		at := e.Time.Local().Format("2006-01-02 15:04")
		switch e.Event {
		case "on":
			fmt.Printf("%s  turned on until %s\n", at, e.Until.Local().Format("2006-01-02 15:04"))
		case "off":
			fmt.Printf("%s  off: %s\n", at, e.Reason)
		case "visit-start":
			if !ended[e.Machine+e.Time.Format(time.RFC3339)] {
				fmt.Printf("%s  visit from %s, end not recorded (still going, or the Mac shut down)\n", at, e.Machine)
			}
		case "visit-end":
			fmt.Printf("%s  visit from %s, %s, %d connection%s\n", e.Start.Local().Format("2006-01-02 15:04"),
				e.Machine, core.HumanDuration(e.Time.Sub(e.Start)), e.Connections, plural(e.Connections))
		}
	}
	flush()
	if len(events) == 0 {
		fmt.Println("Nothing yet.")
	}
	return nil
}

func allowed(d core.Dirs, args []string) error {
	c, err := core.LoadMac(d)
	if err != nil {
		return err
	}
	switch {
	case len(args) == 0:
		for _, v := range c.Visitors {
			fmt.Println(v.Name)
		}
		return nil
	case args[0] == "add" && len(args) >= 3:
		err = core.AllowVisitor(d, args[1], strings.Join(args[2:], " "))
	case args[0] == "remove" && len(args) == 2:
		err = core.DisallowVisitor(d, args[1])
	default:
		return fmt.Errorf("usage: letin allowed, letin allowed add NAME KEY, letin allowed remove NAME")
	}
	if err == nil {
		fmt.Println("Done.")
	}
	return err
}

func onOff(args []string, cmd string) (bool, error) {
	if len(args) == 1 && (args[0] == "on" || args[0] == "off") {
		return args[0] == "on", nil
	}
	return false, fmt.Errorf("usage: letin %s on, or letin %s off", cmd, cmd)
}

func notify(d core.Dirs, args []string) error {
	on, err := onOff(args, "notify")
	if err != nil {
		return err
	}
	if err := core.SetNotify(d, on); err != nil {
		return err
	}
	if on {
		fmt.Println("You will get a notification when a visit starts: once per machine, then not again until it has been away for 30 minutes.")
	} else {
		fmt.Println("No notifications when a visit starts.")
	}
	return nil
}

func doctor(d core.Dirs) error {
	bad := 0
	for _, c := range core.Doctor(d) {
		if c.OK {
			fmt.Println("ok   ", c.Text)
			continue
		}
		bad++
		fmt.Println("WRONG", c.Text)
		if c.Advice != "" {
			fmt.Println("      ->", c.Advice)
		}
	}
	if bad == 0 {
		fmt.Println("\nEverything works.")
		return nil
	}
	return fmt.Errorf("%d problem%s", bad, plural(bad))
}

func confirm(q string) bool {
	fmt.Print(q, " [y/N] ")
	a, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	a = strings.ToLower(strings.TrimSpace(a))
	return a == "y" || a == "yes"
}

func setup(d core.Dirs, args []string) error {
	text := strings.Join(args, "")
	if text == "" {
		fmt.Println("Paste the invite you were given, then press Return:")
		r := bufio.NewReaderSize(os.Stdin, 64<<10)
		restore := rawPaste()
		text, _ = r.ReadString('\n')
		restore()
	}
	inv, err := core.ParseInvite(text)
	if err != nil {
		return err
	}
	if _, err := core.LoadMac(d); err == nil { // set up before, and perhaps on right now
		if err := core.TurnOff(d); err != nil {
			return err
		}
	}
	warn, err := core.Setup(d, inv)
	if err != nil {
		return err
	}
	menuErr := core.SetMenuBar(d, true)
	var who []string
	for _, v := range inv.Visitors {
		who = append(who, v.Name)
	}
	fmt.Printf("\nThis Mac is ready, as %q. Access is OFF.\n", inv.Name)
	fmt.Printf("While you turn it on, these machines can use this Mac as you: %s\n\n", strings.Join(who, ", "))
	fmt.Println("  letin on        allow it for a day")
	fmt.Println("  letin on 2h     allow it for two hours")
	fmt.Println("  letin off       stop at once")
	fmt.Println("  letin status    see who is connected")
	if len(warn) > 0 {
		fmt.Println("\nOne relay could not be reached. The other is enough, and letin tries again by itself:")
		printWarnings(warn)
	}
	if menuErr != nil {
		fmt.Println("\nThe menu bar icon did not start. Everything else works without it. To try again: letin menubar on")
		printWarnings([]string{menuErr.Error()})
	}
	return nil
}

// rawPaste lifts the terminal's limit of 1024 characters per typed line.
func rawPaste() func() {
	stty := func(a ...string) error {
		c := exec.Command("/bin/stty", a...)
		c.Stdin = os.Stdin
		return c.Run()
	}
	if stty("-icanon") != nil {
		return func() {}
	}
	return func() { stty("icanon") }
}

func printWarnings(w []string) {
	for _, x := range w {
		fmt.Fprintln(os.Stderr, "  "+x)
	}
}

func list(d core.Dirs, args []string) error {
	macs, warn, err := core.ListMacs(d)
	if err != nil {
		return err
	}
	if slices.Contains(args, "--json") {
		return json.NewEncoder(os.Stdout).Encode(macs)
	}
	printWarnings(warn)
	if len(macs) == 0 {
		fmt.Println("No Macs yet. To add one: letin invite NAME")
	}
	for _, m := range macs {
		var s string
		switch m.State {
		case "on":
			s = fmt.Sprintf("on until %s, through %s", core.HumanTime(m.Until), m.Online)
		case "invited":
			s = fmt.Sprintf("invited; the invite is valid until %s", core.HumanTime(m.Until))
		default:
			s = "off, asleep or offline"
			if !m.LastSeen.IsZero() {
				s += "; last seen " + core.HumanTime(m.LastSeen)
			}
		}
		if m.State != "invited" && !m.Ready {
			s += " (its identity is not known here; use letin export where the invite was made)"
		}
		fmt.Printf("%s: %s\n", m.Name, s)
	}
	return nil
}

func ssh(d core.Dirs, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: letin ssh NAME [COMMAND]")
	}
	argv, err := core.SSHArgs(d, args)
	if err != nil {
		return err
	}
	p, err := exec.LookPath("ssh")
	if err != nil {
		return err
	}
	return syscall.Exec(p, argv, os.Environ())
}

func invite(d core.Dirs, args []string) error {
	fs := flag.NewFlagSet("invite", flag.ExitOnError)
	valid := fs.String("valid", "30d", "how long the invite can be used")
	replace := fs.Bool("replace", false, "register a Mac that is already registered again")
	var name string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	fs.Parse(args)
	if name == "" {
		name = fs.Arg(0)
	}
	v, err := core.ParseAccess(*valid)
	if err != nil {
		return err
	}
	inv, warn, err := core.MakeInvite(d, name, v, *replace)
	if err != nil {
		return err
	}
	printWarnings(warn)
	fmt.Fprintf(os.Stderr, "Works once, until %s. On the new Mac: letin setup, then paste this:\n\n", core.HumanTime(time.Unix(inv.Expires, 0)))
	fmt.Println(inv)
	return nil
}

func relay(d core.Dirs, args []string) error {
	switch {
	case len(args) == 4 && args[0] == "add":
		if _, _, err := net.SplitHostPort(args[2]); err != nil {
			return fmt.Errorf("the address needs a port, such as relay.example.org:7022")
		}
		return core.AddRelay(d, core.RelayConfig{Name: args[1], Address: args[2], Fingerprint: args[3]})
	case len(args) > 0 && (args[0] == "serve" || args[0] == "fingerprint"):
		fs := flag.NewFlagSet("relay", flag.ExitOnError)
		dir := fs.String("dir", "/data", "where the relay keeps its key and its list")
		listen := fs.String("listen", ":7022", "address to listen on")
		fs.Parse(args[1:])
		r, err := core.NewRelay(*dir)
		if err != nil {
			return err
		}
		fmt.Println(r.Fingerprint())
		if args[0] == "fingerprint" {
			return nil
		}
		l, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		return r.Serve(l)
	}
	return fmt.Errorf("usage: letin relay add NAME ADDRESS FINGERPRINT, or letin relay serve")
}
