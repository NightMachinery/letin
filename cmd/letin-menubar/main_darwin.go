// letin-menubar shows in the menu bar whether access is on. It runs the letin
// command for every action, so it holds no logic and no secrets of its own.
package main

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"fyne.io/systray"

	"github.com/NightMachinery/letin/internal/core"
)

func main() { systray.Run(ready, nil) }

func ready() {
	onIcon, offIcon := icon(true), icon(false)
	systray.SetTemplateIcon(offIcon, offIcon)
	state := systray.AddMenuItem("", "")
	state.Disable()
	conns := systray.AddMenuItem("", "")
	conns.Disable()
	systray.AddSeparator()
	allow := systray.AddMenuItem("Allow for a day from now", "")
	stop := systray.AddMenuItem("Stop", "End access and every open connection")
	systray.AddSeparator()
	hide := systray.AddMenuItem("Hide this icon", "To show it again: letin menubar on")

	dirs := core.UserDirs()
	var mu sync.Mutex
	last := ""
	show := func() {
		mu.Lock()
		defer mu.Unlock()
		s := core.GetStatus(dirs)
		text, who, n := describe(s)
		key := fmt.Sprint(text, who, n, s.On, s.Running)
		if key == last {
			return
		}
		last = key
		state.SetTitle(text)
		conns.SetTitle(who)
		if s.On || s.Running { // closed only when it surely is
			systray.SetTemplateIcon(onIcon, onIcon)
			stop.Enable()
		} else {
			systray.SetTemplateIcon(offIcon, offIcon)
			stop.Disable()
		}
		systray.SetTooltip("letin: " + text)
		if n > 0 {
			systray.SetTitle(fmt.Sprint(n))
		} else {
			systray.SetTitle("")
		}
	}
	say := func(text string) {
		mu.Lock()
		defer mu.Unlock()
		last = "" // so that show replaces it
		state.SetTitle(text)
		stop.Enable()
	}
	sw := &switcher{run: letin}
	// The menu drops a click that nobody is waiting for, so each item has a
	// listener that never does the work itself.
	onClick(allow, func() {
		say("Turning on…")
		if out, err := sw.allow(); err != nil {
			go alert(out)
		}
		show()
	})
	onClick(stop, func() {
		say("Stopping…")
		if out, err := sw.stop(); err != nil {
			go alert("Access may still be on. " + out)
		}
		show()
	})
	onClick(hide, func() {
		letin(context.Background(), "menubar", "off")
		systray.Quit()
	})
	go func() {
		for ; ; time.Sleep(3 * time.Second) {
			show()
		}
	}()
}

func onClick(m *systray.MenuItem, f func()) {
	go func() {
		for range m.ClickedCh {
			go f()
		}
	}()
}

// switcher runs one command at a time. Stop does not wait for an allow that is
// still under way: it ends it, and then turns access off.
type switcher struct {
	run func(ctx context.Context, args ...string) (string, error)

	turn   sync.Mutex // held while deciding, and by stop until access is off
	cancel context.CancelFunc
	done   chan struct{}
}

func (s *switcher) allow() (string, error) {
	s.turn.Lock()
	if s.done != nil {
		select {
		case <-s.done:
		default: // clicked twice
			s.turn.Unlock()
			return "", nil
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.cancel, s.done = cancel, done
	s.turn.Unlock()
	defer close(done)
	defer cancel()
	out, err := s.run(ctx, "on", "1d")
	if ctx.Err() != nil {
		return "", nil // stopped on purpose
	}
	return out, err
}

func (s *switcher) stop() (string, error) {
	s.turn.Lock()
	defer s.turn.Unlock()
	if s.done != nil {
		s.cancel()
		<-s.done
	}
	return s.run(context.Background(), "off")
}

// describe returns the two status lines and the number of connections.
func describe(s core.Status) (text, who string, n int) {
	if !s.On && !s.Running {
		return "Access is off", "Nobody can connect", 0
	}
	text = "Access is on until " + core.HumanTime(s.Until)
	if !s.On {
		text = "Access is ending…"
	} else if s.Relay == "" {
		text += " (not reachable now)"
	}
	n = len(s.Connections)
	if n == 0 {
		return text, "No connections", 0
	}
	var from []string
	for _, c := range s.Connections {
		if !slices.Contains(from, c.Machine) {
			from = append(from, c.Machine)
		}
	}
	slices.Sort(from)
	p := "s"
	if n == 1 {
		p = ""
	}
	return text, fmt.Sprintf("%d connection%s, from %s", n, p, strings.Join(from, ", ")), n
}

func letin(ctx context.Context, args ...string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return err.Error(), err
	}
	out, err := exec.CommandContext(ctx, filepath.Join(filepath.Dir(self), "letin"), args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func alert(text string) {
	exec.Command("/usr/bin/osascript",
		"-e", "on run argv", "-e", `display alert "letin" message (item 1 of argv)`, "-e", "end run", text).Run()
}

// icon draws a door: open and filled while access is on, a closed outline
// while it is off. macOS colours it to suit the menu bar.
func icon(on bool) []byte {
	const size, scale = 36, 4
	in := func(x, y float64) bool { // in a 36 by 36 square
		frame := x >= 7 && x < 29 && y >= 3 && y < 33
		inner := x >= 10 && x < 26 && y >= 6 && y < 33
		floor := x >= 3 && x < 33 && y >= 30 && y < 33
		knob := (x-21.5)*(x-21.5)+(y-19)*(y-19) < 4.5
		if on {
			leaf := x >= 10 && x < 20 && y >= 6+(x-10)*0.45 && y < 33 // swung open
			return frame && !inner || floor || leaf
		}
		return frame && !inner || floor || knob
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	for y := range size {
		for x := range size {
			hits := 0
			for i := range scale * scale {
				if in(float64(x)+(float64(i%scale)+.5)/scale, float64(y)+(float64(i/scale)+.5)/scale) {
					hits++
				}
			}
			img.SetNRGBA(x, y, color.NRGBA{A: uint8(255 * hits / (scale * scale))})
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}
