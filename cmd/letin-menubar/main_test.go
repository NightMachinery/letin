//go:build darwin

package main

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NightMachinery/letin/internal/core"
)

func TestMenuTexts(t *testing.T) {
	c := func(m string) core.ConnInfo { return core.ConnInfo{Machine: m} }
	until := time.Now().Add(48 * time.Hour)
	for _, x := range []struct {
		s     core.Status
		a, b  string
		count int
	}{
		{core.Status{}, "Access is off", "Nobody can connect", 0},
		{core.Status{Running: true, Until: until, Connections: []core.ConnInfo{c("a")}}, "Access is ending…", "1 connection, from a", 1},
		{core.Status{On: true, Until: until, Relay: "r"}, "Access is on until " + core.HumanTime(until), "No connections", 0},
		{core.Status{On: true, Until: until}, "Access is on until " + core.HumanTime(until) + " (not reachable now)", "No connections", 0},
		{core.Status{On: true, Until: until, Relay: "r", Connections: []core.ConnInfo{c("b"), c("a"), c("b")}}, "", "3 connections, from a, b", 3},
		{core.Status{On: true, Until: until, Relay: "r", Connections: []core.ConnInfo{c("b")}}, "", "1 connection, from b", 1},
	} {
		a, b, n := describe(x.s)
		if (x.a != "" && a != x.a) || b != x.b || n != x.count {
			t.Errorf("%q %q %d", a, b, n)
		}
	}
	if d := os.Getenv("ICONS"); d != "" { // to look at them
		os.WriteFile(d+"/on.png", icon(true), 0o600)
		os.WriteFile(d+"/off.png", icon(false), 0o600)
	}
	if string(icon(true)) == string(icon(false)) || !strings.HasPrefix(string(icon(true)), "\x89PNG") {
		t.Error("icons")
	}
}

func TestStopWinsOverAnUnfinishedAllow(t *testing.T) {
	var mu sync.Mutex
	var ran []string
	started := make(chan struct{}, 10)
	s := &switcher{run: func(ctx context.Context, a ...string) (string, error) {
		if a[0] == "on" {
			started <- struct{}{}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(20 * time.Second): // an offline Mac
			}
		}
		mu.Lock()
		ran = append(ran, a[0])
		mu.Unlock()
		return "", nil
	}}
	allowed := make(chan error, 1)
	go func() { _, err := s.allow(); allowed <- err }()
	<-started
	s.allow() // a second click changes nothing
	began := time.Now()
	if _, err := s.stop(); err != nil || time.Since(began) > time.Second {
		t.Errorf("stop took %s, %v", time.Since(began), err)
	}
	if err := <-allowed; err != nil {
		t.Errorf("a stopped allow showed an error: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(ran, []string{"off"}) {
		t.Errorf("ran %v", ran)
	}
	go s.allow() // and it can be allowed again
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Error("cannot allow after stop")
	}
}
