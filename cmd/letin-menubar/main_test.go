//go:build darwin

package main

import (
	"os"
	"strings"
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
