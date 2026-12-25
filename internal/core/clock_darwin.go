package core

import (
	"time"

	"golang.org/x/sys/unix"
)

// steadyClock counts on while the Mac sleeps, and nobody can set it.
func steadyClock() time.Duration {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &t); err != nil {
		panic(err) // cannot happen; without a clock there must be no access
	}
	return time.Duration(t.Nano())
}

// bootID changes with every restart.
func bootID() string {
	s, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil {
		return ""
	}
	return s
}
