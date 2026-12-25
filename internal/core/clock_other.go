//go:build !darwin

package core

import "time"

// Access is only ever given on a Mac; these let the relay build elsewhere.
var began = time.Now()

func steadyClock() time.Duration { return time.Since(began) }
func bootID() string             { return "" }
