package core

import "time"

const fileBudget = "budget.json"

// budget measures how long a period of access has really lasted, awake or
// asleep, whatever the wall clock says. So setting the clock back does not
// extend access. It only ever ends access earlier than the wall clock would.
//
// The clock behind it starts anew at every restart of the Mac. The time left is
// therefore written down every minute, and carried over from there.
type budget struct {
	Since time.Time     `json:"since"` // tells which period this belongs to
	Boot  string        `json:"boot"`
	At    time.Duration `json:"at"` // the clock when Left was right
	Left  time.Duration `json:"left"`
}

func openBudget(d Dirs, a Access) budget {
	left := min(a.Until.Sub(a.Since), time.Until(a.Until.Round(0)))
	var b budget
	if readJSON(d.state(fileBudget), &b) == nil && b.Since.Equal(a.Since) {
		if b.Boot == bootID() {
			return b
		}
		left = min(left, b.Left)
	}
	b = budget{Since: a.Since, Boot: bootID(), At: steadyClock(), Left: left}
	b.save(d)
	return b
}

func (b budget) left() time.Duration { return b.Left - (steadyClock() - b.At) }

func (b *budget) save(d Dirs) {
	b.Left, b.At = b.left(), steadyClock()
	writeJSON(d.state(fileBudget), b)
}

// spent reports whether the period's time was used up before.
func spent(d Dirs, a Access) bool {
	var b budget
	return readJSON(d.state(fileBudget), &b) == nil && b.Since.Equal(a.Since) &&
		(b.Left <= 0 || b.Boot == bootID() && b.left() <= 0)
}
