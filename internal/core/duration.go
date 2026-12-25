package core

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultAccess = 24 * time.Hour
	MaxAccess     = 30 * 24 * time.Hour
	minAccess     = time.Minute
)

var durRE = regexp.MustCompile(`^(\d+)(m|min|mins|minute|minutes|h|hour|hours|d|day|days|w|week|weeks)`)

func init() { durRE.Longest() } // "hours", not "h" and a rest

// ParseDuration reads 90m, 2h, 2d, 1w, 1d12h, "2 days" and "a day".
func ParseDuration(s string) (time.Duration, error) {
	in := s
	s = strings.ToLower(strings.Join(strings.Fields(s), ""))
	for _, p := range []string{"for", "an", "a"} {
		if r, ok := strings.CutPrefix(s, p); ok {
			s = r
			if p != "for" {
				s = "1" + r
				break
			}
		}
	}
	var total time.Duration
	for s != "" {
		m := durRE.FindStringSubmatch(s)
		if m == nil {
			return 0, fmt.Errorf("I cannot read %q as a length of time; try 2h, 2d or 1w", in)
		}
		n, err := strconv.Atoi(m[1])
		if err != nil || n > 100000 {
			return 0, fmt.Errorf("%q is too long", in)
		}
		unit := map[byte]time.Duration{'m': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}[m[2][0]]
		total += time.Duration(n) * unit
		s = s[len(m[0]):]
	}
	if total < minAccess {
		return 0, fmt.Errorf("the shortest time is 1 minute")
	}
	return total, nil
}

func ParseAccess(s string) (time.Duration, error) {
	d, err := ParseDuration(s)
	if err == nil && d > MaxAccess {
		return 0, fmt.Errorf("the longest time is 30 days; you can always turn it on again")
	}
	return d, err
}

// HumanDuration is short and rounded: "2 days", "3 h 10 min", "under a minute".
func HumanDuration(d time.Duration) string {
	d = d.Round(time.Minute)
	days, h, m := int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60
	plural := "s"
	if days == 1 {
		plural = ""
	}
	switch {
	case d < time.Minute:
		return "under a minute"
	case days > 0 && h > 0:
		return fmt.Sprintf("%d day%s %d h", days, plural, h)
	case days > 0:
		return fmt.Sprintf("%d day%s", days, plural)
	case h > 0 && m > 0:
		return fmt.Sprintf("%d h %d min", h, m)
	case h > 0:
		return fmt.Sprintf("%d h", h)
	}
	return fmt.Sprintf("%d min", m)
}

func HumanTime(t time.Time) string {
	t = t.Local()
	y1, m1, d1 := t.Date()
	y2, m2, d2 := time.Now().Date()
	if y1 == y2 && m1 == m2 && d1 == d2 {
		return "today " + t.Format("15:04")
	}
	return t.Format("Mon 2 Jan, 15:04")
}
