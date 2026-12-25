package core

import (
	"strings"
	"testing"
	"time"
)

func TestDurations(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"2h": 2 * time.Hour, "2d": 48 * time.Hour, "1w": 7 * 24 * time.Hour, "90m": 90 * time.Minute,
		"1d12h": 36 * time.Hour, "2 days": 48 * time.Hour, "for 2 hours": 2 * time.Hour, "a day": 24 * time.Hour,
		"an hour": time.Hour, "30d": MaxAccess, "for a week": 7 * 24 * time.Hour,
	} {
		if got, err := ParseAccess(in); err != nil || got != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "31d", "0h", "2", "h", "-2h", "2x", "99999999999999999999d", "tomorrow"} {
		if got, err := ParseAccess(in); err == nil {
			t.Errorf("%q was read as %v", in, got)
		}
	}
}

func TestInviteRoundTripAndDamage(t *testing.T) {
	k, _ := loadOrCreateKey(t.TempDir()+"/k", "")
	i := Invite{Name: "her-mac", Code: randomBytes(24), Secret: randomBytes(32), Expires: time.Now().Add(time.Hour).Unix(),
		Relays: []InviteRelay{{"a", "1.2.3.4:1", "SHA256:x"}}, Visitors: []InviteKey{{"m", KeyLine(k.PublicKey())}}}
	s := i.String()
	if len(s) > 900 {
		t.Errorf("invite is %d characters", len(s))
	}
	got, err := ParseInvite(" " + s[:50] + "\n  " + s[50:] + "\n")
	if err != nil || got.String() != s {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "x", s[:len(s)-3], s[:30] + "A" + s[31:], strings.Replace(s, "letin1-", "letin2-", 1)} {
		if bad == s {
			continue
		}
		if _, err := ParseInvite(bad); err == nil {
			t.Errorf("accepted a damaged invite %.20q", bad)
		}
	}
}

func TestSealIsBoundToNameAndSecret(t *testing.T) {
	sec := randomBytes(32)
	b, _ := seal(sec, []byte("hi"), "a")
	if p, err := unseal(sec, b, "a"); err != nil || string(p) != "hi" {
		t.Fatal(err)
	}
	if _, err := unseal(sec, b, "b"); err == nil {
		t.Error("opened under another name")
	}
	if _, err := unseal(randomBytes(32), b, "a"); err == nil {
		t.Error("opened with another secret")
	}
}

func TestVisitsGroupPerMachine(t *testing.T) {
	now := time.Unix(1e9, 0)
	var log []string
	v := newVisits(func(m string, _ time.Time) { log = append(log, "start "+m) },
		func(m string, x visit) { log = append(log, "end "+m+" "+x.Last.Sub(x.Start).String()) })
	v.now = func() time.Time { return now }
	for range 100 { // a hundred agent commands are one visit
		v.connect("laptop")
		now = now.Add(time.Minute)
		v.disconnect("laptop")
	}
	v.connect("desktop") // another machine counts separately
	v.disconnect("desktop")
	now = now.Add(29 * time.Minute)
	v.sweep(false)
	v.connect("laptop") // still the same visit
	v.disconnect("laptop")
	now = now.Add(31 * time.Minute)
	v.sweep(false)
	v.connect("laptop")
	v.sweep(true)
	want := "start laptop|start desktop|end desktop 0s|end laptop 2h9m0s|start laptop|end laptop 0s"
	got := strings.Join(log, "|")
	alt := "start laptop|start desktop|end laptop 2h9m0s|end desktop 0s|start laptop|end laptop 0s" // order of a map
	if got != want && got != alt {
		t.Error(got)
	}
}

func TestVersions(t *testing.T) {
	if !newer("v0.10.0", "v0.9.9") || newer("v0.1.0", "v0.1.0") || newer("v0.1.0", "v0.2.0") || !newer("v0.1.0", "dev") || newer("latest", "v0.1.0") {
		t.Error("wrong order")
	}
}

func TestAccessIsOffWhenDamagedOrFarAway(t *testing.T) {
	d := Dirs{t.TempDir(), t.TempDir()}
	writeFile(d.state(fileAccess), []byte("{broken"))
	if LoadAccess(d).On() {
		t.Error("damaged file means on")
	}
	writeJSON(d.state(fileAccess), Access{Until: time.Now().Add(400 * 24 * time.Hour)})
	if LoadAccess(d).On() {
		t.Error("an end time beyond the maximum was accepted")
	}
}
