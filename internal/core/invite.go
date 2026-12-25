package core

import (
	"bytes"
	"compress/flate"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

const invitePrefix = "letin1-"

// Invite is what the visitor's side hands to a new Mac as one pasted string.
type Invite struct {
	Name     string        `json:"n"`
	Relays   []InviteRelay `json:"r"`
	Visitors []InviteKey   `json:"v"`
	Code     []byte        `json:"c"` // registers one Mac, once
	Secret   []byte        `json:"s"` // never sent to a relay
	Expires  int64         `json:"e"`
}

type InviteRelay struct {
	Name        string `json:"n"`
	Address     string `json:"a"`
	Fingerprint string `json:"f"`
}

type InviteKey struct {
	Name string `json:"n"`
	Key  string `json:"k"`
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

func checkName(s string) error {
	if !nameRE.MatchString(s) {
		return fmt.Errorf("%q is not a usable name: lowercase letters, digits and dashes only, up to 31", s)
	}
	return nil
}

func (i Invite) String() string {
	j, _ := json.Marshal(i)
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, flate.BestCompression)
	w.Write(j)
	w.Close()
	sum := sha256.Sum256(z.Bytes())
	return invitePrefix + base64.RawURLEncoding.EncodeToString(append(sum[:4:4], z.Bytes()...))
}

func ParseInvite(s string) (Invite, error) {
	var i Invite
	s = strings.Join(strings.Fields(s), "") // a terminal may have wrapped it
	b64, ok := strings.CutPrefix(s, invitePrefix)
	if !ok {
		return i, errors.New("this is not a letin invite: it should start with " + invitePrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil || len(b) < 5 {
		return i, errors.New("the invite is damaged; copy it again, all of it")
	}
	if sum := sha256.Sum256(b[4:]); !bytes.Equal(sum[:4], b[:4]) {
		return i, errors.New("the invite is incomplete; copy it again, all of it")
	}
	j, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(b[4:])), 64<<10))
	if err != nil {
		return i, errors.New("the invite is damaged; copy it again, all of it")
	}
	if err := json.Unmarshal(j, &i); err != nil {
		return i, errors.New("the invite is damaged; copy it again, all of it")
	}
	if err := checkName(i.Name); err != nil {
		return i, err
	}
	if len(i.Relays) == 0 || len(i.Visitors) == 0 || len(i.Code) < 16 || len(i.Secret) < 16 {
		return i, errors.New("the invite lacks a relay, a key or its code")
	}
	for _, r := range i.Relays {
		if err := checkName(r.Name); err != nil {
			return i, err
		}
	}
	for _, v := range i.Visitors {
		if err := checkName(v.Name); err != nil {
			return i, err
		}
		if _, err := parseKeyLine(v.Key); err != nil {
			return i, fmt.Errorf("key of %s: %w", v.Name, err)
		}
	}
	return i, nil
}

func (i Invite) Expired() bool { return time.Now().Unix() > i.Expires }

// relayCode differs per relay, so a relay that sees its own code cannot use it
// to register a machine at another relay.
func relayCode(code []byte, fingerprint string) string {
	m := hmac.New(sha256.New, code)
	m.Write([]byte("letin relay code v1 " + fingerprint))
	return hex.EncodeToString(m.Sum(nil))
}

func hashCode(code string) string {
	h := sha256.Sum256([]byte(code))
	return hex.EncodeToString(h[:])
}
