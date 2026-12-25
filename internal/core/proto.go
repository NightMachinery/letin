package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// The relay speaks SSH with three kinds of user and a few requests of its own.
const (
	userJoin  = "join"  // password: a relay code; may only enroll
	userMac   = "mac"   // key: a registered Mac; receives visits
	userVisit = "visit" // key: a visitor or an admin

	reqEnroll = "enroll@letin"
	reqHello  = "hello@letin"
	reqInvite = "invite@letin"
	reqList   = "list@letin"
	reqRemove = "remove@letin"
	reqGrant  = "grant@letin"
	reqPing   = "ping@letin"

	chanVisit = "visit@letin"  // relay to Mac
	chanDial  = "direct-tcpip" // visitor to relay, as `ssh -J` would send it

	versionString = "SSH-2.0-letin"

	pingEvery   = 20 * time.Second
	pingTimeout = 15 * time.Second
	dialTimeout = 12 * time.Second
	maxPayload  = 32 << 10
)

type enrollMsg struct {
	TunnelKey string `json:"tunnel_key"`
	Sealed    []byte `json:"sealed"`
}

type helloMsg struct {
	Until int64 `json:"until"`
}

type helloReply struct {
	Now int64 `json:"now"`
}

type inviteMsg struct {
	Name     string   `json:"name"`
	CodeHash string   `json:"code_hash"`
	Visitors []string `json:"visitors"`
	Expires  int64    `json:"expires"`
	Replace  bool     `json:"replace"`
}

type grantMsg struct {
	Name     string   `json:"name"`
	Visitors []string `json:"visitors"`
}

type removeMsg struct {
	Name string `json:"name"`
}

// ListEntry is one Mac or open invite, as a relay knows it.
type ListEntry struct {
	Name     string `json:"name"`
	Invite   bool   `json:"invite,omitempty"`
	Expires  int64  `json:"expires,omitempty"`
	Online   bool   `json:"online,omitempty"`
	Until    int64  `json:"until,omitempty"`
	LastSeen int64  `json:"last_seen,omitempty"`
	Sealed   []byte `json:"sealed,omitempty"`
}

type errReply struct {
	Error string `json:"error"`
}

// call sends one request and decodes the answer.
func call(c ssh.Conn, req string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	ok, rep, err := request(c, req, b)
	if err != nil {
		return err
	}
	if !ok {
		var e errReply
		if json.Unmarshal(rep, &e) == nil && e.Error != "" {
			return errors.New(printable(e.Error))
		}
		return errors.New("the relay refused the request")
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(rep, out)
}

// request is SendRequest with a time limit; a silent peer closes the connection.
func request(c ssh.Conn, name string, payload []byte) (bool, []byte, error) {
	t := time.AfterFunc(pingTimeout, func() { c.Close() })
	defer t.Stop()
	return c.SendRequest(name, true, payload)
}

// keepAlive closes the connection once the other side stops answering.
func keepAlive(c ssh.Conn, done <-chan struct{}) {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			if _, _, err := request(c, reqPing, nil); err != nil {
				c.Close()
				return
			}
		}
	}
}

var clientAlgos = ssh.Config{
	KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeECDHP384},
	Ciphers:      []string{ssh.CipherAES256GCM, ssh.CipherChaCha20Poly1305},
}

type relayConn struct {
	ssh.Conn
	chans <-chan ssh.NewChannel
	done  chan struct{} // closed when the connection is gone
}

var errWrongRelay = errors.New("the server's identity is not the one expected; not connecting")

// dialRelay connects to a relay and checks its identity before anything else.
func dialRelay(addr, fingerprint, user string, auth ssh.AuthMethod) (*relayConn, error) {
	nc, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, err
	}
	nc.SetDeadline(time.Now().Add(dialTimeout))
	wrong := false
	c, chans, reqs, err := ssh.NewClientConn(nc, addr, &ssh.ClientConfig{
		Config:            clientAlgos,
		User:              user,
		Auth:              []ssh.AuthMethod{auth},
		HostKeyAlgorithms: []string{keyAlgo},
		ClientVersion:     versionString,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			if ssh.FingerprintSHA256(k) != fingerprint {
				wrong = true
				return errWrongRelay
			}
			return nil
		},
	})
	if err != nil {
		nc.Close()
		if wrong {
			return nil, errWrongRelay
		}
		return nil, err
	}
	nc.SetDeadline(time.Time{})
	r := &relayConn{Conn: c, chans: chans, done: make(chan struct{})}
	go func() {
		for q := range reqs { // answers pings; the relay asks nothing else
			q.Reply(q.Type == reqPing, nil)
		}
	}()
	go func() { c.Wait(); close(r.done) }()
	return r, nil
}

type duplex interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// splice copies both ways until both sides are finished.
func splice(a, b duplex) {
	var wg sync.WaitGroup
	cp := func(dst, src duplex) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		dst.CloseWrite()
		if err != nil {
			dst.Close()
			src.Close()
		}
	}
	wg.Add(2)
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

func plainErr(format string, a ...any) []byte {
	b, _ := json.Marshal(errReply{fmt.Sprintf(format, a...)})
	return b
}
