package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Every key letin makes is ECDSA P-384: supported by the SSH that ships with
// every macOS and Linux in use, with a wider margin than the 256-bit curves.
const keyAlgo = ssh.KeyAlgoECDSA384

// loadOrCreateKey reads a private key, making it first if it is missing.
func loadOrCreateKey(path, comment string) (ssh.Signer, error) {
	if !exists(path) {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(k, comment)
		if err != nil {
			return nil, err
		}
		if err := writeFile(path, pem.EncodeToMemory(block)); err != nil {
			return nil, err
		}
	}
	return loadKey(path)
}

func loadKey(path string) (ssh.Signer, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

func KeyLine(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func parseKeyLine(s string) (ssh.PublicKey, error) {
	k, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(s)))
	if err != nil {
		return nil, errors.New("not an SSH public key")
	}
	if len(opts) > 0 || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("expected one plain public key, without options")
	}
	return k, nil
}

func sameKey(a, b ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), b.Marshal()) }

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // never fails; the runtime aborts instead
	return b
}

// The details a new Mac sends back (its user name and its identity key) pass
// through the relays. They are sealed with the invite's secret, which the
// relays never see, so a relay can neither read them nor put its own key there.
func sealer(secret []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, secret, nil, "letin enrollment v1", 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

func seal(secret, plain []byte, name string) ([]byte, error) {
	a, err := sealer(secret)
	if err != nil {
		return nil, err
	}
	return a.Seal(nil, nil, plain, []byte(name)), nil
}

func unseal(secret, sealed []byte, name string) ([]byte, error) {
	a, err := sealer(secret)
	if err != nil {
		return nil, err
	}
	return a.Open(nil, nil, sealed, []byte(name))
}
