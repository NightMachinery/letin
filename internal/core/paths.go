// Package core holds everything letin does: the relay, the Mac that lets
// others in, and the machines that visit it.
package core

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Version is set at build time.
var Version = "dev"

// Dirs says where letin keeps its files. LETIN_DIR puts everything in one
// directory, for tests and for trying a second setup beside the first.
type Dirs struct {
	Config string // settings and keys
	State  string // end time, log, control socket
}

func UserDirs() Dirs {
	if d := os.Getenv("LETIN_DIR"); d != "" {
		return Dirs{filepath.Join(d, "config"), filepath.Join(d, "state")}
	}
	home, _ := os.UserHomeDir()
	return Dirs{filepath.Join(home, ".config", "letin"), filepath.Join(home, ".local", "state", "letin")}
}

func (d Dirs) Ensure() error {
	for _, p := range []string{d.Config, d.State} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(p, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func (d Dirs) conf(name string) string  { return filepath.Join(d.Config, name) }
func (d Dirs) state(name string) string { return filepath.Join(d.State, name) }

// writeFile replaces a file in one step, readable by its owner only.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // created 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'))
}

// readJSON leaves v alone when the file does not exist.
func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }
