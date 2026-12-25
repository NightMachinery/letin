package core

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const repoURL = "https://github.com/NightMachinery/letin"

var versionRE = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)

func newer(a, b string) bool {
	x, y := versionRE.FindStringSubmatch(a), versionRE.FindStringSubmatch(b)
	if x == nil {
		return false
	}
	if y == nil {
		return true
	}
	for i := 1; i <= 3; i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	return false
}

// ArchiveName is the release file for one kind of machine.
func ArchiveName(version, goos, arch string) string {
	return fmt.Sprintf("letin_%s_%s_%s.tar.gz", strings.TrimPrefix(version, "v"), goos, arch)
}

// Update installs the latest release, if it is newer. It never runs by itself.
func Update(d Dirs) (string, error) {
	hc := &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if strings.HasPrefix(path.Base(r.URL.Path), "v") && strings.Contains(r.URL.Path, "/releases/tag/") {
			return http.ErrUseLastResponse
		}
		if len(via) > 5 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	resp, err := hc.Get(repoURL + "/releases/latest")
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	v := path.Base(resp.Header.Get("Location"))
	if !versionRE.MatchString(v) {
		return "", errors.New("GitHub did not name a latest release")
	}
	if !newer(v, Version) {
		return "Already up to date (" + Version + ").", nil
	}
	get := func(name string, limit int64) ([]byte, error) {
		r, err := hc.Get(repoURL + "/releases/download/" + v + "/" + name)
		if err != nil {
			return nil, err
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			return nil, fmt.Errorf("%s: %s", name, r.Status)
		}
		return io.ReadAll(io.LimitReader(r.Body, limit))
	}
	name := ArchiveName(v, runtime.GOOS, runtime.GOARCH)
	sums, err := get("SHA256SUMS", 1<<16)
	if err != nil {
		return "", err
	}
	b, err := get(name, 100<<20)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	if !strings.Contains(string(sums), hex.EncodeToString(sum[:])+"  "+name+"\n") {
		return "", errors.New("the download does not match its checksum; nothing was changed")
	}
	dir, err := os.MkdirTemp("", "letin-update-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	names, err := unpack(b, dir)
	if err != nil {
		return "", err
	}
	if err := replacePrograms(names, dir, filepath.Dir(selfPath())); err != nil {
		return "", err
	}
	msg := "Updated to " + v + "."
	if runtime.GOOS == "darwin" {
		if on, _ := jobLoaded(labelMenu); on {
			launchctl("kickstart", "-k", launchDomain()+"/"+labelMenu)
		}
		if s := GetStatus(d); s.On && s.Running {
			if len(s.Connections) > 0 {
				msg += " Someone is connected, so access keeps using the old version until it is next turned off."
			} else if err := launchctl("kickstart", "-k", launchDomain()+"/"+labelAgent); err != nil {
				return msg, err
			}
		}
	}
	return msg, nil
}

// unpack writes only the two known programs, whatever else the archive holds.
func unpack(b []byte, dir string) ([]string, error) {
	z, err := gzip.NewReader(strings.NewReader(string(b)))
	if err != nil {
		return nil, err
	}
	var names []string
	t := tar.NewReader(z)
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		n := path.Base(h.Name)
		if h.Typeflag != tar.TypeReg || (n != "letin" && n != "letin-menubar") {
			continue
		}
		f, err := os.OpenFile(filepath.Join(dir, n), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
		if err != nil {
			return nil, err
		}
		_, err = io.Copy(f, t) // the archive's checksum was right, so its sizes are too
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	for _, n := range programs() {
		if !contains(names, n) {
			return nil, errors.New("the archive lacks " + n + "; nothing was changed")
		}
	}
	return names, nil
}
