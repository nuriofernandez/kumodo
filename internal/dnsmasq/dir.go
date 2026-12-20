package dnsmasq

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"
)

var (
	ErrInvalid  = errors.New("invalid")
	ErrConflict = errors.New("conflict")

	errIgnored = errors.New("marked " + ignoreMarker + ", managed outside Kumodo")
)

// userError is a message for the portal that still matches its sentinel with errors.Is.
type userError struct {
	kind error
	msg  string
}

func (e *userError) Error() string { return e.msg }
func (e *userError) Unwrap() error { return e.kind }

func invalidf(format string, a ...any) error {
	return &userError{ErrInvalid, fmt.Sprintf(format, a...)}
}

func conflictf(format string, a ...any) error {
	return &userError{ErrConflict, fmt.Sprintf(format, a...)}
}

const maxFileSize = 1 << 20

// File is one conf file as the portal shows it. Hash identifies the content
// it was read from, so a write never lands on a file changed in between.
type File struct {
	Name       string  `json:"name"`
	Hash       string  `json:"hash"`
	Entries    []Entry `json:"entries"`
	OtherLines int     `json:"other_lines"`
	ReadOnly   string  `json:"read_only,omitempty"` // why it can't be edited
}

type Status struct {
	Dir       string `json:"dir"`
	Available bool   `json:"available"`
	Error     string `json:"error,omitempty"`
	Files     []File `json:"files"`
}

// Dir is a dnsmasq conf-dir. Its methods are safe for concurrent use.
type Dir struct {
	path string
	mu   sync.Mutex
}

func NewDir(path string) *Dir { return &Dir{path: path} }

func (d *Dir) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := Status{Dir: d.path, Files: []File{}}
	if fi, err := os.Stat(d.path); err != nil || !fi.IsDir() {
		st.Error = d.path + " does not exist: is dnsmasq installed?"
		return st
	}
	ents, err := os.ReadDir(d.path)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Available = true
	for _, e := range ents {
		if !ValidName(e.Name()) {
			continue
		}
		_, f, _, err := d.load(e.Name())
		if errors.Is(err, errIgnored) {
			continue
		}
		if err != nil {
			f = File{Name: e.Name(), Entries: []Entry{}, ReadOnly: err.Error()}
		}
		st.Files = append(st.Files, f)
	}
	sort.Slice(st.Files, func(i, j int) bool { return st.Files[i].Name < st.Files[j].Name })
	return st
}

// Put makes the file's entries exactly want, keeping its other lines. hash is
// the File.Hash the caller saw, or "" to create a new file.
func (d *Dir) Put(name, hash string, want []Entry) (File, error) {
	if !ValidName(name) {
		return File{}, invalidf("file name must match [a-z0-9._-]+.conf")
	}
	want, err := normalize(want)
	if err != nil {
		return File{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	// Check the file is still what the caller saw
	cur, f, fi, err := d.load(name)
	exists := !errors.Is(err, fs.ErrNotExist)
	switch {
	case !exists && hash != "":
		return File{}, conflictf("%s was deleted on the home server", name)
	case !exists:
	case err != nil:
		return File{}, conflictf("%s: %v", name, err)
	case hash == "":
		return File{}, conflictf("%s already exists", name)
	case hash != f.Hash:
		return File{}, conflictf("%s changed on the home server, reload and try again", name)
	}

	// Write only on a real change: every write restarts dnsmasq
	out := joinLines(setEntries(splitLines(cur), want))
	if exists && out == cur {
		return f, nil
	}
	if err := d.writeAtomic(name, out, fi); err != nil {
		return File{}, err
	}
	return view(name, out), nil
}

// Delete removes a file holding nothing but entries and blank lines: files
// with other lines may belong to another tool. hash is the File.Hash the
// caller saw. A missing file is not an error.
func (d *Dir) Delete(name, hash string) error {
	if !ValidName(name) {
		return invalidf("file name must match [a-z0-9._-]+.conf")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, f, _, err := d.load(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return conflictf("%s: %v", name, err)
	}
	if hash != f.Hash {
		return conflictf("%s changed on the home server, reload and try again", name)
	}
	if f.OtherLines > 0 {
		return conflictf("%s has %d other lines; remove them on the home server first", name, f.OtherLines)
	}
	return os.Remove(filepath.Join(d.path, name))
}

// load reads a file without following symlinks. An error other than
// fs.ErrNotExist says why the file can't be edited; errIgnored also hides it.
func (d *Dir) load(name string) (string, File, fs.FileInfo, error) {
	p := filepath.Join(d.path, name)
	// Lstat first: opening a FIFO would block, and the file must not be a symlink.
	fi, err := os.Lstat(p)
	if err != nil {
		return "", File{}, nil, err
	}
	if !fi.Mode().IsRegular() {
		return "", File{}, nil, errors.New("not a regular file (symlink?)")
	}
	fh, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrPermission) {
		return "", File{}, nil, errors.New("not readable by the agent")
	}
	if err != nil {
		return "", File{}, nil, err
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, maxFileSize+1))
	switch {
	case err != nil:
		return "", File{}, nil, err
	case len(b) > maxFileSize:
		return "", File{}, nil, errors.New("larger than 1 MiB")
	case !utf8.Valid(b) || strings.ContainsAny(string(b), "\r\x00"):
		return "", File{}, nil, errors.New("not plain UTF-8 text with LF line endings")
	case ignored(splitLines(string(b))):
		return "", File{}, nil, errIgnored
	}
	return string(b), view(name, string(b)), fi, nil
}

func view(name, content string) File {
	lines := splitLines(content)
	sum := sha256.Sum256([]byte(content))
	return File{Name: name, Hash: hex.EncodeToString(sum[:8]), Entries: entriesOf(lines), OtherLines: otherLines(lines)}
}

// writeAtomic replaces the file with a temp file renamed over it, so dnsmasq
// never reads half a file. The rename replaces a symlink rather than following
// it, and load already refused those. old is the file being replaced, nil for
// a new one.
func (d *Dir) writeAtomic(name, content string, old fs.FileInfo) error {
	// A replaced file keeps its mode and owner: it may be another tool's. A new
	// one takes the directory's owner (root on a real install), so none is left
	// owned by the agent's dynamic user, and 0644 so dnsmasq can read it.
	mode := fs.FileMode(0o644)
	if old == nil {
		var err error
		if old, err = os.Stat(d.path); err != nil {
			return err
		}
	} else {
		mode = old.Mode().Perm()
	}
	owner, _ := old.Sys().(*syscall.Stat_t)

	tmp, err := os.CreateTemp(d.path, ".wgf-*.tmp") // a dotfile: dnsmasq skips it
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// Chmod before chown: once the file is root's, the agent may not chmod it.
	err = tmp.Chmod(mode)
	if err == nil && owner != nil {
		err = tmp.Chown(int(owner.Uid), int(owner.Gid))
	}
	if err == nil {
		_, err = tmp.WriteString(content)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(d.path, name))
}
