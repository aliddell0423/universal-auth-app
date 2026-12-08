package filecrypt

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

var reservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"CONIN$": true, "CONOUT$": true, "CLOCK$": true,
	"COM0": true, "COM1": true, "COM2": true, "COM3": true, "COM4": true,
	"COM5": true, "COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"COM¹": true, "COM²": true, "COM³": true,
	"LPT0": true, "LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true,
	"LPT5": true, "LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
	"LPT¹": true, "LPT²": true, "LPT³": true,
}

func unsafePath(name, reason string) error {
	return fmt.Errorf("%w: %q: %s", ErrUnsafePath, name, reason)
}

func validateComponent(c string) error {
	switch c {
	case "", ".", "..":
		return unsafePath(c, "empty or relative component")
	}
	if len(c) > MaxNameLength {
		return unsafePath(c, "component too long")
	}
	if !utf8.ValidString(c) {
		return unsafePath(c, "invalid UTF-8")
	}
	for _, r := range c {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError || strings.ContainsRune(`<>:"/\|?*`, r) {
			return unsafePath(c, "forbidden character")
		}
	}
	if last := c[len(c)-1]; last == '.' || last == ' ' {
		return unsafePath(c, "trailing dot or space")
	}
	stem := c
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	stem = strings.TrimRight(stem, " ")
	if reservedNames[strings.ToUpper(stem)] {
		return unsafePath(c, "reserved device name")
	}
	return nil
}

func validatePath(name string, lim limits) ([]string, error) {
	if name == "" {
		return nil, unsafePath(name, "empty path")
	}
	if len(name) > lim.maxPathLength {
		return nil, unsafePath(name, "path too long")
	}
	if strings.HasPrefix(name, "/") {
		return nil, unsafePath(name, "absolute path")
	}
	if strings.ContainsRune(name, '\\') {
		return nil, unsafePath(name, "backslash")
	}
	comps := strings.Split(name, "/")
	if len(comps) > lim.maxDepth {
		return nil, unsafePath(name, "path too deep")
	}
	for _, c := range comps {
		if err := validateComponent(c); err != nil {
			return nil, fmt.Errorf("%w (in %q)", err, name)
		}
	}
	return comps, nil
}

func foldKey(name string) string {
	return strings.ToLower(strings.ToUpper(name))
}

type pathSet struct {
	lim       limits
	entries   int
	bytes     int64
	kinds     map[string]bool
	root      string
	rootIsDir bool
}

func newPathSet(lim limits) *pathSet {
	return &pathSet{lim: lim, kinds: make(map[string]bool)}
}

func (s *pathSet) add(name string, isDir bool, size int64) error {
	comps, err := validatePath(name, s.lim)
	if err != nil {
		return err
	}
	if size < 0 || (isDir && size != 0) {
		return fmt.Errorf("%w: invalid size for %q", ErrInvalidFormat, name)
	}
	if s.entries >= s.lim.maxEntries {
		return fmt.Errorf("%w: more than %d entries", ErrLimitExceeded, s.lim.maxEntries)
	}
	if size > s.lim.maxBytes-s.bytes {
		return fmt.Errorf("%w: more than %d expanded bytes", ErrLimitExceeded, s.lim.maxBytes)
	}
	key := foldKey(name)
	if s.entries == 0 {
		if len(comps) != 1 {
			return unsafePath(name, "first entry must be the archive root")
		}
		s.root = name
		s.rootIsDir = isDir
	} else {
		if !s.rootIsDir {
			return unsafePath(name, "file archive contains extra entries")
		}
		if len(comps) < 2 || comps[0] != s.root {
			return unsafePath(name, "entry outside archive root")
		}
		parent := foldKey(strings.Join(comps[:len(comps)-1], "/"))
		if parentIsDir, ok := s.kinds[parent]; !ok || !parentIsDir {
			return unsafePath(name, "parent directory missing or not a directory")
		}
	}
	if _, ok := s.kinds[key]; ok {
		return unsafePath(name, "duplicate or case-colliding entry")
	}
	s.kinds[key] = isDir
	s.entries++
	s.bytes += size
	return nil
}
