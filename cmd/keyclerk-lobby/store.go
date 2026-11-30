// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Store keeps the lobby's state as one file, written atomically: a temporary file, fsync, rename, fsync of the
// directory (0036 point 24). It is never part of a backup (point 37). The state holds no clear address and no key.
type Store struct {
	path string
}

// OpenStore opens dir/lobby-state.json. ephemeralOK says the deployer accepts storage that does not survive a restart;
// without it the lobby refuses a directory it cannot show is persistent (point 24): here, one that carries the marker
// file the deployer creates on the persistent volume.
func OpenStore(dir string, ephemeralOK bool) (*Store, error) {
	if !ephemeralOK {
		if _, err := os.Stat(filepath.Join(dir, ".persistent")); err != nil {
			return nil, errors.New("the state directory has no .persistent marker: put it on a persistent volume and " +
				"create the marker, or start with -ephemeral-ok to accept losing pending requests on a restart")
		}
	}
	return &Store{path: filepath.Join(dir, "lobby-state.json")}, nil
}

// Load reads the state into v; a missing file is an empty state.
func (s *Store) Load(v any) error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// Save writes v atomically.
func (s *Store) Save(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.path)
	f, err := os.CreateTemp(dir, ".lobby-state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil { // the rename itself made durable; not possible on every platform
		_ = d.Sync()
		d.Close()
	}
	return nil
}
