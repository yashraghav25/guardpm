//go:build !linux

package decoy

import "errors"

// Watcher needs inotify: Linux only.
type Watcher struct{}

// Watch fails: guardpm never runs a script it can't watch.
func Watch(map[string]Home, func()) (*Watcher, error) {
	return nil, errors.New("decoy watcher: needs Linux")
}

// Stop returns nothing.
func (*Watcher) Stop() ([]Touch, error) { return nil, errors.New("decoy watcher: needs Linux") }
