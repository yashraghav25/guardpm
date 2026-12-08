//go:build !linux

package landlock

import "errors"

var errNotLinux = errors.New("landlock: needs Linux")

// ABI fails: Landlock is Linux-only.
func ABI() (int, error) { return 0, errNotLinux }

// Restrict fails: guardpm never runs a script it can't restrict.
func Restrict(Rules) (Applied, error) { return Applied{}, errNotLinux }
