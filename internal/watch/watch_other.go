//go:build !linux

package watch

import "errors"

var errNotLinux = errors.New("watch: needs Linux")

func Install(int) error                                    { return errNotLinux }
func Supervise(int, []string, []string, func(Event)) error { return errNotLinux }
func Leftovers() []string                                  { return nil }
