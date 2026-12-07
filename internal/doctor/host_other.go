//go:build !linux

package doctor

import "errors"

// guardpm only runs on Linux (spec D1); these exist so the package still
// builds elsewhere and doctor can say so clearly.

func (realHost) KernelRelease() string { return "" }

func (realHost) LandlockABI() (int, error) { return 0, errors.New("Landlock is Linux-only") }
