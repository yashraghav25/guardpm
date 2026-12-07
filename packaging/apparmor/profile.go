// Package apparmor embeds guardpm's AppArmor profile, so `guardpm setup`
// installs exactly the file reviewed in this folder (spec D18). There is one
// source of truth: the guardpm-bwrap file next to this one.
package apparmor

import _ "embed"

// Profile is the guardpm-bwrap profile, byte for byte.
//
//go:embed guardpm-bwrap
var Profile string

// Name is the profile's name, and its file name under /etc/apparmor.d.
const Name = "guardpm-bwrap"

// TestedBwrapPath is the bubblewrap path the profile names, as tested in CI
// (M3 run 2, and every CI run since M5b).
const TestedBwrapPath = "/usr/bin/bwrap"

// AttachmentLine is the profile line that names the bwrap binary. setup
// rewrites only the path in it when bubblewrap lives somewhere else.
const AttachmentLine = "profile guardpm-bwrap /usr/bin/bwrap flags=(unconfined) {"
