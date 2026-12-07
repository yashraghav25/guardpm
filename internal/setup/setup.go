// Package setup implements `guardpm setup`, guardpm's only privileged
// command (spec D18, milestone M5b).
//
// On hosts that restrict unprivileged user namespaces (Ubuntu 23.10+, with
// kernel.apparmor_restrict_unprivileged_userns=1), bubblewrap can't build a
// sandbox until an AppArmor profile grants it the `userns` permission. setup
// installs that one profile and nothing else:
//
//   - it writes exactly one file, at a fixed path (ProfilePath); no input
//     can point it anywhere else
//   - it runs exactly one program, apparmor_parser
//   - it validates the profile before writing, writes atomically, and rolls
//     back if loading fails
//   - it prints what it will do before doing it
package setup

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"

	"github.com/yashraghav25/guardpm/packaging/apparmor"
)

const (
	// ProfilePath is the only file setup ever writes or removes.
	ProfilePath = "/etc/apparmor.d/" + apparmor.Name

	restrictSysctl  = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
	apparmorEnabled = "/sys/module/apparmor/parameters/enabled"
)

// System is everything setup needs from the machine, so every path through
// it can be unit-tested without root.
type System interface {
	GOOS() string
	Geteuid() int
	Executable() (string, error)
	ReadFile(path string) ([]byte, error)
	Lstat(path string) (fs.FileInfo, error)
	LookPath(name string) (string, error)
	EvalSymlinks(path string) (string, error)
	// WriteFileAtomic replaces path with data in one step (temp file + rename).
	WriteFileAtomic(path string, data []byte, perm fs.FileMode) error
	Remove(path string) error
	// Run executes a program with stdin, returning stdout and stderr.
	Run(name, stdin string, args ...string) (stdout, stderr string, err error)
}

// Options are the command-line choices.
type Options struct {
	Uninstall bool
}

// Run carries out `guardpm setup` and reports progress on out. A non-nil
// error is a refusal or failure the caller should show and exit 2 on; in
// every such case nothing was changed, or the previous state was restored.
func Run(sys System, opt Options, out io.Writer) error {
	if goos := sys.GOOS(); goos != "linux" {
		return fmt.Errorf("guardpm runs on Linux only, not %s (spec D1)", goos)
	}
	if opt.Uninstall {
		return uninstall(sys, out)
	}
	return install(sys, out)
}

func install(sys System, out io.Writer) error {
	if reason, ok := needed(sys); !ok {
		fmt.Fprintf(out, "Not needed: %s.\nNothing was changed.\n", reason)
		if fi, err := sys.Lstat(ProfilePath); err == nil && fi.Mode().IsRegular() {
			fmt.Fprintf(out, "(%s is still installed from an earlier run; remove it with `sudo guardpm setup --uninstall` if you like.)\n", ProfilePath)
		}
		return nil
	}
	if err := requireRoot(sys, "setup"); err != nil {
		return err
	}
	bwrap, err := findBwrap(sys)
	if err != nil {
		return err
	}
	profile := profileFor(bwrap)
	parser, err := findParser(sys)
	if err != nil {
		return err
	}
	prev, existed, err := existing(sys)
	if err != nil {
		return err
	}

	state := ""
	switch {
	case existed && string(prev) == profile:
		state = "  (already installed and identical; it will just be reloaded)"
	case existed:
		state = "  (replacing an existing, different file)"
	}
	fmt.Fprintf(out, "This host restricts unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns=1),\n")
	fmt.Fprintf(out, "so bubblewrap can't build guardpm's sandboxes without an AppArmor profile (spec D18).\n\n")
	fmt.Fprintf(out, "guardpm setup will:\n")
	fmt.Fprintf(out, "  1. check the profile:  %s -Q -K  (profile on stdin; parse only, changes nothing)\n", parser)
	fmt.Fprintf(out, "  2. write the file:     %s  (mode 0644)%s\n", ProfilePath, state)
	fmt.Fprintf(out, "  3. load it:            %s -r %s\n\n", parser, ProfilePath)
	fmt.Fprintf(out, "The profile grants only the `userns` permission, and only to %s:\n\n", bwrap)
	if bwrap != apparmor.TestedBwrapPath {
		fmt.Fprintf(out, "  Note: bubblewrap is at %s here, not %s; the profile names this path instead.\n", bwrap, apparmor.TestedBwrapPath)
		fmt.Fprintf(out, "  guardpm's CI has only tested %s.\n\n", apparmor.TestedBwrapPath)
	}
	for _, line := range strings.Split(strings.TrimRight(profile, "\n"), "\n") {
		fmt.Fprintf(out, "    %s\n", line)
	}
	fmt.Fprintln(out)

	if _, stderr, err := sys.Run(parser, profile, "-Q", "-K"); err != nil {
		return fmt.Errorf("apparmor_parser rejected the profile, so nothing was changed: %s", firstLine(stderr, err))
	}
	if err := sys.WriteFileAtomic(ProfilePath, []byte(profile), 0o644); err != nil {
		return fmt.Errorf("writing %s failed, so nothing was changed: %w", ProfilePath, err)
	}
	if _, stderr, err := sys.Run(parser, "", "-r", ProfilePath); err != nil {
		rollback := sys.Remove(ProfilePath)
		if existed {
			rollback = sys.WriteFileAtomic(ProfilePath, prev, 0o644)
		}
		if rollback != nil {
			return fmt.Errorf("loading the profile failed (%s), and restoring the previous %s also failed: %v",
				firstLine(stderr, err), ProfilePath, rollback)
		}
		return fmt.Errorf("loading the profile failed, so the previous state was restored: %s", firstLine(stderr, err))
	}

	fmt.Fprintf(out, "Done: bubblewrap can now create user namespaces on this host.\n")
	fmt.Fprintf(out, "Check it as your normal user (not with sudo):  guardpm doctor\n")
	fmt.Fprintf(out, "To undo:  sudo guardpm setup --uninstall\n")
	return nil
}

func uninstall(sys System, out io.Writer) error {
	_, existed, err := existing(sys)
	if err != nil {
		return err
	}
	if !existed {
		fmt.Fprintf(out, "Nothing to uninstall: %s doesn't exist.\n", ProfilePath)
		return nil
	}
	if err := requireRoot(sys, "setup --uninstall"); err != nil {
		return err
	}
	parser, err := findParser(sys)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "guardpm setup --uninstall will:\n")
	fmt.Fprintf(out, "  1. unload the profile:  %s -R %s\n", parser, ProfilePath)
	fmt.Fprintf(out, "  2. remove the file:     %s\n\n", ProfilePath)

	if _, stderr, err := sys.Run(parser, "", "-R", ProfilePath); err != nil {
		fmt.Fprintf(out, "Note: unloading reported %q; continuing, since the profile may not have been loaded.\n", firstLine(stderr, err))
	}
	if err := sys.Remove(ProfilePath); err != nil {
		return fmt.Errorf("removing %s failed: %w", ProfilePath, err)
	}
	fmt.Fprintf(out, "Removed. On hosts that restrict user namespaces, guardpm can't build sandboxes until `sudo guardpm setup` is run again.\n")
	return nil
}

// needed reports whether this host needs the profile, and if not, why.
func needed(sys System) (reason string, ok bool) {
	if v := readTrim(sys, apparmorEnabled); v != "Y" {
		return "AppArmor isn't enabled on this host", false
	}
	if v := readTrim(sys, restrictSysctl); v != "1" {
		return "this host doesn't restrict unprivileged user namespaces (kernel.apparmor_restrict_unprivileged_userns is not 1)", false
	}
	return "", true
}

func requireRoot(sys System, what string) error {
	if sys.Geteuid() == 0 {
		return nil
	}
	exe, err := sys.Executable()
	if err != nil || exe == "" {
		exe = "guardpm"
	}
	return fmt.Errorf("this needs root to change %s. Run:\n\n    sudo %s %s\n", ProfilePath, exe, what)
}

// safePath is what setup accepts as bubblewrap's location in the profile:
// an absolute path with no characters AppArmor treats specially (spaces,
// quotes, globs, braces, commas).
var safePath = regexp.MustCompile(`^/[A-Za-z0-9._+/-]+$`)

func findBwrap(sys System) (string, error) {
	p, err := sys.LookPath("bwrap")
	if err != nil {
		return "", errors.New("bubblewrap is not installed; install it first (e.g. `apt install bubblewrap`), then run setup again")
	}
	if real, err := sys.EvalSymlinks(p); err == nil {
		p = real
	}
	if !safePath.MatchString(p) || strings.Contains(p, "..") {
		return "", fmt.Errorf("bubblewrap is at %q, which can't safely be written into an AppArmor profile; install it at %s", p, apparmor.TestedBwrapPath)
	}
	return p, nil
}

// profileFor returns the profile to install. It's the embedded file byte for
// byte, unless bubblewrap lives elsewhere; then only the path in the
// attachment line changes, and a comment says so.
func profileFor(bwrap string) string {
	if bwrap == apparmor.TestedBwrapPath {
		return apparmor.Profile
	}
	line := strings.Replace(apparmor.AttachmentLine, " "+apparmor.TestedBwrapPath+" ", " "+bwrap+" ", 1)
	note := fmt.Sprintf("# Path adjusted by `guardpm setup`: bubblewrap is at %s on this host.\n"+
		"# guardpm's CI has only tested %s (spec D18).\n", bwrap, apparmor.TestedBwrapPath)
	return note + strings.Replace(apparmor.Profile, apparmor.AttachmentLine, line, 1)
}

func findParser(sys System) (string, error) {
	if p, err := sys.LookPath("apparmor_parser"); err == nil {
		return p, nil
	}
	for _, p := range []string{"/usr/sbin/apparmor_parser", "/sbin/apparmor_parser"} {
		if fi, err := sys.Lstat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("apparmor_parser is not installed (it comes with the apparmor package)")
}

// existing reads the currently installed profile, refusing anything at
// ProfilePath that isn't a regular file (e.g. a planted symlink).
func existing(sys System) (data []byte, exists bool, err error) {
	fi, err := sys.Lstat(ProfilePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("checking %s: %w", ProfilePath, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("refusing to touch %s: it exists but isn't a regular file (%s)", ProfilePath, fi.Mode().Type())
	}
	data, err = sys.ReadFile(ProfilePath)
	if err != nil {
		return nil, false, fmt.Errorf("reading %s: %w", ProfilePath, err)
	}
	return data, true, nil
}

func readTrim(sys System, path string) string {
	b, err := sys.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func firstLine(stderr string, err error) string {
	if s := strings.TrimSpace(stderr); s != "" {
		line, _, _ := strings.Cut(s, "\n")
		return line
	}
	if err != nil {
		return err.Error()
	}
	return "no error output"
}
