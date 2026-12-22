package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/yashraghav25/guardpm/internal/allow"
	"github.com/yashraghav25/guardpm/internal/approve"
	"github.com/yashraghav25/guardpm/internal/lockfile"
	"github.com/yashraghav25/guardpm/internal/policy"
)

const approveUsage = "usage: guardpm approve <name> [--net HOST]... [--build-tools] [--exec-own] [--exec-deps] [--env NAME]... [--allow-program NAME]... [--note TEXT]"

// runApprove is `guardpm approve` (spec D5, M16): it grants permissions to a
// package and pins its installed versions. It runs nothing; the next
// `guardpm ci` shows whether the grant is enough.
func runApprove(args []string, stdout, stderr io.Writer) int {
	req, err := parseApprove(args)
	if err != nil {
		fmt.Fprintf(stderr, "guardpm approve: %v\n%s\n", err, approveUsage)
		return ExitEnvUsage
	}
	wd, err := getwd()
	if err != nil {
		fmt.Fprintf(stderr, "guardpm approve: can't read the current folder: %v\n", err)
		return ExitEnvUsage
	}
	inv, err := lockfile.Load(os.DirFS(wd))
	if err != nil {
		fmt.Fprintf(stderr, "guardpm approve: %v\n", err)
		return ExitEnvUsage
	}
	pol, _, err := policy.ReadFile(wd)
	if err != nil {
		fmt.Fprintf(stderr, "guardpm approve: %v\n", err)
		return ExitEnvUsage
	}
	// A granted program is looked up as the sandbox will: in node's folder
	// and the system folders (M17c).
	nodeDir := ""
	if node, err := exec.LookPath("node"); err == nil {
		if real, err := filepath.EvalSymlinks(node); err == nil {
			nodeDir = filepath.Dir(real)
		}
	}
	req.CheckProgram = func(name string) (bool, error) {
		_, err := allow.CheckProgram(allow.OS{}, nodeDir, name)
		if errors.Is(err, allow.ErrNotInstalled) {
			return true, nil
		}
		return false, err
	}

	res, err := approve.Apply(inv, pol, req)
	var refused *approve.Error
	switch {
	case errors.As(err, &refused):
		fmt.Fprintf(stderr, "guardpm approve: nothing was changed:\n  - %s\n", strings.Join(refused.Problems, "\n  - "))
		return ExitEnvUsage
	case err != nil:
		fmt.Fprintf(stderr, "guardpm approve: %v\n", err)
		return ExitInternal
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(stderr, "guardpm approve: warning: %s\n", w)
	}
	if !res.Changed {
		fmt.Fprintf(stdout, "%s is already approved with these permissions (%s); %s is unchanged.\n", req.Name, res.Describe(), policy.FileName)
		return ExitOK
	}
	if err := policy.WriteFile(wd, res.Policy); err != nil {
		fmt.Fprintf(stderr, "guardpm approve: writing %s: %v\n", policy.FileName, err)
		return ExitEnvUsage
	}
	var pinned []string
	for _, p := range res.Pinned {
		pinned = append(pinned, p.Version)
	}
	fmt.Fprintf(stdout, "Approved %s", req.Name)
	if len(pinned) > 0 {
		fmt.Fprintf(stdout, " (pinned %s)", strings.Join(pinned, ", "))
	}
	fmt.Fprintf(stdout, ".\nIts install scripts now run with: %s.\n", res.Describe())
	fmt.Fprintf(stdout, "Nothing was run. Run `guardpm ci` to check that this is enough, then review and commit %s.\n", policy.FileName)
	return ExitOK
}

// parseApprove reads the command line. Flags take their value either as the
// next argument or after "=" (--net=host); they may come before or after
// the package name.
func parseApprove(args []string) (approve.Request, error) {
	var r approve.Request
	var names []string
	value := func(i *int, flag string) (string, error) {
		arg := args[*i]
		if v, ok := strings.CutPrefix(arg, flag+"="); ok {
			return v, nil
		}
		if *i+1 >= len(args) {
			return "", fmt.Errorf("%s needs a value", flag)
		}
		*i++
		return args[*i], nil
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		flag, _, _ := strings.Cut(arg, "=")
		switch flag {
		case "--net":
			v, err := value(&i, flag)
			if err != nil {
				return r, err
			}
			r.Grant.Network = append(r.Grant.Network, v)
		case "--env":
			v, err := value(&i, flag)
			if err != nil {
				return r, err
			}
			r.Grant.Env = append(r.Grant.Env, v)
		case "--allow-program":
			v, err := value(&i, flag)
			if err != nil {
				return r, err
			}
			r.Grant.Programs = append(r.Grant.Programs, v)
		case "--note":
			v, err := value(&i, flag)
			if err != nil {
				return r, err
			}
			r.Note, r.NoteGiven = v, true
		case "--build-tools", "--exec-own", "--exec-deps":
			if arg != flag {
				return r, fmt.Errorf("%s takes no value", flag)
			}
			switch flag {
			case "--build-tools":
				r.Grant.BuildTools = true
			case "--exec-own":
				r.Grant.ExecOwnFiles = true
			case "--exec-deps":
				r.Grant.ExecDeps = true
			}
		default:
			if strings.HasPrefix(arg, "-") {
				return r, fmt.Errorf("unknown option %q", arg)
			}
			names = append(names, arg)
		}
	}
	switch len(names) {
	case 0:
		return r, errors.New("which package? Give its name")
	case 1:
		r.Name = names[0]
	default:
		return r, fmt.Errorf("one package at a time (got %s)", strings.Join(names, ", "))
	}
	return r, nil
}
