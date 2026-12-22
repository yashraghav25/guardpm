package report

import (
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"text/tabwriter"
	"unicode/utf8"
)

// Text writes the report for people (M25 review focus: after reading it,
// you know what to do).
//
// Parts of it come from install scripts: their output, the hostnames they
// asked for, the files they tried to run. So the whole text goes through
// Clean on its way out: a script can't hide or forge report lines with
// terminal escapes or bidi controls.
func Text(w io.Writer, r *Report) error {
	var b strings.Builder
	render(&b, r)
	_, err := io.WriteString(w, Clean(b.String()))
	return err
}

// Clean keeps newlines and tabs, and removes terminal escape sequences,
// other control characters (C0, DEL, C1) and Unicode bidi controls, which
// could reorder what's shown. Invalid UTF-8 becomes U+FFFD.
func Clean(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == 0x1b:
			i += escapeLen(s[i:])
			continue
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r == utf8.RuneError && size == 1:
			b.WriteRune(utf8.RuneError)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
		case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x061c:
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// escapeLen is the length of the escape sequence s starts with (s[0] is
// ESC): CSI (ESC [ … final), OSC and other strings (ESC ] … BEL or ST), or
// ESC and one character.
func escapeLen(s string) int {
	if len(s) < 2 {
		return len(s)
	}
	switch s[1] {
	case '[':
		for j := 2; j < len(s); j++ {
			if s[j] >= 0x40 && s[j] <= 0x7e {
				return j + 1
			}
		}
		return len(s)
	case ']', 'P', 'X', '^', '_':
		for j := 2; j < len(s); j++ {
			if s[j] == 0x07 {
				return j + 1
			}
			if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
				return j + 2
			}
		}
		return len(s)
	}
	return 2
}

func render(b *strings.Builder, r *Report) {
	p := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	title := "guardpm " + r.Command + " report"
	p("\n%s\n%s\n", title, strings.Repeat("-", len(title)))
	t := r.Totals
	p("%s installed, %d with install scripts: %d approved, %d changed, %d new",
		plural(t.Installed, "package"), t.WithScripts, t.Approved, t.Changed, t.New)
	if t.DeniedByAllowScripts > 0 {
		p(", %d skipped (allowScripts)", t.DeniedByAllowScripts)
	}
	p(".\n")
	p("Result: %s\n", headline(r))

	if s := r.Stopped; s != nil {
		p("\nStopped: %s\n", s.Reason)
		for _, d := range s.Details {
			p("  - %s\n", d)
		}
		p("%s\n", wrap(s.Advice, "  "))
	}

	if len(r.Packages) > 0 {
		p("\nInstall scripts, each run in its own sandbox:\n")
		var tb strings.Builder
		tw := tabwriter.NewWriter(&tb, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "  PACKAGE\tSTATUS\tPERMISSIONS\tRESULT\tTIME")
		for _, pkg := range r.Packages {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n", pkg.Label(), status(pkg), pkg.Permissions, result(pkg), duration(pkg))
		}
		tw.Flush()
		for _, line := range strings.SplitAfter(tb.String(), "\n") {
			b.WriteString(strings.TrimRight(line, " \n") + strings.Repeat("\n", strings.Count(line, "\n")))
		}
	}

	var attention, notRun []Package
	for _, pkg := range r.Packages {
		switch {
		case pkg.Verdict.NeedsAttention():
			attention = append(attention, pkg)
		case pkg.Verdict == VerdictNotRun:
			notRun = append(notRun, pkg)
		}
	}
	if len(attention) > 0 {
		p("\nWhat to do:\n")
		for _, pkg := range attention {
			whatToDo(b, pkg)
		}
		p("\n  Once you've decided, run `guardpm ci` again.\n")
	}
	if len(notRun) > 0 {
		p("\nNot run, because the install stopped first: %s. They run next time.\n", labels(notRun))
	}

	notices := func(title string, ns []Notice) {
		if len(ns) == 0 {
			return
		}
		p("\n%s:\n", title)
		for _, n := range ns {
			msg := n.Message
			if n.Package != "" {
				msg = n.Package + " " + msg
			}
			p("%s\n", wrap("- "+msg, "  "))
		}
	}
	notices("Warnings", r.Warnings)
	notices("Notes", r.Notes)

	// The rest: one wrapped line each.
	fact := func(format string, a ...any) { b.WriteString(wrap(fmt.Sprintf(format, a...), "") + "\n") }
	p("\n")
	if c := r.Completeness; len(r.Packages) > 0 && r.Stopped == nil {
		switch {
		case !c.Checked:
			fact("Completeness check: not done, because npm stopped before every script had run.")
		case c.Passed:
			fact("Completeness check: passed. %s of %s went through guardpm's shim%s.",
				plural(c.Scripts, "install script"), plural(c.Packages, "package"), skippedCalls(c))
		}
	}
	if len(r.OptionalRemoved) > 0 {
		fact("Removed optional dependencies (their install scripts failed; npm ci removes them too): %s.", strings.Join(r.OptionalRemoved, ", "))
	}
	if len(r.SkippedByAllowScripts) > 0 {
		fact("Skipped, because your package.json allowScripts denies them: %s.", strings.Join(r.SkippedByAllowScripts, ", "))
	}
	rs := r.RootScripts
	names := strings.Join(rs.Scripts, ", ")
	switch rs.State {
	case RootRan:
		fact("Your project's own scripts (%s) ran OUTSIDE the sandbox, with your full access, after every dependency passed.", names)
	case RootNotRun:
		fact("Your project's own scripts (%s) were NOT run: they run only once every dependency has passed.", names)
	case RootFailed:
		failed := fmt.Sprintf("Your project's own scripts (%s) ran OUTSIDE the sandbox; %s failed (see its output above)", names, strings.Join(rs.Failed, "/"))
		if len(rs.NotRun) > 0 {
			failed += ", so " + strings.Join(rs.NotRun, ", ") + " didn't run"
		}
		fact("%s.", failed)
	}
	pol := r.Policy
	switch pol.State {
	case PolicyUpdated:
		fact("%s updated: %s. Review and commit it.", pol.File, policyChange(pol))
	case PolicyWouldChange:
		fact("%s would change (%s), but --frozen-policy left it untouched, so the install counts as failed. Run `guardpm ci` without --frozen-policy and commit the result.", pol.File, policyChange(pol))
	default:
		if pol.File != "" {
			fact("%s: unchanged.", pol.File)
		}
	}

	if r.Result == OK {
		p("\nDone.\n")
	} else {
		p("\nThis install is incomplete.\n")
	}
}

func headline(r *Report) string {
	switch {
	case r.Result == Interrupted:
		return fmt.Sprintf("INTERRUPTED (exit %d). Everything guardpm started was stopped, and nothing was pinned.", r.ExitCode)
	case r.Stopped != nil:
		return fmt.Sprintf("STOPPED (exit %d). Nothing about this run can be vouched for, so nothing was pinned.", r.ExitCode)
	case r.Result == OK && len(r.Packages) == 0:
		return "OK. No dependency has install scripts to run."
	case r.Result == OK:
		return "OK. Every dependency's install scripts passed in their sandboxes."
	case r.Totals.NeedAttention > 0:
		return fmt.Sprintf("INCOMPLETE (exit %d). %s your attention: see \"What to do\".",
			r.ExitCode, plural(r.Totals.NeedAttention, "package")+map[bool]string{true: " needs", false: " need"}[r.Totals.NeedAttention == 1])
	case r.RootScripts.State == RootFailed:
		return fmt.Sprintf("INCOMPLETE (exit %d). Your project's own %s script failed.", r.ExitCode, strings.Join(r.RootScripts.Failed, "/"))
	case r.Policy.State == PolicyWouldChange:
		return fmt.Sprintf("INCOMPLETE (exit %d). %s would change under --frozen-policy.", r.ExitCode, r.Policy.File)
	}
	return fmt.Sprintf("INCOMPLETE (exit %d): see below.", r.ExitCode)
}

func status(p Package) string {
	s := p.Status
	if p.Status == "changed" && len(p.ApprovedVersions) > 0 {
		s = "changed from " + strings.Join(p.ApprovedVersions, ", ")
	}
	if p.Optional {
		s += ", optional"
	}
	return s
}

func result(p Package) string {
	s := map[Verdict]string{
		VerdictOK:                  "passed",
		VerdictPinned:              "passed → pinned",
		VerdictRepinned:            "passed → re-pinned",
		VerdictBlocked:             "FAILED → blocked",
		VerdictNeedsApproval:       "FAILED → needs approval",
		VerdictNeedsNewPermissions: "FAILED → needs new permissions",
		VerdictViolation:           "VIOLATION → blocked",
		VerdictNotRun:              "didn't run",
	}[p.Verdict]
	if p.TimedOut {
		s += " (timed out)"
	}
	if p.Removed {
		s += " (optional: removed)"
	}
	return s
}

func duration(p Package) string {
	if !p.Timed {
		return "-"
	}
	return fmt.Sprintf("%.1fs", float64(p.DurationMs)/1000)
}

// whatToDo explains one package that needs attention: what happened, the
// evidence, and what the user can do about it.
func whatToDo(b *strings.Builder, p Package) {
	line := func(indent, s string) { b.WriteString(wrap(s, indent) + "\n") }
	b.WriteString("\n")
	switch p.Verdict {
	case VerdictViolation:
		line("  ", fmt.Sprintf("%s (%s): VIOLATION. It %s.", p.Label(), p.Status, strings.Join(p.HardBlocks, "; it ")))
	case VerdictNeedsApproval:
		line("  ", fmt.Sprintf("%s (new): its install scripts failed with no permissions.", p.Label()))
	case VerdictNeedsNewPermissions:
		line("  ", fmt.Sprintf("%s (%s): it failed with the permissions approved for %s (%s).", p.Label(), status(p), strings.Join(p.ApprovedVersions, ", "), p.Permissions))
	case VerdictBlocked:
		line("  ", fmt.Sprintf("%s (approved): its install scripts failed with the permissions you approved (%s).", p.Label(), p.Permissions))
	}
	if len(p.TriedToExecute) > 0 {
		line("    ", "It tried to execute "+strings.Join(p.TriedToExecute, ", ")+".")
	}
	if len(p.Forbidden) > 0 {
		line("    ", "No grant allows running "+strings.Join(p.Forbidden, ", ")+": network tools, other shells and interpreters, and privileged programs never run in an install script.")
	}
	var others []string
	for _, r := range p.Refused {
		if !slices.ContainsFunc(p.TriedToExecute, func(t string) bool { return strings.HasPrefix(r, "run ") && path.Base(t) == path.Base(r) }) {
			others = append(others, r)
		}
	}
	if len(others) > 0 {
		line("    ", "It tried to "+Some(others, 5)+".")
	}
	if len(p.DeniedHosts) > 0 {
		line("    ", "It tried to contact "+strings.Join(p.DeniedHosts, ", ")+".")
	}
	if p.TimedOut {
		line("    ", "It was stopped at its time limit (`--script-timeout` changes it).")
	}
	switch {
	case p.Verdict == VerdictViolation:
		line("    ", fmt.Sprintf("No permission allows this, so approving it can't help. Treat it as malicious: remove it, and find out how it got into your dependencies (`npm ls %s` shows which of them pulls it in).", p.Name))
	case p.TriedToWriteHome != "":
		line("    ", fmt.Sprintf("It tried to write to %s in your home folder. Install scripts only get a read-only decoy home, so no approval makes this work. If it downloads something there (a browser, say), set \"allowScripts\": {%q: false} in package.json so guardpm skips its script, then run the package's own download command yourself, such as `npx cypress install` or `npx playwright install`.", p.TriedToWriteHome, p.Name))
	case p.ApproveIsGuess:
		line("    ", "guardpm saw nothing being refused: the script may have hidden the error. Packages like this one usually need the grant below, but it's a guess. If you trust it:")
		b.WriteString("      " + p.Approve + "\n")
	case p.Approve != "":
		lead := map[Verdict]string{
			VerdictNeedsApproval:       "If you trust it and it needs that, approve it:",
			VerdictNeedsNewPermissions: "This version wants more than the one you approved. Check what changed first; to allow it:",
			VerdictBlocked:             "If it now needs that, allow it:",
		}[p.Verdict]
		line("    ", lead)
		b.WriteString("      " + p.Approve + "\n")
	case len(p.Output) > 0:
		line("    ", fmt.Sprintf("guardpm can't tell what it needs: read its output below. `guardpm approve %s` grants permissions (network, build tools, programs, variables).", p.Name))
	default:
		line("    ", fmt.Sprintf("guardpm can't tell what it needs, and it left no output. `guardpm approve %s` grants permissions (network, build tools, programs, variables).", p.Name))
	}
	if p.Removed {
		line("    ", "It's an optional dependency, so it was removed and the install went on, as npm ci would.")
	}
	if len(p.Output) > 0 {
		b.WriteString(fmt.Sprintf("    Its last %s of output:\n", plural(len(p.Output), "line")))
		for _, l := range p.Output {
			b.WriteString("      | " + l + "\n")
		}
	}
}

func skippedCalls(c Completeness) string {
	var parts []string
	if c.OptionalFailed > 0 {
		parts = append(parts, fmt.Sprintf("%d of them failed in an optional dependency", c.OptionalFailed))
	}
	if c.Denied > 0 {
		parts = append(parts, fmt.Sprintf("%d more skipped, as allowScripts asks", c.Denied))
	}
	if c.Deferred > 0 {
		parts = append(parts, fmt.Sprintf("%d of your project's own held back until the end", c.Deferred))
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, "; ") + ")"
}

func policyChange(p Policy) string {
	var parts []string
	if len(p.Pinned) > 0 {
		parts = append(parts, "pinned "+strings.Join(p.Pinned, ", "))
	}
	if len(p.Pruned) > 0 {
		parts = append(parts, "removed pins no longer installed: "+strings.Join(p.Pruned, ", "))
	}
	return strings.Join(parts, "; ")
}

func labels(ps []Package) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.Label())
	}
	return strings.Join(s, ", ")
}

// Some lists the first n of list, and says how many more there are.
func Some(list []string, n int) string {
	if len(list) <= n {
		return strings.Join(list, "; ")
	}
	return fmt.Sprintf("%s; and %d more", strings.Join(list[:n], "; "), len(list)-n)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// wrap breaks s into lines of at most 100 columns, each starting with
// indent (continuation lines line up after a leading "- ").
func wrap(s, indent string) string {
	const width = 100
	cont := indent
	if strings.HasPrefix(s, "- ") {
		cont += "  "
	}
	var out []string
	cur := indent
	for _, word := range strings.Fields(s) {
		if strings.TrimSpace(cur) != "" && len(cur)+1+len(word) > width {
			out = append(out, cur)
			cur = cont
		}
		if strings.TrimSpace(cur) != "" {
			cur += " "
		}
		cur += word
	}
	out = append(out, cur)
	return strings.Join(out, "\n")
}
