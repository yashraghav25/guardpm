package doctor

import (
	"fmt"
	"io"
	"strings"
)

var symbols = map[Status]string{
	OK:      "✅",
	Warn:    "⚠️ ",
	Fail:    "❌",
	Skipped: "➖",
}

// Render writes the report as aligned, human-readable text: one line per
// check, then indented cause and fix lines for anything that isn't OK, then a
// one-line verdict.
func Render(w io.Writer, rep Report) {
	width := 0
	for _, r := range rep.Results {
		width = max(width, len(r.Name))
	}
	indent := strings.Repeat(" ", width+5)

	var b strings.Builder
	b.WriteString("guardpm doctor\n\n")
	for _, r := range rep.Results {
		fmt.Fprintf(&b, "%s %-*s  %s\n", symbols[r.Status], width, r.Name, r.Detail)
		if r.Cause != "" {
			fmt.Fprintf(&b, "%scause: %s\n", indent, r.Cause)
		}
		if r.Fix != "" {
			fmt.Fprintf(&b, "%sfix:   %s\n", indent, r.Fix)
		}
	}
	b.WriteString("\n")
	b.WriteString(verdict(rep))
	b.WriteString("\n")
	io.WriteString(w, b.String())
}

// RenderProblems writes only the warnings and failures, each with its cause
// and fix: the compact form other commands show when their preflight finds
// something (e.g. `guardpm ci`).
func RenderProblems(w io.Writer, rep Report) {
	var b strings.Builder
	for _, r := range rep.Results {
		if r.Status != Warn && r.Status != Fail {
			continue
		}
		fmt.Fprintf(&b, "  %s %s: %s\n", symbols[r.Status], r.Name, r.Detail)
		if r.Cause != "" {
			fmt.Fprintf(&b, "      cause: %s\n", r.Cause)
		}
		if r.Fix != "" {
			fmt.Fprintf(&b, "      fix:   %s\n", r.Fix)
		}
	}
	io.WriteString(w, b.String())
}

func verdict(rep Report) string {
	fails, warns := rep.Count(Fail), rep.Count(Warn)
	switch {
	case fails > 0:
		return fmt.Sprintf("%s found: guardpm can't run until %s fixed.", plural(fails, "problem"), isAre(fails))
	case warns > 0:
		return fmt.Sprintf("guardpm can run, with %s.", plural(warns, "warning"))
	default:
		return "All checks passed: guardpm can run here."
	}
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func isAre(n int) string {
	if n == 1 {
		return "it's"
	}
	return "they're"
}
