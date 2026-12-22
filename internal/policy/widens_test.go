package policy

import (
	"slices"
	"testing"
)

func TestWidens(t *testing.T) {
	pin := Pin{Version: "1.0.0", Integrity: "sha512-x"}
	base := New()
	base.AddPin("net", pin)
	base.Grant("net", Permissions{Network: []string{"a.example", "b.example"}, Env: []string{"TOKEN_A"}})
	base.AddPin("build", pin)
	base.Grant("build", Permissions{BuildTools: true})

	tests := []struct {
		name string
		edit func(p *Policy)
		want []string
	}{
		{"unchanged", func(*Policy) {}, nil},
		{"a pin added, a package auto-pinned with nothing", func(p *Policy) {
			p.AddPin("net", Pin{Version: "1.0.1", Integrity: "sha512-y"})
			p.AddPin("fresh", pin)
		}, nil},
		{"pruned and narrowed", func(p *Policy) {
			delete(p.Packages, "build")
			p.Packages["net"].Permissions.Network = []string{"a.example"}
		}, nil},
		{"a new host", func(p *Policy) {
			p.Packages["net"].Permissions.Network = append(p.Packages["net"].Permissions.Network, "c.example")
		}, []string{"net"}},
		{"a new variable", func(p *Policy) { p.Packages["net"].Permissions.Env = []string{"TOKEN_B"} }, []string{"net"}},
		{"build tools", func(p *Policy) { p.Packages["net"].Permissions.BuildTools = true }, []string{"net"}},
		{"exec own files", func(p *Policy) { p.Packages["build"].Permissions.ExecOwnFiles = true }, []string{"build"}},
		{"exec dependencies", func(p *Policy) { p.Packages["build"].Permissions.ExecDeps = true }, []string{"build"}},
		{"a new package with permissions", func(p *Policy) {
			p.AddPin("fresh", pin)
			p.Packages["fresh"].Permissions.Network = []string{"a.example"}
		}, []string{"fresh"}},
		{"a re-added package with what it once had", func(p *Policy) {
			delete(p.Packages, "build")
			p.AddPin("build", pin)
			p.Packages["build"].Permissions.BuildTools = true
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			next := base.Clone()
			tt.edit(next)
			if got := Widens(base, next); !slices.Equal(got, tt.want) {
				t.Errorf("Widens = %v, want %v", got, tt.want)
			}
		})
	}
}
