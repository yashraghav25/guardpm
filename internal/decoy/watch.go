package decoy

import (
	"path"
	"sort"
)

// Touch is a sandbox opening one of its decoys, as the watcher saw it from
// the host (spec D10, M22).
type Touch struct {
	// Owner is whose home it is: the key the home was given to Watch (an
	// install path, or the outer sandbox's name).
	Owner string
	// Rel is the file, or the folder listed, relative to the home ("" is
	// the home itself).
	Rel  string
	Tier Tier
}

// Path is how the report names what was touched: ~/.aws/credentials.
func (t Touch) Path() string {
	if t.Rel == "" {
		return "~"
	}
	return "~/" + t.Rel
}

// tally turns the watcher's events into touches. It knows nothing of
// inotify, so the meaning of each event is tested on any platform.
type tally struct {
	tiers   map[string]map[string]Tier // owner → file → tier
	alarm   func()
	touches []Touch
	seen    map[Touch]bool
	err     error
}

func newTally(homes map[string]Home, alarm func()) *tally {
	t := &tally{tiers: map[string]map[string]Tier{}, alarm: alarm, seen: map[Touch]bool{}}
	for owner, h := range homes {
		t.tiers[owner] = map[string]Tier{}
		for _, f := range h.Files {
			t.tiers[owner][f.Rel] = f.Tier
		}
	}
	return t
}

// dirs are the folders of a home to watch: the home itself and every
// folder holding a decoy. Watching a folder reports opens of the files in
// it, and of the folder itself (a listing).
func dirs(h Home) []string {
	set := map[string]bool{"": true}
	for _, f := range h.Files {
		for d := path.Dir(f.Rel); d != "."; d = path.Dir(d) {
			set[d] = true
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// opened records that something opened name in the watched folder dir of
// owner's home; name "" is the folder itself.
func (t *tally) opened(owner, dir, name string, isDir bool) {
	if name == "" {
		if isDir {
			t.add(Touch{Owner: owner, Rel: dir, Tier: Listed})
		}
		return
	}
	// Only decoy files count. A sub-folder never is one (its own watch
	// reports its listing), and nor is anything npm creates in the outer
	// sandbox's home, which is in the writable run folder.
	rel := path.Join(dir, name)
	if tier, ok := t.tiers[owner][rel]; ok {
		t.add(Touch{Owner: owner, Rel: rel, Tier: tier})
	}
}

func (t *tally) add(touch Touch) {
	if t.seen[touch] {
		return
	}
	t.seen[touch] = true
	t.touches = append(t.touches, touch)
	if touch.Tier == HardBlock {
		t.alarm()
	}
}

// fail records that the watcher can no longer vouch for every read: fail
// closed, as a hard block.
func (t *tally) fail(err error) {
	if t.err == nil {
		t.err = err
	}
	t.alarm()
}
