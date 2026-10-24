package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func tipFlags(fs *flag.FlagSet, w *workspace) {
	profileFlags(fs, w)
	fs.StringVar(&w.remote, "remote", "https://github.com/golang/go", "Go repository to fetch")
	fs.StringVar(&w.ref, "ref", "master", "branch or tag to check")
	fs.StringVar(&w.src, "src", "", "checkout to use (default: $IVORY_CACHE/tip/go); tipcheck resets and cleans it")
	fs.BoolVar(&w.test, "test", false, "also build the patched tree (make.bash, bootstrapped by the pinned release) and run go test -short crypto/x509 crypto/tls")
}

// cmdTipcheck applies the profile's patches to the tip of Go's development
// branch, in order, and reports for each patch whether it applies as is,
// applies with moved hunks, or has hunks that don't apply. It exits with
// status 1 if a patch doesn't apply or, with -test, if the tests fail.
func cmdTipcheck(w *workspace, args []string) error {
	if err := noArgs(args); err != nil {
		return err
	}
	ps, err := w.profilePatches()
	if err != nil {
		return err
	}
	src := w.src
	if src == "" {
		src = filepath.Join(w.cache, "tip", "go")
	}
	if src, err = filepath.Abs(src); err != nil {
		return err
	}
	if err := fetchTip(src, w.remote, w.ref); err != nil {
		return err
	}
	head, err := output(src, nil, "git", "log", "-1", "--format=%H %cI")
	if err != nil {
		return err
	}
	fmt.Printf("tip:     %s %s (%s)\n", w.ref, strings.TrimSpace(head), w.remote)
	fmt.Printf("profile: %s\n", w.profile)
	rws, err := readRewrites(w.tipRewritesFile())
	if err != nil {
		return err
	}
	counts := make([]int, len(rws))
	tmp, err := os.MkdirTemp("", "ivory-tipcheck-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	failed := false
	for _, p := range ps {
		if data := rewriteContext(p, rws, counts); !bytes.Equal(data, p.data) {
			q := *p
			q.path, q.data = filepath.Join(tmp, p.name), data
			if err := os.WriteFile(q.path, data, 0o644); err != nil {
				return err
			}
			p = &q
		}
		a, problems, err := gitApply(src, p, true)
		switch {
		case err != nil:
			failed = true
			fmt.Printf("FAIL     %s\n", p.name)
			for _, s := range problems {
				fmt.Printf("           %s\n", s)
			}
		case len(a.offsets) > 0:
			fmt.Printf("offsets  %s\n", p.name)
			for _, s := range a.offsets {
				fmt.Printf("           %s\n", s)
			}
		default:
			fmt.Printf("ok       %s\n", p.name)
		}
	}
	if failed {
		// Go's .gitignore lists *.rej, so ask for ignored files too.
		rej, _ := output(src, nil, "git", "ls-files", "--others", "*.rej")
		fmt.Printf("rejected hunks are in %s:\n%s", src, rej)
		return errConflict
	}
	if err := applyRewrites(src, ps, rws, counts); err != nil {
		return err
	}
	for i, rw := range rws {
		kind := "rewrite "
		if rw.context {
			kind = "context "
		}
		fmt.Printf("%s %q => %q: %d\n", kind, rw.old, rw.new, counts[i])
	}
	if !w.test {
		return nil
	}
	if err := w.needGoroot(); err != nil {
		return err
	}
	// make.bash finds GOROOT itself.
	env := environ([]string{"GOROOT", "GOFLAGS", "GOTOOLCHAIN"}, "GOROOT_BOOTSTRAP="+w.goroot(), "GOTOOLCHAIN=local")
	logf("building %s with GOROOT_BOOTSTRAP=%s", src, w.goroot())
	if err := runIn(filepath.Join(src, "src"), env, "bash", "make.bash"); err != nil {
		fmt.Printf("build:   FAIL\n")
		return err
	}
	goBin := filepath.Join(src, "bin", "go")
	if err := runIn(filepath.Join(src, "src"), goEnv(src, ""), goBin, "test", "-short", "-count=1", "crypto/x509", "crypto/tls"); err != nil {
		fmt.Printf("tests:   FAIL\n")
		return err
	}
	if err := runIn(filepath.Join(src, "src"), goEnv(src, ""), goBin, "vet", "crypto/x509", "crypto/tls"); err != nil {
		fmt.Printf("vet:     FAIL\n")
		return err
	}
	fmt.Printf("tests:   ok (go test -short, go vet: crypto/x509 crypto/tls)\n")
	return nil
}

// tipRewritesFile is the list of literal rewrites that adapt the patched
// files to changes on Go's development branch that the pinned release
// doesn't have, such as a renamed test helper. The upstream changes (CLs)
// need the same rewrites; the overlay can't have them.
func (w *workspace) tipRewritesFile() string {
	return filepath.Join(w.root, "overlay", "tip-rewrites.txt")
}

// A rewrite replaces old with new. A context rewrite applies to the lines
// that a patch expects in the tree (its context and removed lines), before
// tipcheck applies the patch, for a line that changed on the development
// branch next to a patch's change; the others apply to the patched files.
type rewrite struct {
	old, new string
	context  bool
}

// readRewrites reads a rewrites file: one "old => new" or "context: old =>
// new" per line, where \n, \t and \\ stand for a newline, a tab and a
// backslash (not in a context rewrite, which works on single lines); blank
// lines and lines starting with "#" are ignored. A missing file has none.
func readRewrites(file string) ([]rewrite, error) {
	data, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rws []rewrite
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var rw rewrite
		line, rw.context = strings.CutPrefix(line, "context: ")
		old, new, ok := strings.Cut(line, " => ")
		if !ok || old == "" {
			return nil, fmt.Errorf("%s:%d: want \"old => new\"", file, i+1)
		}
		rw.old, rw.new = unescape.Replace(old), unescape.Replace(new)
		if rw.context && strings.Contains(rw.old+rw.new, "\n") {
			return nil, fmt.Errorf("%s:%d: a context rewrite can't contain a newline", file, i+1)
		}
		rws = append(rws, rw)
	}
	return rws, nil
}

var unescape = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\t`, "\t")

// rewriteContext returns the patch p with the context rewrites in rws
// applied, in order, to its context and removed lines, and adds to counts
// how often each was applied.
func rewriteContext(p *patch, rws []rewrite, counts []int) []byte {
	var out bytes.Buffer
	out.Write(p.header)
	oldLeft, newLeft := 0, 0 // lines left in the current hunk
	for _, line := range strings.SplitAfter(string(p.body), "\n") {
		if oldLeft > 0 || newLeft > 0 {
			switch {
			case strings.HasPrefix(line, " ") || line == "\n":
				oldLeft--
				newLeft--
			case strings.HasPrefix(line, "-"):
				oldLeft--
			case strings.HasPrefix(line, "+"):
				newLeft--
				out.WriteString(line)
				continue
			}
			for i, rw := range rws {
				if rw.context {
					counts[i] += strings.Count(line, rw.old)
					line = strings.ReplaceAll(line, rw.old, rw.new)
				}
			}
		} else if m := hunkRE.FindStringSubmatch(line); m != nil {
			oldLeft, newLeft = hunkCount(m[1]), hunkCount(m[2])
		}
		out.WriteString(line)
	}
	return out.Bytes()
}

// applyRewrites applies the rewrites in rws that aren't context rewrites,
// in order, to every file under src that the patches ps write, and adds to
// counts how often each was applied.
func applyRewrites(src string, ps []*patch, rws []rewrite, counts []int) error {
	seen := map[string]bool{}
	for _, p := range ps {
		for _, f := range p.new {
			if seen[f] {
				continue
			}
			seen[f] = true
			file := filepath.Join(src, filepath.FromSlash(f))
			data, err := os.ReadFile(file)
			if os.IsNotExist(err) {
				continue // deleted by a patch
			}
			if err != nil {
				return err
			}
			s := string(data)
			for i, rw := range rws {
				if !rw.context {
					counts[i] += strings.Count(s, rw.old)
					s = strings.ReplaceAll(s, rw.old, rw.new)
				}
			}
			if s != string(data) {
				if err := os.WriteFile(file, []byte(s), 0o644); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// fetchTip makes src a clean checkout of ref from remote: a shallow clone,
// or a fetch and a hard reset of an existing one.
func fetchTip(src, remote, ref string) error {
	if _, err := os.Stat(filepath.Join(src, ".git")); err != nil {
		if err := os.MkdirAll(filepath.Dir(src), 0o755); err != nil {
			return err
		}
		logf("cloning %s %s into %s", remote, ref, src)
		return runIn("", nil, "git", "clone", "-q", "--depth=1", "--branch", ref, remote, src)
	}
	logf("updating %s to %s %s", src, remote, ref)
	for _, args := range [][]string{
		{"fetch", "-q", "--depth=1", remote, ref},
		{"reset", "-q", "--hard", "FETCH_HEAD"},
		{"clean", "-q", "-fdx"},
	} {
		if err := runIn(src, nil, "git", args...); err != nil {
			return err
		}
	}
	return nil
}
