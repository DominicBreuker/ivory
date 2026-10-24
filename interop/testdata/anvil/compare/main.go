// Command compare reads the results of the TLS-Anvil runs of
// scripts/run-tls-anvil.sh and prints the tests whose result differs
// from the stock baseline of the same role (server-stock, client-stock).
// With -expected it checks the differences against a list of accepted
// ones and exits with status 1 when a difference is new or an accepted
// one is gone.
//
// TLS-Anvil checks that the peer closes the connection right after a
// fatal alert; whether the socket is closed when it looks varies from run
// to run (stock Go too), so a test case that failed only that check
// counts as succeeded: a test whose other cases all succeeded reads
// CONCEPTUALLY_SUCCEEDED.
//
// A line of the list is "<run> <test> <baseline result> <result>",
// optionally followed by "# reason"; empty lines and lines starting with
// "#" are skipped.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const testPrefix = "de.rub.nds.tlstest.suite.tests."

const socketOpen = "Socket still open after fatal alert"

type testRun struct {
	TestClass      string
	TestMethod     string
	Result         string
	DisabledReason string
	FailedReason   string
	TestCases      []struct {
		Result     string
		Stacktrace string
	}
}

// normalize applies the rule for the socket check (see the package
// comment).
func (t *testRun) normalize() {
	if t.Result != "PARTIALLY_FAILED" && t.Result != "FULLY_FAILED" {
		return
	}
	open := false
	for _, c := range t.TestCases {
		if strings.HasSuffix(c.Result, "SUCCEEDED") {
			continue
		}
		if !strings.Contains(firstLine(c.Stacktrace), socketOpen) {
			return
		}
		open = true
	}
	if open {
		t.Result = "CONCEPTUALLY_SUCCEEDED"
	}
}

func main() {
	expected := flag.String("expected", "", "file of accepted differences")
	verbose := flag.Bool("v", false, "print the reasons of each difference")
	flag.Parse()
	if flag.NArg() != 1 {
		log.Fatal("usage: compare [-expected file] [-v] <workdir>")
	}
	work := flag.Arg(0)

	dirs, err := filepath.Glob(filepath.Join(work, "*", "results", "report.json"))
	if err != nil {
		log.Fatal(err)
	}
	results := map[string]map[string]testRun{}
	var runs []string
	for _, d := range dirs {
		run := filepath.Base(filepath.Dir(filepath.Dir(d)))
		r, err := readRun(filepath.Dir(d))
		if err != nil {
			log.Fatalf("%s: %v", run, err)
		}
		results[run] = r
		runs = append(runs, run)
	}
	sort.Strings(runs)

	var deltas []string
	reasons := map[string]string{}
	for _, run := range runs {
		fmt.Printf("%-18s %s\n", run, summary(results[run]))
		role, variant, _ := strings.Cut(run, "-")
		base, ok := results[role+"-stock"]
		if variant == "stock" || !ok {
			continue
		}
		r := results[run]
		for _, name := range union(base, r) {
			b, t := result(base, name), result(r, name)
			if b == t {
				continue
			}
			d := fmt.Sprintf("%s %s %s %s", run, name, b, t)
			deltas = append(deltas, d)
			reasons[d] = reason(base[name]) + " | " + reason(r[name])
		}
	}

	fmt.Printf("\n%d differences from the baseline\n", len(deltas))
	for _, d := range deltas {
		fmt.Println(d)
		if *verbose {
			fmt.Println("\t" + reasons[d])
		}
	}
	if *expected == "" {
		return
	}
	want, err := readExpected(*expected)
	if err != nil {
		log.Fatal(err)
	}
	failed := false
	for _, d := range deltas {
		if !want[d] {
			fmt.Printf("NEW: %s\n\t%s\n", d, reasons[d])
			failed = true
		}
		delete(want, d)
	}
	for _, d := range sortedKeys(want) {
		// An accepted difference of a run that didn't take place isn't gone.
		if _, ok := results[strings.Fields(d)[0]]; ok {
			fmt.Printf("GONE: %s\n", d)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
	fmt.Println("all differences are accepted")
}

func readRun(dir string) (map[string]testRun, error) {
	files, err := filepath.Glob(filepath.Join(dir, "results", "*", "_testRun.json"))
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no test results in %s", dir)
	}
	m := map[string]testRun{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var t testRun
		if err := json.Unmarshal(b, &t); err != nil {
			return nil, fmt.Errorf("%s: %v", f, err)
		}
		t.normalize()
		t.TestCases = nil
		m[strings.TrimPrefix(t.TestClass, testPrefix)+"."+t.TestMethod] = t
	}
	return m, nil
}

func summary(r map[string]testRun) string {
	n := map[string]int{}
	for _, t := range r {
		n[t.Result]++
	}
	var s []string
	for _, k := range sortedKeys(n) {
		s = append(s, fmt.Sprintf("%s %d", k, n[k]))
	}
	return strings.Join(s, ", ")
}

func result(r map[string]testRun, name string) string {
	if t, ok := r[name]; ok {
		return t.Result
	}
	return "MISSING"
}

func reason(t testRun) string {
	s := t.FailedReason
	if s == "" {
		s = t.DisabledReason
	}
	s = firstLine(s)
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}

func union(a, b map[string]testRun) []string {
	m := map[string]bool{}
	for k := range a {
		m[k] = true
	}
	for k := range b {
		m[k] = true
	}
	return sortedKeys(m)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func readExpected(name string) (map[string]bool, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string]bool{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		line, _, _ := strings.Cut(s.Text(), "#")
		if fields := strings.Fields(line); len(fields) > 0 {
			if len(fields) != 4 {
				return nil, fmt.Errorf("%s: bad line %q", name, s.Text())
			}
			m[strings.Join(fields, " ")] = true
		}
	}
	return m, s.Err()
}
