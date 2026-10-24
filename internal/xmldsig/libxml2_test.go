package xmldsig

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestLibxml2 compares Parse and the canonicalization with libxml2's, as
// lxml exposes them (testdata/lxml_c14n.py), on hostile and unusual XML:
// generated constructs (libxml2Inputs), the fuzz seeds, the signed TSL
// fixture, and the files of the directories in $IVORY_LXML_CORPUS
// (separated by the list separator; raw XML files or Go fuzz corpus
// files, for example a fuzzer's cache). It fails when Parse accepts a
// document libxml2 rejects, or when both accept it and a canonical form
// differs: the whole document, the subtree of each element with an Id,
// and the document without its enveloped signature. Documents that only
// Parse rejects are logged: Parse is stricter on purpose (no DTD, UTF-8
// only, no tabs or line breaks in attribute values, depth limit).
//
// It needs $IVORY_LXML, a Python with lxml (pip install lxml), and is
// skipped without it unless $IVORY_REQUIRE_LXML is 1.
func TestLibxml2(t *testing.T) {
	python := os.Getenv("IVORY_LXML")
	if python == "" {
		if os.Getenv("IVORY_REQUIRE_LXML") == "1" {
			t.Fatal("IVORY_LXML is not set")
		}
		t.Skip("set IVORY_LXML to a Python with lxml")
	}
	inputs := libxml2Inputs(t)
	for _, dir := range filepath.SplitList(os.Getenv("IVORY_LXML_CORPUS")) {
		if dir != "" {
			inputs = append(inputs, corpusFiles(t, dir)...)
		}
	}
	got := lxml(t, python, inputs)

	stricter := map[string][]string{}
	var failed int
	for i, in := range inputs {
		l := got[i]
		doc, err := Parse(in.data)
		switch {
		case err != nil && !l.OK:
		case err != nil:
			msg := strings.TrimPrefix(err.Error(), "tsl: ")
			if j := strings.IndexAny(msg, "\"0123456789"); j > 0 {
				msg = msg[:j]
			}
			stricter[msg] = append(stricter[msg], in.name)
		case !l.OK:
			failed++
			t.Errorf("%s: Parse accepts what libxml2 rejects (%s):\n%q", in.name, l.Err, in.data)
		default:
			for _, d := range compareC14N(doc, l) {
				failed++
				t.Errorf("%s: %s\ninput:   %q", in.name, d, in.data)
			}
		}
	}
	var n int
	for _, msg := range sortedKeys(stricter) {
		n += len(stricter[msg])
		t.Logf("only Parse rejects (%d): %s: %s", len(stricter[msg]), msg, strings.Join(first(stricter[msg], 4), ", "))
	}
	t.Logf("%d documents, %d differences, %d rejected only by Parse", len(inputs), failed, n)
}

type xmlInput struct {
	name string
	data []byte
}

type lxmlResult struct {
	OK        bool
	Err       string
	Doc       lxmlC14N
	IDs       map[string]lxmlC14N
	Enveloped *lxmlC14N
}

// lxmlC14N is a canonical form, or libxml2's error message.
type lxmlC14N struct {
	c14n []byte
	err  string
}

func (c *lxmlC14N) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if msg, ok := strings.CutPrefix(s, "error: "); ok {
		c.err = msg
		return nil
	}
	var err error
	c.c14n, err = base64.StdEncoding.DecodeString(s)
	return err
}

// lxml runs testdata/lxml_c14n.py on all inputs at once.
func lxml(t *testing.T, python string, inputs []xmlInput) []lxmlResult {
	var docs []string
	for _, in := range inputs {
		docs = append(docs, base64.StdEncoding.EncodeToString(in.data))
	}
	req, err := json.Marshal(docs)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(python, filepath.Join("testdata", "lxml_c14n.py"))
	cmd.Stdin = bytes.NewReader(req)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("lxml_c14n.py: %v", err)
	}
	var res []lxmlResult
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatal(err)
	}
	if len(res) != len(inputs) {
		t.Fatalf("lxml_c14n.py: %d results for %d documents", len(res), len(inputs))
	}
	return res
}

func compareC14N(doc *Document, l lxmlResult) []string {
	var diffs []string
	cmp := func(what string, ours []byte, theirs lxmlC14N) {
		switch {
		case theirs.err != "":
			diffs = append(diffs, fmt.Sprintf("%s: libxml2 can't canonicalize it (%s)\nivory:   %q", what, theirs.err, ours))
		case !bytes.Equal(ours, theirs.c14n):
			diffs = append(diffs, fmt.Sprintf("%s differs\nivory:   %q\nlibxml2: %q", what, ours, theirs.c14n))
		}
	}
	cmp("canonical document", CanonicalizeDocument(doc, nil), l.Doc)
	for _, id := range sortedKeys(doc.IDs) {
		theirs, ok := l.IDs[id]
		if !ok {
			diffs = append(diffs, fmt.Sprintf("libxml2 has no element with Id %q", id))
			continue
		}
		cmp("subtree "+strconv.Quote(id), CanonicalizeSubtree(doc.IDs[id], nil), theirs)
	}
	if len(l.IDs) != len(doc.IDs) {
		diffs = append(diffs, fmt.Sprintf("Ids: ivory %d, libxml2 %d", len(doc.IDs), len(l.IDs)))
	}
	var sig *Element
	for _, c := range doc.Root.Children() {
		if c.Is(NSDSig, "Signature") {
			sig = c
			break
		}
	}
	switch {
	case (sig != nil) != (l.Enveloped != nil):
		diffs = append(diffs, fmt.Sprintf("signature found: ivory %v, libxml2 %v", sig != nil, l.Enveloped != nil))
	case sig != nil:
		cmp("canonical document without the signature", CanonicalizeDocument(doc, sig), *l.Enveloped)
	}
	return diffs
}

// corpusFiles reads the files of dir: Go fuzz corpus files (a "go test
// fuzz v1" line, then []byte("…")) or raw documents.
func corpusFiles(t *testing.T, dir string) []xmlInput {
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []xmlInput
	for _, f := range files {
		if f.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if rest, ok := bytes.CutPrefix(b, []byte("go test fuzz v1\n")); ok {
			s := strings.TrimSpace(string(rest))
			if !strings.HasPrefix(s, "[]byte(") || !strings.HasSuffix(s, ")") {
				continue
			}
			u, err := strconv.Unquote(s[len("[]byte(") : len(s)-1])
			if err != nil {
				continue
			}
			b = []byte(u)
		}
		out = append(out, xmlInput{filepath.Base(dir) + "/" + f.Name(), b})
	}
	return out
}

func first(s []string, n int) []string {
	if len(s) > n {
		return append(s[:n:n], "…")
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
