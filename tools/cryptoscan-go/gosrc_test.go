package main

import (
	"bufio"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func mustRules(t *testing.T) *Rules {
	t.Helper()
	r, err := loadRules(rulesJSON)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func wantKey(d Detection) string {
	return d.RuleID + "|" + d.Family + "|" + d.Parameter + "|" + d.Mode
}

// corpusWants reads "// want A|B|C|D ..." annotations, keyed by file:line.
func corpusWants(t *testing.T, dir string) map[string][]string {
	t.Helper()
	wants := map[string][]string{}
	files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		for n := 1; sc.Scan(); n++ {
			_, after, ok := strings.Cut(sc.Text(), "// want ")
			if !ok {
				continue
			}
			key := filepath.Base(f) + ":" + strconv.Itoa(n)
			for _, tok := range strings.Fields(after) {
				if strings.HasPrefix(tok, "ZCB-") {
					wants[key] = append(wants[key], tok)
				}
			}
		}
		fh.Close()
	}
	return wants
}

func scanCorpus(t *testing.T) ([]Detection, stats) {
	t.Helper()
	dets, st, err := scanTree("testdata/go", nil, mustRules(t))
	if err != nil {
		t.Fatal(err)
	}
	return dets, st
}

// TestCorpusMatchesWants is the golden check: every detection in the corpus
// is annotated, and every annotation is detected, line for line.
func TestCorpusMatchesWants(t *testing.T) {
	dets, _ := scanCorpus(t)
	got := map[string][]string{}
	for _, d := range dets {
		if d.Detector != goDetector {
			t.Errorf("%s:%d: detector %q", d.FilePath, d.Line, d.Detector)
		}
		k := d.FilePath + ":" + strconv.Itoa(d.Line)
		got[k] = append(got[k], wantKey(d))
	}
	want := corpusWants(t, "testdata/go")
	keys := map[string]bool{}
	for k := range got {
		keys[k] = true
	}
	for k := range want {
		keys[k] = true
	}
	for k := range keys {
		g, w := slices.Clone(got[k]), slices.Clone(want[k])
		sort.Strings(g)
		sort.Strings(w)
		if !slices.Equal(g, w) {
			t.Errorf("%s: got %v, want %v", k, g, w)
		}
	}
}

func TestParseErrorSkipsFileWithoutFailing(t *testing.T) {
	dets, st := scanCorpus(t)
	if st.parseErrors != 1 {
		t.Fatalf("parseErrors = %d, want 1 (testdata/go/broken.go)", st.parseErrors)
	}
	for _, d := range dets {
		if d.FilePath == "broken.go" {
			t.Fatalf("detection from an unparseable file: %+v", d)
		}
	}
}

// TestEveryRuleAndSymbolHasAPositive guards rules.json against dead entries:
// a typo in a symbol or table key would otherwise silently never fire.
func TestEveryRuleAndSymbolHasAPositive(t *testing.T) {
	r := mustRules(t)
	dets, _ := scanCorpus(t)
	hit := map[string]bool{}
	byID := map[string]*GoRule{}
	for i := range r.GoRules {
		byID[r.GoRules[i].ID] = &r.GoRules[i]
	}
	for _, d := range dets {
		hit[d.RuleID] = true
		g := byID[d.RuleID]
		sym, arg, hasArg := strings.Cut(d.Evidence, "(")
		hit[d.RuleID+" "+sym] = true
		switch {
		case g != nil && g.Match == "field":
			_, val, _ := strings.Cut(d.Evidence, "=")
			hit[g.Values.Table+" "+val] = true
		case g != nil && g.Match == "value":
			hit[g.Values.Table+" "+path.Base(d.Evidence)] = true
		case g != nil && hasArg && g.ParameterFrom != nil && g.ParameterFrom.Via == "asset":
			hit[g.ParameterFrom.Table+" "+strings.TrimSuffix(arg, ")")] = true
		}
	}
	for _, g := range r.GoRules {
		if !hit[g.ID] {
			t.Errorf("%s has no positive case in testdata/go", g.ID)
		}
		for _, s := range g.Symbols {
			if !hit[g.ID+" "+s] {
				t.Errorf("%s: symbol %s has no positive case", g.ID, s)
			}
		}
	}
	for name, tbl := range r.AssetLookups {
		for k := range tbl {
			if !strings.Contains(k, "*") && !hit[name+" "+path.Base(k)] {
				t.Errorf("asset lookup %s: entry %s has no positive case", name, k)
			}
		}
	}
}

// TestStdlibSymbolsExist checks every crypto/* symbol in rules.json against
// the exported declarations of the toolchain's own standard library (parsed,
// not type-checked). Packages newer than the toolchain are skipped by name.
func TestStdlibSymbolsExist(t *testing.T) {
	r := mustRules(t)
	syms := map[string]bool{}
	for _, g := range r.GoRules {
		for _, s := range g.Symbols {
			syms[s] = true
		}
		if g.Type != "" {
			syms[g.Type] = true
		}
	}
	for _, tbl := range r.Lookups {
		for k := range tbl {
			if strings.Contains(k, "/") {
				syms[k] = true
			}
		}
	}
	for _, tbl := range r.AssetLookups {
		for k := range tbl {
			if !strings.Contains(k, "*") {
				syms[k] = true
			}
		}
	}
	exported := map[string]map[string]bool{}
	for s := range syms {
		i := strings.LastIndexByte(s, '.')
		pkg, name := s[:i], s[i+1:]
		if strings.Contains(strings.Split(pkg, "/")[0], ".") {
			continue // golang.org/x/crypto: not available offline
		}
		names, ok := exported[pkg]
		if !ok {
			names = exportedNames(t, pkg)
			exported[pkg] = names
			if names == nil {
				t.Logf("%s: package not in this toolchain, skipped", pkg)
			}
		}
		if names == nil {
			continue
		}
		if !names[name] {
			t.Errorf("%s: %s has no exported %s", s, pkg, name)
		}
	}
}

func exportedNames(t *testing.T, pkg string) map[string]bool {
	p, err := build.Default.Import(pkg, "", 0)
	if err != nil {
		return nil
	}
	names := map[string]bool{}
	fset := token.NewFileSet()
	for _, f := range p.GoFiles {
		af, err := parser.ParseFile(fset, filepath.Join(p.Dir, f), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range af.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					names[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.ValueSpec:
						for _, n := range s.Names {
							names[n.Name] = true
						}
					case *ast.TypeSpec:
						names[s.Name.Name] = true
					}
				}
			}
		}
	}
	return names
}

func TestDefaultPackageName(t *testing.T) {
	for in, want := range map[string]string{
		"crypto/md5":                           "md5",
		"golang.org/x/crypto/nacl/box":         "box",
		"github.com/example/hashing/v2":        "hashing",
		"gopkg.in/yaml.v3":                     "yaml",
		"golang.org/x/crypto/chacha20poly1305": "chacha20poly1305",
	} {
		if got := defaultPackageName(in); got != want {
			t.Errorf("defaultPackageName(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestGoAppFixture asserts the repo's CBOM fixture. The Docker build context
// excludes tests/ (.dockerignore), so there the fixture is absent and this
// test is skipped; it runs in a repo checkout (CI's Go test step, local runs).
func TestGoAppFixture(t *testing.T) {
	const dir = "../../tests/fixtures/cbom/go-app"
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("%s not present (Docker build context excludes tests/)", dir)
	}
	dets, st, err := scanTree(dir, nil, mustRules(t))
	if err != nil {
		t.Fatal(err)
	}
	if st.parseErrors != 0 {
		t.Fatalf("fixture did not parse")
	}
	var got []string
	for _, d := range dets {
		got = append(got, d.FilePath+":"+strconv.Itoa(d.Line)+" "+wantKey(d))
	}
	want := []string{
		"main.go:16 ZCB-GO-0025|RSA|2048|",
		"main.go:16 ZCB-GO-0044|CSPRNG||",
		"main.go:17 ZCB-GO-0029|ECDSA|P-256|",
		"main.go:17 ZCB-GO-0044|CSPRNG||",
		"main.go:18 ZCB-GO-0001|MD5||",
		"main.go:20 ZCB-GO-0071|TLS|1.0|",
		"main.go:22 ZCB-GO-0038|ML-KEM|768|",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("go-app detections:\n got %q\nwant %q", got, want)
	}
}
