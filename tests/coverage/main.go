// Command coverage measures only production sources, from a clean archive.
// Neither instrumented executable can supply a journey or enter a release.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const module = "github.com/stanimirivanov/perfeng-deploy/"

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func read(path string) []byte { b, err := os.ReadFile(path); must(err); return b }

func inventory() ([]string, map[string]bool) {
	var files []string
	tests := map[string]bool{}
	for _, dir := range []string{"cmd", "internal"} {
		must(filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}
			if !strings.HasSuffix(path, "_test.go") {
				files = append(files, path)
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			must(err)
			for _, decl := range f.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") {
					id := module + filepath.Dir(path) + "/" + fn.Name.Name
					if tests[id] {
						panic("duplicate test")
					}
					tests[id] = true
				}
			}
			return nil
		}))
	}
	declared := strings.Fields(string(read("tests/coverage/tests.txt")))
	for i := range declared {
		declared[i] = module + declared[i]
	}
	if !slices.Equal(declared, slices.Sorted(maps.Keys(tests))) {
		panic("test inventory changed")
	}
	if !tests[module+"internal/approval/TestInstalled"] {
		panic("missing installed suite")
	}
	return files, tests
}

func goRun(dir string, args ...string) []byte {
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		fmt.Fprintln(os.Stderr, string(out[max(0, len(out)-2048):]))
		panic(err)
	}
	return out
}

func membership(log []byte, want map[string]bool) bool {
	seen := map[string]bool{}
	for line := range bytes.Lines(log) {
		var event struct{ Package, Test, Action string }
		if json.Unmarshal(line, &event) != nil || event.Action == "skip" || event.Action == "fail" {
			return false
		}
		if event.Test != "" && !strings.Contains(event.Test, "/") && event.Action == "pass" {
			id := event.Package + "/" + event.Test
			if seen[id] {
				return false
			}
			seen[id] = true
		}
	}
	return len(want) > 0 && maps.Equal(want, seen)
}

func exercise(dir string, tests map[string]bool, args ...string) {
	args = append([]string{"test", "-buildvcs=false", "-count=1", "-json"}, args...)
	log := goRun(dir, append(args, "./cmd/...", "./internal/...")...)
	if !membership(log, tests) {
		panic("missing, skipped or duplicate test")
	}
}

type block struct {
	n   int
	hit bool
}
type profile map[string]block

func parse(data []byte, files []string) profile {
	result := profile{}
	sources := map[string]bool{}
	end := map[string]uint64{}
	for i, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if i == 0 {
			if line != "mode: set" {
				return nil
			}
			continue
		}
		parts := strings.Fields(line)
		if len(parts) != 3 {
			return nil
		}
		loc := parts[0]
		path, span, ok := strings.Cut(loc, ":")
		var l, c, last, col uint32
		if _, err := fmt.Sscanf(span, "%d.%d,%d.%d", &l, &c, &last, &col); err != nil || span != fmt.Sprintf("%d.%d,%d.%d", l, c, last, col) || !strings.HasPrefix(path, module) || l == 0 || c == 0 || col == 0 {
			return nil
		}
		start, finish := uint64(l)<<32|uint64(c), uint64(last)<<32|uint64(col)
		if start < end[path] || finish < start {
			return nil
		}
		end[path] = finish
		n, err := strconv.Atoi(parts[1])
		if !ok || err != nil || n < 0 || n > 1000000 || strconv.Itoa(n) != parts[1] || parts[2] != "0" && parts[2] != "1" {
			return nil
		}
		if _, exists := result[loc]; exists {
			return nil
		}
		sources[strings.TrimPrefix(path, module)] = true
		result[loc] = block{n, parts[2] == "1"}
	}
	if !slices.Equal(slices.Sorted(maps.Keys(sources)), files) {
		return nil
	}
	return result
}

// Count each source block once irrespective of which lane reached it.
func union(a, b profile) (hit, total int) {
	if len(a) == 0 || len(a) != len(b) {
		return 0, 0
	}
	for loc, x := range a {
		y, ok := b[loc]
		if !ok || x.n != y.n {
			return 0, 0
		}
		total += x.n
		if x.hit || y.hit {
			hit += x.n
		}
	}
	return hit, total
}
func threshold(hit, total int) bool { return total > 0 && hit <= total && 100*hit >= 90*total }

func main() {
	if os.Getenv("PERFENG_JOURNEY") != "" || os.Getenv("PERFENG_TEST_COSIGN") == "" {
		panic("coverage needs isolated test inputs")
	}
	root, err := os.MkdirTemp("", "perfeng-coverage-")
	must(err)
	defer os.RemoveAll(root)
	files, tests := inventory()
	child := root + "/children"
	must(os.Mkdir(child, 0700))
	bin := root + "/instrumented"
	must(os.Setenv("PERFENG_TEST_INSTALLER", bin))
	must(os.Setenv("PERFENG_COVERDIR", child))
	goRun(".", "build", "-buildvcs=false", "-cover", "-covermode=set", "-coverpkg=./cmd/...,./internal/...", "-o", bin, "./cmd/perfeng-install")
	exercise(".", tests, "-covermode=set", "-coverprofile="+root+"/unit")
	dirs, err := filepath.Glob(child + "/child-*")
	must(err)
	wantCases := strings.Fields("historical writable clean fresh book builder installer source descriptor bundle duplicate membership json withdrawn expired orphan member missing-proof root revision lost-output extra mode recovery consumer conflict")
	var gotCases []string
	for _, dir := range dirs {
		label, err := os.ReadFile(dir + "/bootstrap-case")
		if os.IsNotExist(err) {
			continue
		}
		must(err)
		gotCases = append(gotCases, string(label))
	}
	slices.Sort(gotCases)
	slices.Sort(wantCases)
	if len(dirs) != 80+len(wantCases) || !slices.Equal(gotCases, wantCases) {
		panic("incomplete installed invocation set")
	}
	dirs = append(dirs, child+"/admin")
	goRun(".", "tool", "covdata", "textfmt", "-i", strings.Join(dirs, ","), "-o", root+"/installed")
	hit, total := union(parse(read(root+"/unit"), files), parse(read(root+"/installed"), files))
	fmt.Printf("statements %d/%d across %d production files and %d tests\n", hit, total, len(files), len(tests))
	must(os.Unsetenv("PERFENG_COVERDIR"))
	tree, output := root+"/source", root+"/edges"
	must(os.MkdirAll(tree+"/tests", 0700))
	must(os.Mkdir(output, 0700))
	for _, path := range []string{"cmd", "internal", "docs", "tests/witness", "tests/fixtures"} {
		must(os.CopyFS(tree+"/"+path, os.DirFS(path)))
	}
	for _, path := range []string{"go.mod", "go.sum"} {
		must(os.WriteFile(tree+"/"+path, read(path), 0600))
	}
	var edges probes
	edges.stage(tree, output, files)
	goRun(tree, "build", "-trimpath", "-buildvcs=false", "-o", bin, "./cmd/perfeng-install")
	exercise(tree, tests)
	n := edges.count(output)
	fmt.Printf("branches %d/%d\n", n, len(edges))
	if !threshold(hit, total) || !threshold(n, len(edges)) {
		panic("coverage below 90% or evidence incomplete")
	}
}
