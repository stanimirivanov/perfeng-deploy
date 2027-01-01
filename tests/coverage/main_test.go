package main

import (
	"strings"
	"testing"
)

func TestCoverageControls(t *testing.T) {
	if threshold(899, 1000) || threshold(0, 0) || threshold(2, 1) || !threshold(9, 10) {
		t.Fatal("threshold")
	}
	const sample = "mode: set\n" + module + "a.go:1.1,1.3 2 0\n" + module + "a.go:2.1,2.4 1 1\n"
	parseOne := func(text string) profile { return parse([]byte(text), []string{"a.go"}) }
	for _, bad := range []string{strings.Replace(sample, "1.1,1.3", "oops", 1), strings.Replace(sample, "2.1,2.4", "1.2,1.4", 1)} {
		if _, total := union(parseOne(bad), parseOne(bad)); total != 0 {
			t.Fatal("invalid source spans")
		}
	}
	a := parseOne(sample)
	if x, n := union(a, parseOne(strings.Replace(sample, "2 0", "2 1", 1))); x != 3 || n != 3 {
		t.Fatal("overlapping lines counted incorrectly")
	}
	for _, bad := range []string{"", sample + strings.Split(sample, "\n")[1] + "\n", strings.Replace(sample, "2 0", "3 0", 1), strings.Replace(sample, "1.1", "1.2", 1), strings.Replace(sample, "a.go", "unknown.go", 1), strings.Replace(sample, "2 0", "2 9", 1), strings.Split(sample, "2.1")[0]} {
		if _, n := union(a, parseOne(bad)); n != 0 {
			t.Fatal("corrupt coverage accepted")
		}
	}
	want := map[string]bool{"a/TestA": true}
	const pass = `{"Package":"a","Test":"TestA","Action":"pass"}` + "\n"
	if !membership([]byte(pass), want) {
		t.Fatal("membership")
	}
	for _, bad := range []string{"", pass + pass, strings.Replace(pass, "pass", "skip", 1), strings.Replace(pass, "A", "B", 1)} {
		if membership([]byte(bad), want) {
			t.Fatal("test membership gap")
		}
	}
	var p probes
	_, src := p.instrument("p.go", []byte("package p\nfunc test(x bool){if x && x { }; for x {}; switch x {case true:}; require(x)}"))
	if len(p) != 8 || strings.Count(string(src), "x && x") != 1 {
		t.Fatal("decision coverage incomplete")
	}
}
