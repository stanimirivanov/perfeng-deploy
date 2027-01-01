package retained

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Independently enumerate the allowed effects for this graph. The 17 staged
// files and four directories must be synchronized before the sole rename.
func bootstrapReport(raw []byte, revision, mode, run, installer, book string) string {
	var header struct{ Authority string }
	if !sha.MatchString(revision) || !challenge.MatchString(run) || mode != "0" && mode != "1" || json.Unmarshal(raw, &header) != nil || !traceHash.MatchString(header.Authority) {
		return ""
	}
	type doc = map[string]any
	var cases []doc
	for _, name := range strings.Fields("historical writable clean fresh book builder installer source descriptor bundle duplicate membership json withdrawn expired orphan storage before-rename member missing-proof root revision lost-output extra mode recovery consumer conflict") {
		exit, proofs, renames, syncs := 1, 0, 0, 0
		switch name {
		case "historical":
			syncs = 6
		case "writable":
			proofs, syncs = 1, 21
		case "clean":
			exit, proofs, renames, syncs = 0, 2, 1, 23
		case "fresh":
			exit, proofs = 0, 1
		case "storage":
			syncs = 1
		case "before-rename":
			proofs, renames, syncs = 1, 1, 21
		case "missing-proof":
			syncs = 3
		case "root":
			syncs = 21
		case "revision":
			proofs, syncs = 1, 21
		case "lost-output":
			proofs, renames, syncs = 2, 1, 23
		case "recovery":
			exit, proofs, syncs = 0, 1, 1
		case "consumer":
			exit, proofs = 0, 1
		}
		cases = append(cases, doc{"case": name, "exit": exit, "proofs": proofs, "renames": renames, "syncs": syncs, "injected": name == "before-rename" || name == "storage"})
	}
	expected, err := json.Marshal(doc{"authority": header.Authority, "book": book, "installer": installer, "challenge": run, "mode": mode, "revision": revision, "descriptor": "sha256:155758461c94d72cff9477c69278324c809ede1858c92d9eee8133c187d6eea5", "observations": cases})
	if err != nil || !bytes.Equal(expected, raw) {
		return ""
	}
	return header.Authority
}

func TestBootstrapEvidence(t *testing.T) {
	base := os.Getenv("PERFENG_BOOTSTRAP_PAIR")
	if base == "" {
		if os.Getenv("PERFENG_CHECK_JOURNEY") != "" {
			t.Fatal("missing bootstrap pair")
		}
		t.Skip("requires recorded bootstrap pair")
	}
	revision, mode, run := os.Getenv("PERFENG_JOURNEY_REVISION"), os.Getenv("CGO_ENABLED"), os.Getenv("PERFENG_CHALLENGE")
	installer, book := digest(load(t, os.Getenv("PERFENG_TEST_INSTALLER"))), digest(load(t, "../../../docs/installer-runbook.md"))
	seen := map[string]bool{}
	for _, slot := range []string{"1", "2"} {
		report := load(t, base+slot)
		verify := func(b []byte) string { return bootstrapReport(b, revision, mode, run, installer, book) }
		authority := verify(report)
		if authority == "" || seen[authority] {
			t.Fatalf("missing, stale or mixed bootstrap session %s", slot)
		}
		seen[authority] = true
		for _, bad := range [][]byte{nil, bytes.Replace(report, []byte(revision), bytes.Repeat([]byte("!"), 40), 1), bytes.Replace(report, []byte(installer), []byte("changed"), 1), bytes.Replace(report, []byte(`"renames":1`), []byte(`"renames":0`), 1), bytes.Replace(report, []byte(`"case":"consumer"`), []byte(`"case":"recovery"`), 1)} {
			if verify(bad) != "" || verify(report) != authority {
				t.Fatal("bootstrap evidence mutation or restoration failed")
			}
		}
	}
	t.Log("verified both independent bootstrap sessions and restoration")
}
