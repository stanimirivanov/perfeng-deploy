package approval_test

import (
	"os"
	"reflect"
	"testing"
)

type observation struct {
	Exit               int
	HostOpened         bool
	Output, Diagnostic string
}

type journey struct {
	Baseline, Vacancy, Missing, Restored observation
	Proposals                            []string
}

func TestInstalled(t *testing.T) {
	bin, cosign := os.Getenv("PERFENG_TEST_INSTALLER"), os.Getenv("PERFENG_TEST_COSIGN")
	report := os.Getenv("PERFENG_JOURNEY")
	if bin == "" && cosign == "" && report == "" {
		t.Skip("requires installed binary and pinned native tools")
	}
	if bin == "" || cosign == "" {
		t.Fatal("incomplete installed tool selection")
	}
	digest := hash(read(t, bin))
	book := hash(read(t, "../../docs/installer-runbook.md"))
	inventory := hash(read(t, "../../docs/deployment-mechanisms.csv"))
	first := installedSession(t, bin, cosign)
	second := installedSession(t, bin, cosign)
	if !reflect.DeepEqual(first, second) || hash(read(t, bin)) != digest {
		t.Fatal("installed sessions disagree")
	}
	if report != "" {
		f, err := os.OpenFile(report, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		must(t, err)
		_, err = f.Write(encoded(t, map[string]any{"binary": digest, "book": book, "inventory": inventory, "sessions": []journey{first, second}}))
		must(t, err)
		must(t, f.Close())
	}
}
