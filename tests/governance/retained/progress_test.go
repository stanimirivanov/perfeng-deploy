package retained

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
)

func TestBrokenFoundations(t *testing.T) {
	// #311's separate marker and execution observations, in causal order.
	clean := []string{"setup", "receipt reopened", "vacancy", "image-reader", "root sync", "stage-inputs",
		"sync-postgres:original", "sync-postgres:original", "sync-seaweedfs:original", "foundations",
		"Storage and Operations bootstrap Secret", "Database CA", "Database roles Secret", "Database Keycloak Secret",
		"Infrastructure and Operations registry Secret", "owner deliveries", "cold pull", "preparation worklist", "roles preview", "roles approval",
		"original readiness consumed", "database-roles", "roles-verified", "sync-postgres:snapshot", "recovery sync-postgres", "sync-seaweedfs:snapshot", "recovery sync-seaweedfs"}
	check := func(t *testing.T, events []string, last, gap string, pass bool) {
		t.Helper()
		for i := range 2 {
			pair := [2][]string{clean, clean}
			pair[i] = events
			verified, missing := [2]string{"foundations", "foundations"}, [2]string{"unknown", "unknown"}
			verified[i], missing[i] = last, gap
			status := "failed"
			if pass {
				status = "passed"
			}
			want := fmt.Sprintf(`{"baseline":%q,"installation":"unproven","verified_by_session":[%q,%q],"first_missing":[%q,%q]}`+"\n", status, verified[0], verified[1], missing[0], missing[1])
			message := fmt.Sprintf("Historical offline replay %s. Last verified per session %s, %s. First missing handoffs %s, %s. No installation claim.\n", status, verified[0], verified[1], missing[0], missing[1])
			var out, summary bytes.Buffer
			if reportProgress(&out, &summary, historical, pair) != pass || out.String() != want || summary.String() != message {
				t.Errorf("slot %d: %s %s", i+1, out.String(), summary.String())
			}
			t.Logf("slot %d: %s%s", i+1, out.String(), summary.String())
		}
	}
	check(t, clean, "foundations", "unknown", true)
	for name, events := range map[string][]string{
		"removed":                          slices.Delete(slices.Clone(clean), 6, 7),
		"substituted":                      slices.Replace(slices.Clone(clean), 8, 9, "private-path"),
		"reordered":                        slices.Replace(slices.Clone(clean), 7, 9, clean[8], clean[7]),
		"premature":                        slices.Insert(slices.Delete(slices.Clone(clean), 8, 9), 6, clean[8]),
		"early recovery":                   slices.Insert(slices.Delete(slices.Clone(clean), 23, 24), 21, clean[23]),
		"snapshot before roles witness":    slices.Insert(slices.Delete(slices.Clone(clean), 23, 24), 22, clean[23]),
		"seaweed recovery before postgres": slices.Insert(slices.Delete(slices.Clone(clean), 25, 26), 23, clean[25]),
		"omitted recovery":                 slices.Delete(slices.Clone(clean), 23, 24),
		"substituted recovery":             slices.Replace(slices.Clone(clean), 25, 26, "private-path"),
		"reordered recovery":               slices.Replace(slices.Clone(clean), 23, 26, clean[25], clean[24], clean[23]),
		"snapshot before originals":        slices.Insert(slices.Clone(clean), 6, clean[25]),
		"missing marker":                   slices.Delete(slices.Clone(clean), 9, 10),
	} {
		t.Run(name, func(t *testing.T) { check(t, events, "stage-inputs", "foundations", false) })
	}
	check(t, slices.Insert(slices.Delete(slices.Clone(clean), 6, 7), 5, clean[6]), "root sync", "foundations", false)
	check(t, clean[:2], "receipt reopened", "vacancy", false)
	check(t, nil, "unknown", "setup", false)
	check(t, slices.Delete(slices.Clone(clean), 12, 13), "foundations", "Database roles Secret", false)
	check(t, clean, "foundations", "unknown", true)
}
