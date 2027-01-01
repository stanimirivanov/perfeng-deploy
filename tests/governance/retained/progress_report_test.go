package retained

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
)

// A checkpoint needs all of its executions at this position, followed by
// its verified marker. Never search ahead for a replacement after a gap.
type checkpoint struct {
	marker     string
	executions []string
}

type replay struct {
	label, ceiling, next string
	steps                []checkpoint
}

// #311 is a refusal fixture only. Even on a complete trace the historical
// failure diagnostic never establishes preparation or an installation.
var historical = replay{"Historical offline replay", "foundations", "unknown", []checkpoint{
	{"setup", nil}, {"receipt reopened", nil}, {"vacancy", nil}, {"image-reader", nil}, {"root sync", nil}, {"stage-inputs", nil},
	{"foundations", []string{"sync-postgres:original", "sync-postgres:original", "sync-seaweedfs:original"}},
	{"Storage and Operations bootstrap Secret", nil}, {"Database CA", nil}, {"Database roles Secret", nil},
	{"Database Keycloak Secret", nil}, {"Infrastructure and Operations registry Secret", nil},
	{"owner deliveries", nil}, {"cold pull", nil}, {"preparation worklist", nil}, {"roles preview", nil}, {"roles approval", nil},
	{"original readiness consumed", nil}, {"database-roles", nil},
	{"recovery sync-postgres", []string{"roles-verified", "sync-postgres:snapshot"}},
	{"recovery sync-seaweedfs", []string{"sync-seaweedfs:snapshot"}},
}}

type progress struct {
	Baseline     string    `json:"baseline"`
	Installation string    `json:"installation"`
	Last         [2]string `json:"verified_by_session"`
	Missing      [2]string `json:"first_missing"`
}

func (r replay) prefix(events []string) (string, string, bool) {
	last := "unknown"
	for _, step := range r.steps {
		for _, execution := range step.executions {
			if len(events) == 0 || events[0] != execution {
				return last, step.marker, false
			}
			events = events[1:]
		}
		if len(events) == 0 || events[0] != step.marker {
			// A launch before its predecessor invalidates the foundation handoff,
			// even when a later marker would otherwise hide the early recovery.
			if len(events) > 0 && r.ceiling == "foundations" && foundationLaunch(events[0]) {
				if last == "foundations" {
					last = "stage-inputs"
				}
				return last, "foundations", false
			}
			return last, step.marker, false
		}
		events = events[1:]
		if last != r.ceiling {
			last = step.marker
		}
	}
	return last, r.next, len(events) == 0
}

func reportProgress(out, summary io.Writer, r replay, pair [2][]string) bool {
	p := progress{Baseline: "passed", Installation: "unproven"}
	for i, events := range pair {
		var ok bool
		p.Last[i], p.Missing[i], ok = r.prefix(events)
		if !ok {
			p.Baseline = "failed"
		}
	}
	if json.NewEncoder(out).Encode(p) != nil {
		return false
	}
	_, err := fmt.Fprintf(summary, "%s %s. Last verified per session %s, %s. First missing handoffs %s, %s. No installation claim.\n", r.label, p.Baseline, p.Last[0], p.Last[1], p.Missing[0], p.Missing[1])
	return err == nil && p.Baseline == "passed"
}

func foundationLaunch(event string) bool {
	for _, step := range historical.steps {
		if slices.Contains(step.executions, event) {
			return true
		}
	}
	return false
}
