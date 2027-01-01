// Package witness is the wire format of the synthetic test observations.
// It owns neither the installed decisions nor their expected values.
package witness

import "time"

type Call struct {
	Operation  string
	Exit       int
	Host       bool
	Proof      string
	Trace      string
	Delivery   string `json:",omitempty"`
	Diagnostic string `json:",omitempty"`
	Policy     []byte `json:",omitempty"`
}

type Observation struct {
	Run, Report     string
	Cosign, Kubectl string
	Slot            int
	Start, End      time.Time
	Inputs          map[string][]byte
	Before, After   string
	Calls           []Call
}

type Signed struct {
	Observation
	Signature []byte
}
