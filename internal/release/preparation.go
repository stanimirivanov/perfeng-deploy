package release

import (
	"encoding/json"
	"errors"
	"github.com/stanimirivanov/perfeng-deploy/internal/preparation"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
	"strings"
)

// CheckPreparation checks the very same rendered JSON members already bound
// to the payload by Inspect. No candidate template or executable is run.
func CheckPreparation(layer map[string][]byte) error {
	jobs := 0
	for name, raw := range layer {
		if !strings.HasPrefix(name, "preparation/") {
			continue
		}
		obj, err := retained.Decode(raw)
		if err != nil {
			return err
		}
		if obj["kind"] == "ConfigMap" {
			continue
		}
		if obj["kind"] != "Job" || obj["apiVersion"] != "batch/v1" {
			return errors.New("unknown preparation resource")
		}
		spec, _ := obj["spec"].(map[string]any)
		data, err := json.Marshal(spec["template"])
		if err != nil {
			return err
		}
		reason, err := preparation.Check(data)
		if err != nil || reason != "" {
			return errors.New("preparation template refused")
		}
		jobs++
	}
	if jobs == 0 {
		return errors.New("missing preparation Jobs")
	}
	return nil
}
