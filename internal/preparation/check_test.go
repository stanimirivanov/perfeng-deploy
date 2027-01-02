package preparation_test

import (
	"github.com/stanimirivanov/perfeng-deploy/internal/preparation"
	"strings"
	"testing"
)

func TestPreparationTemplate(t *testing.T) {
	const good = `{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":1000,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"init","image":"check","securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}}}]}}`
	for _, raw := range []string{good, strings.Replace(good, "Filesystem\":true", "Filesystem\":false", 1), strings.Replace(good, "RuntimeDefault", "Unconfined", 1), `{"spec":{}}`, `{"unknown":true}`, good} {
		reason, err := preparation.Check([]byte(raw))
		if (err == nil && reason == "") != (raw == good) {
			t.Fatalf("unexpected preparation decision: %q %v", reason, err)
		}
	}
}
