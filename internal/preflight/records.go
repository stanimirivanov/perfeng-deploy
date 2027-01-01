package preflight

import (
	"context"
	"fmt"
	"os"

	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"github.com/stanimirivanov/perfeng-deploy/internal/retained"
)

// ReadRecords retains no partial input. Every read is anchored to the checked
// private session and the opened identity is checked again after the bounded read.
func ReadRecords(ctx context.Context, root *os.Root) (approval.RetainedRecords, error) {
	var records approval.RetainedRecords
	for _, record := range []struct {
		name  string
		limit int64
		value *[]byte
	}{
		{"enrollment/enrollment.json", 256 << 10, &records.Enrollment},
		{"enrollment/policy.dsse.json", 256 << 10, &records.Policy},
		{"anonymous/approval.dsse.json", 256 << 10, &records.Approval},
		{"anonymous/approval-membership.json", 3 << 20, &records.Membership},
		{"anonymous/receipt.json", 256 << 10, &records.Receipt},
	} {
		raw, err := retained.Read(ctx, root, record.name, record.limit)
		if err != nil {
			if record.name == "enrollment/policy.dsse.json" || record.name == "enrollment/enrollment.json" {
				return approval.RetainedRecords{}, fmt.Errorf("Operations: enrollment or signed policy unavailable")
			}
			return approval.RetainedRecords{}, fmt.Errorf("Operations: restore %s from the original approved session", record.name)
		}
		*record.value = raw
	}
	return records, nil
}
