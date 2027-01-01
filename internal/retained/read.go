// Package retained reads bounded non-addressed metadata from retained custody.
package retained

import (
	"bytes"
	"context"
	"os"

	"github.com/stanimirivanov/deployment-primitives/bounded"
	"github.com/stanimirivanov/deployment-primitives/custody"
)

// Read returns the bytes only after revalidating the opened regular file.
func Read(ctx context.Context, root *os.Root, name string, limit int64) ([]byte, error) {
	file, err := custody.OpenRegular(root, name, nil)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var data bytes.Buffer
	if _, err := bounded.Copy(ctx, &data, file, limit); err != nil {
		return nil, err
	}
	if err := file.Check(); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}
