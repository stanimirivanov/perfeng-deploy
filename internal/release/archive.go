// Package release reproduces the enrolled release from verified OCI snapshots.
package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"github.com/stanimirivanov/perfeng-deploy/internal/layout"
	"io"
	"io/fs"
	"strings"
)

var errArchive = errors.New("invalid retained release archive")

// Layer reads only the producer's regular USTAR JSON members. Never extract paths.
func Layer(src io.Reader) (map[string][]byte, error) {
	gz, err := gzip.NewReader(src)
	if err != nil {
		return nil, errArchive
	}
	defer gz.Close()
	raw, err := io.ReadAll(io.LimitReader(gz, layout.LayerLimit+1))
	if err != nil || len(raw) > layout.LayerLimit {
		return nil, errArchive
	}
	files := map[string][]byte{}
	for len(raw) >= 1024 {
		if raw[0] == 0 {
			if len(bytes.Trim(raw, "\x00")) != 0 {
				return nil, errArchive
			}
			return files, nil
		}
		// Check the physical header before archive/tar can consume extension records.
		if raw[156] != tar.TypeReg {
			return nil, errArchive
		}
		h, err := tar.NewReader(bytes.NewReader(raw)).Next()
		if err != nil || h.Format != tar.FormatUSTAR || h.Size < 0 || h.Size > 16<<20 || !fs.ValidPath(h.Name) || strings.Contains(h.Name, "\\") || !strings.HasSuffix(h.Name, ".json") || len(files) >= 10000 {
			return nil, errArchive
		}
		if _, exists := files[h.Name]; exists {
			return nil, errArchive
		}
		end := 512 + int(h.Size)
		next := (end + 511) &^ 511
		if next > len(raw) {
			return nil, errArchive
		}
		files[h.Name] = raw[512:end:end]
		raw = raw[next:]
	}
	return nil, errArchive
}
