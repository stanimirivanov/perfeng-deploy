package release_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"github.com/stanimirivanov/perfeng-deploy/internal/release"
	"testing"
)

func TestLayer(t *testing.T) {
	for _, fault := range []string{"valid", "duplicate", "truncated", "trailing", "escape", "link", "corrupt"} {
		t.Run(fault, func(t *testing.T) {
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			name := "root/a.json"
			if fault == "escape" {
				name = "../a.json"
			}
			h := tar.Header{Name: name, Size: 2, Format: tar.FormatUSTAR}
			if fault == "link" {
				h.Typeflag = tar.TypeSymlink
				h.Linkname = "other"
				h.Size = 0
			}
			for i := 0; i < 2; i++ {
				if err := tw.WriteHeader(&h); err != nil {
					t.Fatal(err)
				}
				if h.Size > 0 {
					if _, err := tw.Write([]byte("{}")); err != nil {
						t.Fatal(err)
					}
				}
				if fault != "duplicate" {
					break
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			if fault == "truncated" {
				buf.Truncate(buf.Len() - 512)
			}
			if fault == "trailing" {
				buf.WriteByte(1)
			}
			var compressed bytes.Buffer
			w := gzip.NewWriter(&compressed)
			w.Write(buf.Bytes())
			w.Close()
			if fault == "corrupt" {
				compressed.Truncate(compressed.Len() - 1)
			}
			files, err := release.Layer(&compressed)
			if fault == "valid" {
				if err != nil || string(files[name]) != "{}" {
					t.Fatal(err)
				}
			} else if err == nil || files != nil {
				t.Fatal("accepted invalid layer")
			}
		})
	}
}
