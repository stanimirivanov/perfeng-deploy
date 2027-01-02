package layout_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stanimirivanov/deployment-primitives/transfer"
	"github.com/stanimirivanov/perfeng-deploy/internal/approval"
	"github.com/stanimirivanov/perfeng-deploy/internal/layout"
)

type recording func(*http.Request) (*http.Response, error)

func (f recording) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// Drive the real selector with recorded HTTPS responses. The installed
// offline source uses the same selector and never creates an HTTP client.
func TestRecordedAcquisition(t *testing.T) {
	const pkg = "ghcr.io/stanimirivanov/perfeng-deploy/releases@"
	const manifest = "application/vnd.oci.image.manifest.v1+json"
	const bundle = "application/vnd.dev.sigstore.bundle.v0.3+json"
	for _, tc := range []string{"valid", "historical", "redirect", "truncated", "missing", "cancel", "write", "foreign", "restored"} {
		t.Run(tc, func(t *testing.T) {
			fixture := "bootstrap"
			if tc == "historical" {
				fixture = "installer-provenance"
			}
			read := func(name string) []byte {
				b, e := os.ReadFile("../../tests/fixtures/" + fixture + "/" + name)
				if e != nil {
					t.Fatal(e)
				}
				return b
			}
			data := map[string][]byte{}
			put := func(raw []byte, media string) map[string]any {
				id := fmt.Sprintf("%x", sha256.Sum256(raw))
				data["blobs/sha256/"+id] = raw
				return map[string]any{"digest": "sha256:" + id, "size": len(raw), "mediaType": media}
			}
			root := put(read("layout/descriptor.json"), manifest)
			layer := put(read("provenance.json"), bundle)
			proof, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": manifest, "artifactType": bundle, "config": put([]byte("{}"), "application/vnd.oci.empty.v1+json"), "layers": []any{layer}, "subject": root})
			if err != nil {
				t.Fatal(err)
			}
			s := approval.Selection{Descriptor: pkg + root["digest"].(string), Bundle: pkg + put(proof, manifest)["digest"].(string)}
			if tc == "foreign" {
				s.Bundle = "other@" + s.Bundle
			}
			var calls int
			transport := recording(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "GET" || r.URL.Host != "recorded.invalid" || r.Header.Get("Authorization") != "" {
					t.Fatal("unapproved request")
				}
				name := strings.TrimPrefix(r.URL.Path, "/")
				b, ok := data[name]
				if !ok {
					b = read("layout/" + name)
				}
				res := &http.Response{StatusCode: 200, ContentLength: int64(len(b)), Header: http.Header{}}
				switch tc {
				case "redirect":
					res.StatusCode = 302
					res.Header.Set("Location", "https://other.invalid/file")
				case "truncated":
					b = b[:len(b)-1]
				case "missing":
					if calls == 3 {
						res.StatusCode = 404
					}
				}
				res.Body = io.NopCloser(bytes.NewReader(b))
				return res, nil
			})
			source := func(ctx context.Context, name string, n int64) ([]byte, error) {
				return transfer.Fetch(ctx, transport, transfer.Source{URL: "https://recorded.invalid/" + name, Allow: func(u url.URL) bool { return u.Host == "recorded.invalid" && u.Path == "/"+name }}, transfer.Limits{Bytes: n, Timeout: time.Second, Redirects: 1})
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc == "cancel" {
				cancel()
			}
			staged := map[string]bool{}
			err = layout.Acquire(ctx, s, source, func(name string, b []byte) error {
				if tc == "write" {
					return io.ErrShortWrite
				}
				if staged[name] || len(b) == 0 {
					t.Fatal("duplicate or empty staged member")
				}
				staged[name] = true
				return nil
			})
			if tc == "valid" || tc == "restored" {
				if err != nil || len(staged) != 13 || calls != 15 {
					t.Fatalf("calls=%d members=%d err=%v", calls, len(staged), err)
				}
			} else if err == nil || tc == "write" && !errors.Is(err, io.ErrShortWrite) || tc == "redirect" && calls != 1 || tc == "foreign" && calls != 0 || tc == "historical" && !strings.Contains(err.Error(), "Argo artifact type") {
				t.Fatalf("unexpected refusal: %v, %d calls", err, calls)
			}
		})
	}
}
