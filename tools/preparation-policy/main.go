// check-preparation-pod adapts Kubernetes Pod Security Admission for offline rendering.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/stanimirivanov/perfeng-deploy/internal/preparation"
)

func main() {
	if err := check(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func check(input io.Reader, output io.Writer) error {
	data, err := io.ReadAll(input)
	if err != nil {
		return err
	}
	violation, err := preparation.Check(data)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(map[string]string{"violation": violation})
}
