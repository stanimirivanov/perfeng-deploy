// Package cli describes the installer command grammar without dispatching effects.
package cli

import (
	"regexp"
	"strings"
	"unicode"
)

type Refusal struct {
	Code    string
	Message string
}

func (r *Refusal) Error() string { return r.Message }

var invalid = &Refusal{Code: "invalid-input", Message: "invalid command arguments"}
var invalidPath = &Refusal{Code: "checkout-host", Message: "Operations: bind a single absolute session or kubeconfig path"}
var digestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var targetPattern = regexp.MustCompile(`^perfeng/[a-z0-9-]+-disposable$`)

// Route describes the selected operation, its operands and authority boundary.
// A recognized route does not establish that the candidate implements it.
type Route struct {
	Operation string
	Effect    string
	Session   string
	Selection string
}

var transitions = map[string]string{
	"compare-project": "read", "preview-root": "read", "preview-root-sync": "read",
	"create-root": "target-write", "sync-root": "target-write",
	"database-roles": "target-write", "keycloak-database": "target-write",
	"deliver-seaweedfs": "target-write", "sync-postgres": "target-write", "sync-seaweedfs": "target-write",
	"deliver-postgres-tls": "target-write", "deliver-postgres-password": "target-write",
	"preview-migration": "read", "observe-migration": "read", "run-status": "read", "verify-original": "read",
}

// Parse checks one command, using the existing operand forms and one-use options.
func Parse(args []string) (Route, error) {
	if len(args) == 0 {
		return Route{}, invalid
	}
	command := args[0]
	if effect, ok := transitions[command]; ok {
		if len(args) == 3 && args[1] == "--" {
			return sessionRoute(command, effect, args[2], "")
		}
		if len(args) != 2 {
			return Route{}, invalid
		}
		return sessionRoute(command, effect, args[1], "")
	}
	if command != "preflight" && command != "acquire-approved" {
		return Route{}, invalid
	}
	positionals, option, value, err := operands(command, args[1:])
	if err != nil {
		return Route{}, err
	}
	if command == "acquire-approved" {
		if len(positionals) != 2 || option != "--anonymous" {
			return Route{}, invalid
		}
		if !digestPattern.MatchString(positionals[1]) {
			return Route{}, &Refusal{Code: "checkout-host", Message: "Operations: bind the approved descriptor digest"}
		}
		return sessionRoute(command, "local-write", positionals[0], positionals[1])
	}
	if len(positionals) != 1 {
		return Route{}, invalid
	}
	operation := map[string]string{
		"": "retained-release", "--stage": "stage-inputs", "--image-reader": "image-reader",
		"--cold-worker": "cold-worker", "--fresh-target": "vacancy", "--live-writer": "workload-access",
	}[option]
	if option == "--fresh-target" && !targetPattern.MatchString(value) {
		return Route{}, &Refusal{Code: "checkout-host", Message: "Infrastructure: select a disposable perfeng target"}
	}
	if option == "--live-writer" && !validPath(value) {
		return Route{}, invalidPath
	}
	return sessionRoute(operation, "read", positionals[0], value)
}

func operands(command string, args []string) ([]string, string, string, error) {
	var positional []string
	var option, value string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			continue
		}
		if option != "" {
			return nil, "", "", invalid
		}
		name, supplied, equal := strings.Cut(arg, "=")
		if command == "acquire-approved" && name == "--anonymous" && !equal {
			option = name
			continue
		}
		if command != "preflight" {
			return nil, "", "", invalid
		}
		switch name {
		case "--image-reader", "--cold-worker":
			if equal {
				return nil, "", "", invalid
			}
		case "--stage", "--fresh-target", "--live-writer":
			if !equal {
				i++
				if i == len(args) || strings.HasPrefix(args[i], "-") {
					return nil, "", "", invalid
				}
				supplied = args[i]
			}
			value = supplied
		default:
			return nil, "", "", invalid
		}
		option = name
	}
	return positional, option, value, nil
}

func sessionRoute(operation, effect, session, selection string) (Route, error) {
	if !validPath(session) {
		return Route{}, invalidPath
	}
	return Route{Operation: operation, Effect: effect, Session: session, Selection: selection}, nil
}

func validPath(path string) bool {
	if len(path) < 2 || !strings.HasPrefix(path, "/") {
		return false
	}
	for _, part := range strings.Split(path, "/") {
		if part == ".." {
			return false
		}
	}
	for _, char := range path {
		if !unicode.IsLetter(char) && !unicode.IsNumber(char) && !strings.ContainsRune("/._-", char) {
			return false
		}
	}
	return true
}
