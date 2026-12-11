// check-preparation-pod adapts Kubernetes Pod Security Admission for offline rendering.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	corev1 "k8s.io/api/core/v1"
	psa "k8s.io/pod-security-admission/api"
	"k8s.io/pod-security-admission/policy"
	kjson "sigs.k8s.io/json"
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
	var template corev1.PodTemplateSpec
	strictErrors, err := kjson.UnmarshalStrict(data, &template)
	if err != nil {
		return err
	}
	if len(strictErrors) != 0 {
		return strictErrors[0]
	}
	if len(template.Spec.Containers) == 0 {
		return fmt.Errorf("preparation Pod has no containers")
	}
	evaluator, err := policy.NewEvaluator(policy.DefaultChecks(), nil)
	if err != nil {
		return err
	}
	profile := psa.LevelVersion{Level: psa.LevelRestricted, Version: psa.MajorMinorVersion(1, 35)}
	result := policy.AggregateCheckResults(evaluator.EvaluatePod(profile, &template.ObjectMeta, &template.Spec))
	violation := ""
	if !result.Allowed {
		violation = fmt.Sprintf("Kubernetes Restricted v1.35: %s", result.ForbiddenDetail())
	} else {
		violation = preparationViolation(&template.Spec)
	}
	return json.NewEncoder(output).Encode(map[string]string{"violation": violation})
}

func preparationViolation(pod *corev1.PodSpec) string {
	if pod.OS != nil && pod.OS.Name != corev1.Linux {
		return "preparation Pods must use Linux"
	}
	defaults := pod.SecurityContext
	if defaults == nil || defaults.RunAsNonRoot == nil || !*defaults.RunAsNonRoot ||
		defaults.RunAsUser == nil || *defaults.RunAsUser <= 0 {
		return "preparation Pods must set runAsNonRoot and a nonzero runAsUser"
	}
	if defaults.SeccompProfile == nil || defaults.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		return "preparation Pods must set RuntimeDefault seccomp"
	}
	for _, group := range [][]corev1.Container{pod.Containers, pod.InitContainers} {
		for _, container := range group {
			if violation := containerViolation(container.SecurityContext); violation != "" {
				return fmt.Sprintf("container %s: %s", container.Name, violation)
			}
		}
	}
	for _, container := range pod.EphemeralContainers {
		if violation := containerViolation(container.SecurityContext); violation != "" {
			return fmt.Sprintf("ephemeral container %s: %s", container.Name, violation)
		}
	}
	return ""
}

func containerViolation(context *corev1.SecurityContext) string {
	if context == nil || context.ReadOnlyRootFilesystem == nil || !*context.ReadOnlyRootFilesystem {
		return "preparation containers must use a read-only root filesystem"
	}
	if context.RunAsUser != nil && *context.RunAsUser <= 0 || context.RunAsNonRoot != nil && !*context.RunAsNonRoot {
		return "preparation containers must run as nonroot"
	}
	if context.SeccompProfile != nil && context.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		return "preparation containers must use RuntimeDefault seccomp"
	}
	if context.Capabilities != nil && len(context.Capabilities.Add) != 0 {
		return "preparation containers must leave all capabilities dropped"
	}
	return ""
}
