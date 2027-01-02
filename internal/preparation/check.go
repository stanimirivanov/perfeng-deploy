// Package preparation verifies rendered Job templates against the Deploy policy.
package preparation

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	psa "k8s.io/pod-security-admission/api"
	"k8s.io/pod-security-admission/policy"
	kjson "sigs.k8s.io/json"
)

// Check returns the adapter violation text or an error for an invalid template.
func Check(data []byte) (string, error) {
	var template corev1.PodTemplateSpec
	strictErrors, err := kjson.UnmarshalStrict(data, &template)
	if err != nil {
		return "", err
	}
	if len(strictErrors) != 0 {
		return "", strictErrors[0]
	}
	if len(template.Spec.Containers) == 0 {
		return "", fmt.Errorf("preparation Pod has no containers")
	}
	evaluator, err := policy.NewEvaluator(policy.DefaultChecks(), nil)
	if err != nil {
		return "", err
	}
	profile := psa.LevelVersion{Level: psa.LevelRestricted, Version: psa.MajorMinorVersion(1, 35)}
	result := policy.AggregateCheckResults(evaluator.EvaluatePod(profile, &template.ObjectMeta, &template.Spec))
	violation := ""
	if !result.Allowed {
		violation = fmt.Sprintf("Kubernetes Restricted v1.35: %s", result.ForbiddenDetail())
	} else {
		violation = preparationViolation(&template.Spec)
	}
	return violation, nil
}

func preparationViolation(pod *corev1.PodSpec) string {
	if pod.OS != nil && pod.OS.Name != corev1.Linux {
		return "preparation Pods must use Linux"
	}
	defaults := pod.SecurityContext
	if defaults == nil {
		defaults = &corev1.PodSecurityContext{}
	}
	for _, group := range [][]corev1.Container{pod.Containers, pod.InitContainers} {
		for _, container := range group {
			if violation := containerViolation(defaults, container.SecurityContext); violation != "" {
				return fmt.Sprintf("container %s: %s", container.Name, violation)
			}
		}
	}
	for _, container := range pod.EphemeralContainers {
		if violation := containerViolation(defaults, container.SecurityContext); violation != "" {
			return fmt.Sprintf("ephemeral container %s: %s", container.Name, violation)
		}
	}
	return ""
}

func containerViolation(defaults *corev1.PodSecurityContext, context *corev1.SecurityContext) string {
	if context == nil || context.ReadOnlyRootFilesystem == nil || !*context.ReadOnlyRootFilesystem {
		return "preparation containers must use a read-only root filesystem"
	}
	user, nonRoot, seccomp := context.RunAsUser, context.RunAsNonRoot, context.SeccompProfile
	if user == nil {
		user = defaults.RunAsUser
	}
	if nonRoot == nil {
		nonRoot = defaults.RunAsNonRoot
	}
	if seccomp == nil {
		seccomp = defaults.SeccompProfile
	}
	if nonRoot == nil || !*nonRoot || user == nil || *user <= 0 {
		return "preparation containers must run as nonroot with runAsNonRoot and a nonzero runAsUser"
	}
	if seccomp == nil || seccomp.Type != corev1.SeccompProfileTypeRuntimeDefault {
		return "preparation containers must use RuntimeDefault seccomp"
	}
	if context.Capabilities != nil && len(context.Capabilities.Add) != 0 {
		return "preparation containers must leave all capabilities dropped"
	}
	return ""
}
