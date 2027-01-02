package k3s_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/util/yaml"
)

// readYAML reads a YAML manifest file and unmarshals it into obj.
func readYAML(t *testing.T, path string, obj any) {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // path is a fixed manifest path passed by tests in this package.
	require.NoError(t, err)
	jsonData, err := yaml.ToJSON(data)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(jsonData, obj))
}

// TestRBACManifests_ScopedRole checks that the generated RBAC grants only
// the target Service in the default namespace, as a Role, not a ClusterRole.
func TestRBACManifests_ScopedRole(t *testing.T) {
	var role rbacv1.Role
	readYAML(t, "../config/rbac/role.yaml", &role)

	require.Equal(t, "default", role.Namespace)
	require.Len(t, role.Rules, 1)
	rule := role.Rules[0]
	require.Equal(t, []string{""}, rule.APIGroups)
	require.Equal(t, []string{"services"}, rule.Resources)
	require.Equal(t, []string{"kubernetes"}, rule.ResourceNames)
	require.ElementsMatch(t, []string{"get", "list", "watch", "update"}, rule.Verbs)

	var binding rbacv1.RoleBinding
	readYAML(t, "../config/rbac/role_binding.yaml", &binding)

	require.Equal(t, "default", binding.Namespace)
	require.Equal(t, "Role", binding.RoleRef.Kind)
	require.Equal(t, role.Name, binding.RoleRef.Name)
	require.Len(t, binding.Subjects, 1)
	require.Equal(t, rbacv1.ServiceAccountKind, binding.Subjects[0].Kind)
	require.Equal(t, "controller-manager", binding.Subjects[0].Name)
	require.Equal(t, "k3s-apiserver-loadbalancer-system", binding.Subjects[0].Namespace)
}
