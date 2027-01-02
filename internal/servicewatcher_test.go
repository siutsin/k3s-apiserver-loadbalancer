package k3s_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	k3s "github.com/siutsin/k3s-apiserver-loadbalancer/internal"
)

const (
	targetServiceName      = "kubernetes"
	targetServiceNamespace = "default"
)

type errClient struct {
	client.Client
	getErr    error
	updateErr error
}

func (c errClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if c.getErr != nil {
		return c.getErr
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c errClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if c.updateErr != nil {
		return c.updateErr
	}
	return c.Client.Update(ctx, obj, opts...)
}

func testScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(s))
	return s
}

func clusterIPService(name, namespace string) *corev1.Service {
	return &corev1.Service{
		Name:            name,
		Namespace:       namespace,
		ResourceVersion: "1",
		Spec: corev1.ServiceSpec{
			Type: corev1.ServiceTypeClusterIP,
		},
	}
}

func TestServiceWatcherReconciler_LoadBalancerUpdate(t *testing.T) {
	svc := clusterIPService(targetServiceName, targetServiceNamespace)
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(svc).Build()
	reconciler := &k3s.ServiceWatcherReconciler{Client: c}

	_, err := reconciler.Reconcile(context.Background(), ctrl.Request{
		Name: targetServiceName, Namespace: targetServiceNamespace,
	})
	require.NoError(t, err)

	updated := &corev1.Service{}
	require.NoError(t, c.Get(context.Background(), types.NamespacedName{
		Name: targetServiceName, Namespace: targetServiceNamespace,
	}, updated))
	require.Equal(t, corev1.ServiceTypeLoadBalancer, updated.Spec.Type)
}

func TestServiceWatcherReconciler_GetError(t *testing.T) {
	c := errClient{
		Client: fake.NewClientBuilder().WithScheme(testScheme(t)).Build(),
		getErr: errors.New("get failed"),
	}
	reconciler := &k3s.ServiceWatcherReconciler{Client: c}

	_, err := reconciler.Reconcile(context.Background(), ctrl.Request{
		Name: targetServiceName, Namespace: targetServiceNamespace,
	})
	require.Error(t, err)
}

func TestServiceWatcherReconciler_UpdateError(t *testing.T) {
	svc := clusterIPService(targetServiceName, targetServiceNamespace)
	c := errClient{
		Client:    fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(svc).Build(),
		updateErr: errors.New("update failed"),
	}
	reconciler := &k3s.ServiceWatcherReconciler{Client: c}

	_, err := reconciler.Reconcile(context.Background(), ctrl.Request{
		Name: targetServiceName, Namespace: targetServiceNamespace,
	})
	require.Error(t, err)
}

func TestServiceWatcherReconciler_SkipsNonTarget(t *testing.T) {
	tests := []struct {
		name, namespace string
	}{
		{name: "other-service", namespace: "kube-system"},
		{name: "other-service", namespace: "default"},
		{name: "kubernetes", namespace: "kube-system"},
	}
	for _, tt := range tests {
		t.Run(tt.namespace+"/"+tt.name, func(t *testing.T) {
			svc := clusterIPService(tt.name, tt.namespace)
			c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(svc).Build()
			reconciler := &k3s.ServiceWatcherReconciler{Client: c}

			_, err := reconciler.Reconcile(context.Background(), ctrl.Request{
				Name: tt.name, Namespace: tt.namespace,
			})
			require.NoError(t, err)

			unchanged := &corev1.Service{}
			require.NoError(t, c.Get(context.Background(), types.NamespacedName{
				Name: tt.name, Namespace: tt.namespace,
			}, unchanged))
			require.Equal(t, corev1.ServiceTypeClusterIP, unchanged.Spec.Type)
		})
	}
}

// TestCacheOptions_ScopesServiceCacheToTarget checks that the manager cache
// only watches the target Service, with a metadata.name field selector so a
// Role with resourceNames [kubernetes] authorises list and watch.
func TestCacheOptions_ScopesServiceCacheToTarget(t *testing.T) {
	opts := k3s.CacheOptions()

	var found bool
	for obj, byObject := range opts.ByObject {
		if _, ok := obj.(*corev1.Service); !ok {
			continue
		}
		found = true
		require.Len(t, byObject.Namespaces, 1)
		cfg, ok := byObject.Namespaces["default"]
		require.True(t, ok, "cache must be scoped to the default namespace")
		require.NotNil(t, cfg.FieldSelector)
		require.True(t, cfg.FieldSelector.Matches(fields.Set{"metadata.name": "kubernetes"}))
		require.False(t, cfg.FieldSelector.Matches(fields.Set{"metadata.name": "other-service"}))
	}
	require.True(t, found, "cache options must configure the Service informer")

	// No other object type may fall back to a cluster-wide informer.
	require.Empty(t, opts.DefaultNamespaces)
	for obj := range opts.ByObject {
		require.IsType(t, &corev1.Service{}, obj)
	}
}

func TestServiceWatcherReconciler_SkipsAlreadyLoadBalancer(t *testing.T) {
	svc := clusterIPService(targetServiceName, targetServiceNamespace)
	svc.Spec.Type = corev1.ServiceTypeLoadBalancer
	c := fake.NewClientBuilder().WithScheme(testScheme(t)).WithObjects(svc).Build()
	reconciler := &k3s.ServiceWatcherReconciler{Client: c}

	_, err := reconciler.Reconcile(context.Background(), ctrl.Request{
		Name: targetServiceName, Namespace: targetServiceNamespace,
	})
	require.NoError(t, err)
}
