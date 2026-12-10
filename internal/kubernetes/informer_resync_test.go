package kubernetes

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/cat-cc-Lcos/FNCache/internal/kubernetes/queue"
	"github.com/cat-cc-Lcos/FNCache/internal/reconcile"
)

func TestInformerFactoryResyncPeriodPreservesExplicitValue(t *testing.T) {
	tests := []struct {
		name    string
		options InformerOptions
		period  time.Duration
	}{
		{name: "zero periods", options: InformerOptions{}},
		{name: "handler compensates zero factory", options: InformerOptions{HandlerResyncPeriod: time.Second}, period: time.Second},
		{name: "explicit factory wins", options: InformerOptions{ResyncPeriod: time.Second, HandlerResyncPeriod: time.Minute}, period: time.Second},
		{name: "legacy equal periods", options: InformerOptions{ResyncPeriod: time.Minute, HandlerResyncPeriod: time.Minute}, period: time.Minute},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := informerFactoryResyncPeriod(test.options); got != test.period {
				t.Fatalf("factory resync period = %v, want %v", got, test.period)
			}
		})
	}
}

func TestInformerSourceOptionsDisableHandlerResyncButKeepWatchDispatch(t *testing.T) {
	client := fake.NewSimpleClientset(informerPod(), informerNode())
	var updateActions, podEvents, nodeEvents atomic.Int32
	client.PrependReactor("update", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		updateActions.Add(1)
		return false, nil, nil
	})
	source, err := NewInformerSourceWithOptions(client, NewSnapshotStore(), InformerOptions{ResyncPeriod: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	classifier, _ := NewEventClassifier("node-a")
	target, _ := queue.New(queue.DefaultConfig())
	t.Cleanup(target.ShutDown)
	dispatcher := &EventDispatcher{source: source, classifier: classifier, queue: target}
	if err := source.attachEventHandlers(func(oldObj, newObj interface{}) {
		podEvents.Add(1)
		dispatcher.dispatchPod(oldObj, newObj)
	}, func(oldObj, newObj interface{}) {
		nodeEvents.Add(1)
		dispatcher.dispatchNode(oldObj, newObj)
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go source.Run(ctx)
	if err := source.WaitForSync(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return podEvents.Load() == 1 && nodeEvents.Load() == 1 })
	drainDispatchQueue(target)

	if err := updateInformerPod(ctx, client, "2", func(pod *corev1.Pod) { pod.Labels = map[string]string{"metadata-only": "true"} }); err != nil {
		t.Fatal(err)
	}
	if err := updateInformerNode(ctx, client, "2", func(node *corev1.Node) { node.Labels = map[string]string{"metadata-only": "true"} }); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return podEvents.Load() == 2 && nodeEvents.Load() == 2 })
	if updateActions.Load() != 2 || target.Len() != 0 {
		t.Fatalf("metadata-only dispatch: updates=%d queue=%d", updateActions.Load(), target.Len())
	}

	time.Sleep(1200 * time.Millisecond)
	if podEvents.Load() != 2 || nodeEvents.Load() != 2 {
		t.Fatalf("handler resync was not disabled: Pod=%d Node=%d", podEvents.Load(), nodeEvents.Load())
	}
}

func TestInformerSourceWatchChangesReachClassifier(t *testing.T) {
	client := fake.NewSimpleClientset(informerPod(), informerNode())
	source, err := NewInformerSourceWithOptions(client, NewSnapshotStore(), InformerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	classifier, _ := NewEventClassifier("node-a")
	target, _ := queue.New(queue.DefaultConfig())
	t.Cleanup(target.ShutDown)
	if _, err := NewEventDispatcher(source, classifier, target); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go source.Run(ctx)
	if err := source.WaitForSync(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return target.Len() == 2 })
	drainDispatchQueue(target)

	changes := []struct {
		name   string
		kind   reconcile.ReconcileKind
		update func() error
	}{
		{"PodIP", reconcile.ReconcileLocalEndpoint, func() error {
			return updateInformerPod(ctx, client, "2", func(pod *corev1.Pod) { pod.Status.PodIP = "10.42.0.9" })
		}},
		{"HostNetwork", reconcile.ReconcileLocalEndpoint, func() error {
			return updateInformerPod(ctx, client, "3", func(pod *corev1.Pod) { pod.Spec.HostNetwork = true })
		}},
		{"PodCIDR", reconcile.ReconcileGlobal, func() error {
			return updateInformerNode(ctx, client, "2", func(node *corev1.Node) { node.Spec.PodCIDR = "10.42.1.0/24" })
		}},
		{"NodeAddress", reconcile.ReconcileGlobal, func() error {
			return updateInformerNode(ctx, client, "3", func(node *corev1.Node) {
				node.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "192.0.2.11"}}
			})
		}},
	}
	for _, change := range changes {
		change := change
		t.Run(change.name, func(t *testing.T) {
			if err := change.update(); err != nil {
				t.Fatal(err)
			}
			assertWatchedKind(t, target, change.kind)
		})
	}
}

func updateInformerPod(ctx context.Context, client *fake.Clientset, resourceVersion string, mutate func(*corev1.Pod)) error {
	pod, err := client.CoreV1().Pods("default").Get(ctx, "web", metav1.GetOptions{})
	if err != nil {
		return err
	}
	pod.ResourceVersion = resourceVersion
	mutate(pod)
	_, err = client.CoreV1().Pods("default").Update(ctx, pod, metav1.UpdateOptions{})
	return err
}

func updateInformerNode(ctx context.Context, client *fake.Clientset, resourceVersion string, mutate func(*corev1.Node)) error {
	node, err := client.CoreV1().Nodes().Get(ctx, "node-a", metav1.GetOptions{})
	if err != nil {
		return err
	}
	node.ResourceVersion = resourceVersion
	mutate(node)
	_, err = client.CoreV1().Nodes().Update(ctx, node, metav1.UpdateOptions{})
	return err
}

func assertWatchedKind(t *testing.T, target *queue.Queue, kind reconcile.ReconcileKind) {
	t.Helper()
	waitFor(t, func() bool { return target.Len() == 1 })
	key, shutdown := target.Get()
	if shutdown {
		t.Fatal("queue shut down while handling watched update")
	}
	target.Forget(key)
	target.Done(key)
	if key.Kind != kind {
		t.Fatalf("watched update key = %#v, want kind=%s", key, kind)
	}
}
