package kubernetes

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiMeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/informers"
	coreinformers "k8s.io/client-go/informers/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"

	"github.com/cat-cc-Lcos/FNCache/internal/endpoint"
)

type informerObjectKey struct {
	namespace string
	name      string
	uid       string
}

type informerError struct {
	err             error
	resourceVersion string
}

type informerErrorSet struct {
	byObject map[informerObjectKey]informerError
	unscoped error
}

func (s *informerErrorSet) record(key informerObjectKey, resourceVersion string, keyed bool, err error) {
	if keyed {
		if s.byObject == nil {
			s.byObject = make(map[informerObjectKey]informerError)
		}
		s.byObject[key] = informerError{err: err, resourceVersion: resourceVersion}
		return
	}
	s.unscoped = err
}

func (s *informerErrorSet) clear(key informerObjectKey, keyed bool) bool {
	changed := false
	if s.unscoped != nil {
		s.unscoped = nil
		changed = true
	}
	if !keyed {
		return changed
	}
	for existing := range s.byObject {
		if sameInformerObject(existing, key) {
			delete(s.byObject, existing)
			changed = true
		}
	}
	return changed
}

func (s informerErrorSet) first() error {
	if s.unscoped != nil {
		return s.unscoped
	}
	for _, entry := range s.byObject {
		return entry.err
	}
	return nil
}

func (s informerErrorSet) empty() bool {
	return s.unscoped == nil && len(s.byObject) == 0
}

func sameInformerObject(left, right informerObjectKey) bool {
	if left.uid != "" && right.uid != "" {
		return left.uid == right.uid
	}
	return left.name != "" && left.namespace == right.namespace && left.name == right.name
}

type InformerSource struct {
	factory          informers.SharedInformerFactory
	pods             coreinformers.PodInformer
	nodes            coreinformers.NodeInformer
	client           kubernetes.Interface
	store            *SnapshotStore
	errMu            sync.RWMutex
	podErrors        informerErrorSet
	nodeErrors       informerErrorSet
	errorChanged     chan struct{}
	podRegistration  cache.ResourceEventHandlerRegistration
	nodeRegistration cache.ResourceEventHandlerRegistration
	healthMu         sync.RWMutex
	synced           bool
	lastProbeAt      time.Time
	lastProbeErr     error
	eventMu          sync.RWMutex
	podEventHandler  func(interface{}, interface{})
	nodeEventHandler func(interface{}, interface{})
}

// InformerOptions controls the shared informer and its event-handler resyncs.
// A zero HandlerResyncPeriod disables synthetic cache updates while leaving
// normal list/watch delivery enabled.
type InformerOptions struct {
	// ResyncPeriod is the shared informer factory's resync check period.
	// It does not by itself deliver synthetic events to this source.
	ResyncPeriod time.Duration
	// HandlerResyncPeriod is the period for synthetic updates delivered to
	// the source handlers. Zero disables those updates.
	HandlerResyncPeriod time.Duration
}

func NewInformerSource(client kubernetes.Interface, store *SnapshotStore, resyncPeriod time.Duration) (*InformerSource, error) {
	if resyncPeriod < 0 {
		return nil, fmt.Errorf("resync period cannot be negative")
	}
	return NewInformerSourceWithOptions(client, store, InformerOptions{ResyncPeriod: resyncPeriod, HandlerResyncPeriod: resyncPeriod})
}

// NewInformerSourceWithOptions creates an informer source with independently
// configurable factory and handler resync periods.
func NewInformerSourceWithOptions(client kubernetes.Interface, store *SnapshotStore, options InformerOptions) (*InformerSource, error) {
	if client == nil || store == nil {
		return nil, fmt.Errorf("kubernetes client and snapshot store are required")
	}
	if options.ResyncPeriod < 0 || options.HandlerResyncPeriod < 0 {
		return nil, fmt.Errorf("informer resync periods cannot be negative")
	}
	factoryResyncPeriod := informerFactoryResyncPeriod(options)
	factory := informers.NewSharedInformerFactory(client, factoryResyncPeriod)
	source := &InformerSource{factory: factory, pods: factory.Core().V1().Pods(), nodes: factory.Core().V1().Nodes(), client: client, store: store, errorChanged: make(chan struct{})}
	podRegistration, err := source.pods.Informer().AddEventHandlerWithResyncPeriod(cache.ResourceEventHandlerFuncs{
		AddFunc:    source.addPod,
		UpdateFunc: source.updatePod,
		DeleteFunc: source.deletePod,
	}, options.HandlerResyncPeriod)
	if err != nil {
		return nil, fmt.Errorf("register Pod informer handler: %w", err)
	}
	source.podRegistration = podRegistration
	nodeRegistration, err := source.nodes.Informer().AddEventHandlerWithResyncPeriod(cache.ResourceEventHandlerFuncs{
		AddFunc:    source.addNode,
		UpdateFunc: source.updateNode,
		DeleteFunc: source.deleteNode,
	}, options.HandlerResyncPeriod)
	if err != nil {
		return nil, fmt.Errorf("register Node informer handler: %w", err)
	}
	source.nodeRegistration = nodeRegistration
	return source, nil
}

func informerFactoryResyncPeriod(options InformerOptions) time.Duration {
	if options.ResyncPeriod == 0 && options.HandlerResyncPeriod > 0 {
		// A shared informer with a zero check period cannot honor a positive
		// handler resync request, but an explicit factory period always wins.
		return options.HandlerResyncPeriod
	}
	return options.ResyncPeriod
}

func (s *InformerSource) attachEventHandlers(podHandler, nodeHandler func(interface{}, interface{})) error {
	if podHandler == nil || nodeHandler == nil {
		return fmt.Errorf("Pod and Node event handlers are required")
	}
	s.eventMu.Lock()
	defer s.eventMu.Unlock()
	if s.podEventHandler != nil || s.nodeEventHandler != nil {
		return fmt.Errorf("informer event handlers are already attached")
	}
	s.podEventHandler = podHandler
	s.nodeEventHandler = nodeHandler
	return nil
}

func (s *InformerSource) notifyPodEvent(oldObj, newObj interface{}) {
	s.eventMu.RLock()
	handler := s.podEventHandler
	s.eventMu.RUnlock()
	if handler != nil {
		handler(oldObj, newObj)
	}
}

func (s *InformerSource) notifyNodeEvent(oldObj, newObj interface{}) {
	s.eventMu.RLock()
	handler := s.nodeEventHandler
	s.eventMu.RUnlock()
	if handler != nil {
		handler(oldObj, newObj)
	}
}

func (s *InformerSource) Run(ctx context.Context) {
	s.factory.Start(ctx.Done())
	<-ctx.Done()
}

func (s *InformerSource) WaitForSync(ctx context.Context) error {
	if !cache.WaitForCacheSync(ctx.Done(), s.pods.Informer().HasSynced, s.nodes.Informer().HasSynced, s.podRegistration.HasSynced, s.nodeRegistration.HasSynced) {
		if err := ctx.Err(); err != nil {
			if lastErr := s.LastError(); lastErr != nil {
				return fmt.Errorf("%w: unresolved informer error: %v", err, lastErr)
			}
			return err
		}
		return fmt.Errorf("Pod and Node informers did not synchronize")
	}
	for {
		s.errMu.RLock()
		if s.podErrors.empty() && s.nodeErrors.empty() {
			s.errMu.RUnlock()
			break
		}
		changed := s.errorChanged
		s.errMu.RUnlock()
		select {
		case <-changed:
		case <-ctx.Done():
			if lastErr := s.LastError(); lastErr != nil {
				return fmt.Errorf("%w: unresolved informer error: %v", ctx.Err(), lastErr)
			}
			return ctx.Err()
		}
	}
	s.healthMu.Lock()
	s.synced = true
	s.healthMu.Unlock()
	return nil
}

func (s *InformerSource) LastError() error {
	s.errMu.RLock()
	defer s.errMu.RUnlock()
	if err := s.podErrors.first(); err != nil {
		return err
	}
	return s.nodeErrors.first()
}

func (s *InformerSource) recordError(errors *informerErrorSet, obj interface{}, err error) {
	if err == nil {
		return
	}
	key, resourceVersion, keyed := informerObjectMetadata(obj)
	s.errMu.Lock()
	errors.record(key, resourceVersion, keyed, err)
	s.signalErrorChangeLocked()
	s.errMu.Unlock()
}

func (s *InformerSource) recordPodError(obj interface{}, err error) {
	s.recordError(&s.podErrors, obj, err)
}

func (s *InformerSource) recordNodeError(obj interface{}, err error) {
	s.recordError(&s.nodeErrors, obj, err)
}

func (s *InformerSource) clearError(errors *informerErrorSet, obj interface{}) {
	key, _, keyed := informerObjectMetadata(obj)
	s.errMu.Lock()
	if errors.clear(key, keyed) {
		s.signalErrorChangeLocked()
	}
	s.errMu.Unlock()
}

func (s *InformerSource) clearPodError(obj interface{}) {
	s.clearError(&s.podErrors, obj)
}

func (s *InformerSource) clearNodeError(obj interface{}) {
	s.clearError(&s.nodeErrors, obj)
}

func (s *InformerSource) signalErrorChangeLocked() {
	if s.errorChanged == nil {
		s.errorChanged = make(chan struct{})
	}
	close(s.errorChanged)
	s.errorChanged = make(chan struct{})
}

func (s *InformerSource) addPod(obj interface{}) {
	s.upsertPod(obj)
	s.notifyPodEvent(nil, obj)
}

func (s *InformerSource) updatePod(oldObj, newObj interface{}) {
	oldPod, err := podObject(oldObj)
	if err != nil {
		s.recordPodError(oldObj, err)
		return
	}
	newPod, err := podObject(newObj)
	if err != nil {
		s.recordPodError(newObj, err)
		return
	}
	if oldPod.UID != newPod.UID {
		s.store.DeletePod(string(oldPod.UID))
		s.clearPodError(oldPod)
	}
	s.upsertPod(newPod)
	s.notifyPodEvent(oldObj, newObj)
}

func (s *InformerSource) deletePod(obj interface{}) {
	pod, err := podObject(obj)
	if err != nil {
		s.recordPodError(obj, err)
		return
	}
	s.store.DeletePod(string(pod.UID))
	s.clearPodError(pod)
	s.notifyPodEvent(obj, nil)
}

func (s *InformerSource) upsertPod(obj interface{}) {
	pod, err := podObject(obj)
	if err != nil {
		s.recordPodError(obj, err)
		return
	}
	snapshot, err := podSnapshot(pod)
	if err != nil {
		s.recordPodError(pod, err)
		return
	}
	if err := s.store.UpsertPod(snapshot); err != nil {
		s.recordPodError(pod, err)
		return
	}
	s.clearPodError(pod)
}

func (s *InformerSource) addNode(obj interface{}) {
	s.upsertNode(obj)
	s.notifyNodeEvent(nil, obj)
}

func (s *InformerSource) updateNode(oldObj, newObj interface{}) {
	oldNode, err := nodeObject(oldObj)
	if err != nil {
		s.recordNodeError(oldObj, err)
		return
	}
	newNode, err := nodeObject(newObj)
	if err != nil {
		s.recordNodeError(newObj, err)
		return
	}
	if oldNode.UID != newNode.UID {
		s.store.DeleteNode(oldNode.Name, string(oldNode.UID))
		s.clearNodeError(oldNode)
	}
	s.upsertNode(newNode)
	s.notifyNodeEvent(oldObj, newObj)
}

func (s *InformerSource) deleteNode(obj interface{}) {
	node, err := nodeObject(obj)
	if err != nil {
		s.recordNodeError(obj, err)
		return
	}
	s.store.DeleteNode(node.Name, string(node.UID))
	s.clearNodeError(node)
	s.notifyNodeEvent(obj, nil)
}

func (s *InformerSource) upsertNode(obj interface{}) {
	node, err := nodeObject(obj)
	if err != nil {
		s.recordNodeError(obj, err)
		return
	}
	snapshot, err := nodeSnapshot(node)
	if err != nil {
		s.recordNodeError(node, err)
		return
	}
	if err := s.store.UpsertNode(snapshot); err != nil {
		s.recordNodeError(node, err)
		return
	}
	s.clearNodeError(node)
}

func informerObjectMetadata(obj interface{}) (informerObjectKey, string, bool) {
	var tombstoneKey string
	switch value := obj.(type) {
	case cache.DeletedFinalStateUnknown:
		tombstoneKey, obj = value.Key, value.Obj
	case *cache.DeletedFinalStateUnknown:
		if value == nil {
			return informerObjectKey{}, "", false
		}
		tombstoneKey, obj = value.Key, value.Obj
	}
	if accessor, err := apiMeta.Accessor(obj); err == nil {
		key := informerObjectKey{namespace: accessor.GetNamespace(), name: accessor.GetName(), uid: string(accessor.GetUID())}
		if key.name != "" || key.uid != "" {
			return key, accessor.GetResourceVersion(), true
		}
	}
	if tombstoneKey == "" {
		return informerObjectKey{}, "", false
	}
	key, ok := informerObjectKeyFromCacheKey(tombstoneKey)
	return key, "", ok
}

func informerObjectKeyFromCacheKey(value string) (informerObjectKey, bool) {
	if namespace, name, ok := strings.Cut(value, "/"); ok {
		if name == "" {
			return informerObjectKey{}, false
		}
		return informerObjectKey{namespace: namespace, name: name}, true
	}
	if value == "" {
		return informerObjectKey{}, false
	}
	return informerObjectKey{name: value}, true
}

func podObject(obj interface{}) (*corev1.Pod, error) {
	switch value := obj.(type) {
	case *corev1.Pod:
		return value, nil
	case cache.DeletedFinalStateUnknown:
		pod, ok := value.Obj.(*corev1.Pod)
		if ok {
			return pod, nil
		}
	case *cache.DeletedFinalStateUnknown:
		if value != nil {
			pod, ok := value.Obj.(*corev1.Pod)
			if ok {
				return pod, nil
			}
		}
	}
	return nil, fmt.Errorf("unexpected Pod informer object %T", obj)
}

func nodeObject(obj interface{}) (*corev1.Node, error) {
	switch value := obj.(type) {
	case *corev1.Node:
		return value, nil
	case cache.DeletedFinalStateUnknown:
		node, ok := value.Obj.(*corev1.Node)
		if ok {
			return node, nil
		}
	case *cache.DeletedFinalStateUnknown:
		if value != nil {
			node, ok := value.Obj.(*corev1.Node)
			if ok {
				return node, nil
			}
		}
	}
	return nil, fmt.Errorf("unexpected Node informer object %T", obj)
}

func podSnapshot(pod *corev1.Pod) (endpoint.PodSnapshot, error) {
	ip, err := optionalIPv4(pod.Status.PodIP, "PodIP")
	if err != nil {
		return endpoint.PodSnapshot{}, err
	}
	return endpoint.PodSnapshot{
		Identity: endpoint.PodIdentity{Namespace: pod.Namespace, Name: pod.Name, UID: string(pod.UID)},
		NodeName: pod.Spec.NodeName, PodIPv4: ip, HostNetwork: pod.Spec.HostNetwork,
		Phase: string(pod.Status.Phase), Deleting: pod.DeletionTimestamp != nil, ResourceVersion: pod.ResourceVersion,
	}, nil
}

func nodeSnapshot(node *corev1.Node) (NodeSnapshot, error) {
	var podCIDR netip.Prefix
	var internalIPv4 netip.Addr
	if node.Spec.PodCIDR != "" {
		parsed, err := netip.ParsePrefix(node.Spec.PodCIDR)
		if err != nil {
			return NodeSnapshot{}, fmt.Errorf("parse Node PodCIDR: %w", err)
		}
		podCIDR = parsed
	}
	addresses := make([]netip.Addr, 0, len(node.Status.Addresses))
	for _, address := range node.Status.Addresses {
		if address.Type != corev1.NodeInternalIP && address.Type != corev1.NodeExternalIP {
			continue
		}
		parsed, err := netip.ParseAddr(address.Address)
		if err != nil {
			return NodeSnapshot{}, fmt.Errorf("parse Node address: %w", err)
		}
		if parsed.Is4() {
			addresses = append(addresses, parsed)
			if address.Type == corev1.NodeInternalIP {
				if internalIPv4.IsValid() && internalIPv4 != parsed {
					return NodeSnapshot{}, fmt.Errorf("Node has multiple IPv4 InternalIP addresses")
				}
				internalIPv4 = parsed
			}
		}
	}
	return NodeSnapshot{Identity: endpoint.NodeIdentity{Name: node.Name, UID: string(node.UID)}, PodCIDR: podCIDR, InternalIPv4: internalIPv4, Addresses: addresses, ResourceVersion: node.ResourceVersion}, nil
}

func optionalIPv4(value, field string) (netip.Addr, error) {
	if value == "" {
		return netip.Addr{}, nil
	}
	parsed, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse %s: %w", field, err)
	}
	if !parsed.Is4() {
		return netip.Addr{}, fmt.Errorf("%s must be IPv4", field)
	}
	return parsed, nil
}
