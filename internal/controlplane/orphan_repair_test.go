package controlplane

import (
	"context"
	"errors"
	"testing"

	"github.com/cat-cc-Lcos/FNCache/internal/datapath"
	"github.com/cat-cc-Lcos/FNCache/internal/endpoint"
	"github.com/cat-cc-Lcos/FNCache/internal/reconcile"
)

type fakeOwnedAttachmentRemover struct {
	attachments []reconcile.AttachmentState
}

func (r *fakeOwnedAttachmentRemover) RemoveOwnedAttachment(_ context.Context, attachment reconcile.AttachmentState) error {
	r.attachments = append(r.attachments, attachment)
	return nil
}

type fakeOwnedMarkerRepairer struct {
	calls int
}

func (r *fakeOwnedMarkerRepairer) RepairOwnedMarker(_ context.Context, _ reconcile.OwnedRule) (bool, error) {
	r.calls++
	return true, nil
}

func TestRepairOwnedOrphansRemovesStaleOwnedFixedAttachmentsWithoutEndpointRecords(t *testing.T) {
	for _, endpointRecords := range []struct {
		name string
		rows map[string]reconcile.OwnedEndpoint
	}{
		{name: "empty endpoints"},
		{name: "missing endpoint row", rows: map[string]reconcile.OwnedEndpoint{"pod-current": {PodUID: "pod-current"}}},
	} {
		t.Run(endpointRecords.name, func(t *testing.T) {
			desired := publishTestDesired()
			actual := publishTestActual(desired)
			desired.LocalEndpoints = map[string]endpoint.Endpoint{}
			actual.Attachments = append([]reconcile.AttachmentState(nil), actual.Attachments[:2]...)

			makeAttachment := func(link endpoint.LinkIdentity, program string, programID uint32) reconcile.AttachmentState {
				spec, err := datapath.NewFixedFilter(link, program, programID, true)
				if err != nil {
					t.Fatal(err)
				}
				return reconcile.AttachmentState{Link: spec.Link, Hook: string(spec.Hook), Program: spec.Program, Priority: spec.Priority, Handle: spec.Handle, ProgramID: spec.ProgramID, DirectAction: spec.DirectAction}
			}
			stale := []reconcile.AttachmentState{
				makeAttachment(endpoint.LinkIdentity{IfIndex: 3}, "tc_init_e", 10),
				makeAttachment(endpoint.LinkIdentity{IfIndex: 4}, "tc_restore", 11),
				makeAttachment(endpoint.LinkIdentity{NetNSInode: 42, IfIndex: 30, NetNSPath: "/proc/123/ns/net"}, "tc_init_in", 12),
				makeAttachment(endpoint.LinkIdentity{IfIndex: 40}, "tc_masq", 13),
			}
			persisted := append([]reconcile.AttachmentState(nil), stale...)
			persisted[2].Link.NetNSPath = ""
			foreign := stale[0]
			foreign.Link.IfIndex = 5
			foreign.ProgramID = 99
			actual.Attachments = append(actual.Attachments, stale...)
			actual.Attachments = append(actual.Attachments, foreign)
			state := reconcile.OwnershipState{
				Programs: map[string]reconcile.ProgramState{
					"tc_init_e": {ID: 10}, "tc_restore": {ID: 11}, "tc_init_in": {ID: 12}, "tc_masq": {ID: 13},
				},
				Attachments: append(persisted, foreign),
				Endpoints:   endpointRecords.rows,
			}
			remover := &fakeOwnedAttachmentRemover{}
			marker := &fakeOwnedMarkerRepairer{}
			changed, err := repairOwnedOrphans(context.Background(), state, desired, actual, remover, marker)
			if err != nil || !changed || len(remover.attachments) != 4 || marker.calls != 0 {
				t.Fatalf("unexpected orphan repair: changed=%v err=%v attachments=%+v markerCalls=%d", changed, err, remover.attachments, marker.calls)
			}
			if remover.attachments[2].Program != "tc_init_in" || remover.attachments[2].Link.NetNSPath != "/proc/123/ns/net" {
				t.Fatalf("cleanup did not use the live endpoint link identity: %+v", remover.attachments[2])
			}
			for _, removed := range remover.attachments {
				if removed.ProgramID == 99 {
					t.Fatalf("foreign attachment was removed: %+v", removed)
				}
			}
		})
	}
}

func TestRepairOwnedOrphansDefersUnscannedAttachment(t *testing.T) {
	desired := publishTestDesired()
	actual := publishTestActual(desired)
	desired.LocalEndpoints = map[string]endpoint.Endpoint{}
	actual.Attachments = append([]reconcile.AttachmentState(nil), actual.Attachments[:2]...)
	owned := reconcile.AttachmentState{Link: endpoint.LinkIdentity{NetNSInode: 42, IfIndex: 30}, Hook: string(datapath.HookIngress), Program: "tc_init_in", Priority: datapath.FixedTCPriority, Handle: 0x201, ProgramID: 12, DirectAction: true}
	state := reconcile.OwnershipState{
		Programs:    map[string]reconcile.ProgramState{"tc_init_in": {ID: 12}},
		Attachments: []reconcile.AttachmentState{owned},
	}
	remover := &fakeOwnedAttachmentRemover{}
	changed, err := repairOwnedOrphans(context.Background(), state, desired, actual, remover, &fakeOwnedMarkerRepairer{})
	var classified *reconcile.ClassifiedError
	if !errors.As(err, &classified) || classified.Class() != reconcile.ErrorRetryable || classified.ReasonCode() != reconcile.ReasonEndpointNotReady || changed {
		t.Fatalf("unscanned attachment was not deferred safely: changed=%v err=%v", changed, err)
	}
	if len(remover.attachments) != 0 {
		t.Fatalf("unverified attachment was removed: %+v", remover.attachments)
	}
}

func TestRepairOwnedOrphansAcceptsVerifiedAbsentAttachment(t *testing.T) {
	desired := publishTestDesired()
	actual := publishTestActual(desired)
	desired.LocalEndpoints = map[string]endpoint.Endpoint{}
	actual.Attachments = append([]reconcile.AttachmentState(nil), actual.Attachments[:2]...)
	owned := reconcile.AttachmentState{Link: endpoint.LinkIdentity{NetNSInode: 42, IfIndex: 30}, Hook: string(datapath.HookIngress), Program: "tc_init_in", Priority: datapath.FixedTCPriority, Handle: 0x201, ProgramID: 12, DirectAction: true}
	actual.TCLinkScans = []reconcile.TCLinkScanResult{{Link: owned.Link, Status: reconcile.TCLinkScanComplete}}
	state := reconcile.OwnershipState{
		Programs:    map[string]reconcile.ProgramState{"tc_init_in": {ID: 12}},
		Attachments: []reconcile.AttachmentState{owned},
	}
	remover := &fakeOwnedAttachmentRemover{}
	changed, err := repairOwnedOrphans(context.Background(), state, desired, actual, remover, &fakeOwnedMarkerRepairer{})
	if err != nil || changed || len(remover.attachments) != 0 {
		t.Fatalf("verified-absent attachment caused unexpected repair: changed=%v err=%v removed=%+v", changed, err, remover.attachments)
	}
}

func TestRepairOwnedOrphansRepairsStaleMarker(t *testing.T) {
	desired := publishTestDesired()
	actual := publishTestActual(desired)
	state := reconcile.OwnershipState{FlannelRule: reconcile.OwnedRule{Identity: "OLD/oncache:install-a", Fingerprint: "old-fingerprint"}}
	remover := &fakeOwnedAttachmentRemover{}
	marker := &fakeOwnedMarkerRepairer{}
	changed, err := repairOwnedOrphans(context.Background(), state, desired, actual, remover, marker)
	if err != nil || !changed || marker.calls != 1 || len(remover.attachments) != 0 {
		t.Fatalf("stale marker was not repaired: changed=%v err=%v markerCalls=%d attachments=%v", changed, err, marker.calls, remover.attachments)
	}
}

func TestRepairOwnedOrphansLeavesUnprovenObjectsUntouched(t *testing.T) {
	desired := publishTestDesired()
	actual := publishTestActual(desired)
	actual.Orphans = []reconcile.OwnedObject{{Kind: "map-pin", Identity: "/sys/fs/bpf/oncache/v1/maps/foreign"}}
	state := reconcile.OwnershipState{}
	remover := &fakeOwnedAttachmentRemover{}
	marker := &fakeOwnedMarkerRepairer{}
	changed, err := repairOwnedOrphans(context.Background(), state, desired, actual, remover, marker)
	if err != nil || changed || len(remover.attachments) != 0 || marker.calls != 0 {
		t.Fatalf("unproven object was modified: changed=%v err=%v attachments=%v markerCalls=%d", changed, err, remover.attachments, marker.calls)
	}
}
