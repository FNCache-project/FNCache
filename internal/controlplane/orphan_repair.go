package controlplane

import (
	"context"
	"fmt"

	"github.com/cat-cc-Lcos/FNCache/internal/datapath"
	"github.com/cat-cc-Lcos/FNCache/internal/endpoint"
	"github.com/cat-cc-Lcos/FNCache/internal/reconcile"
)

type ownedAttachmentRemover interface {
	RemoveOwnedAttachment(context.Context, reconcile.AttachmentState) error
}

type ownedMarkerRepairer interface {
	RepairOwnedMarker(context.Context, reconcile.OwnedRule) (bool, error)
}

type attachmentIdentity struct {
	netns     uint64
	ifindex   int
	hook      string
	program   string
	priority  uint16
	handle    uint32
	programID uint32
	direct    bool
}

func repairOwnedOrphans(ctx context.Context, state reconcile.OwnershipState, desired reconcile.DesiredState, actual reconcile.ActualState, attachmentTarget, markerTarget any) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	changed := false
	expected := expectedAttachments(desired, actual)
	attachmentRemover, hasAttachmentRemover := attachmentTarget.(ownedAttachmentRemover)
	for _, owned := range state.Attachments {
		if !isFixedTCProgram(owned.Program) {
			continue
		}
		if stateProgramID(state, owned.Program) != owned.ProgramID {
			continue
		}
		if _, ok := expected[attachmentKey(owned)]; ok {
			continue
		}
		live, found := findExactAttachment(actual.Attachments, owned)
		if !found {
			if !tcLinkScanResolved(actual.TCLinkScans, owned.Link) {
				return changed, reconcile.NewClassifiedError(
					reconcile.ErrorRetryable,
					reconcile.ReasonEndpointNotReady,
					0,
					fmt.Errorf("defer owned TC orphan cleanup until link %d/%d can be verified", owned.Link.IfIndex, owned.Link.NetNSInode),
				)
			}
			continue
		}
		if live.Link.NetNSInode != 0 && live.Link.NetNSPath == "" {
			return changed, reconcile.NewClassifiedError(
				reconcile.ErrorRetryable,
				reconcile.ReasonEndpointNotReady,
				0,
				fmt.Errorf("defer owned TC orphan cleanup until netns path for link %d/%d can be resolved", live.Link.IfIndex, live.Link.NetNSInode),
			)
		}
		if !hasAttachmentRemover {
			return changed, fmt.Errorf("owned TC orphan repair is unavailable for %s", owned.Program)
		}
		if err := attachmentRemover.RemoveOwnedAttachment(ctx, live); err != nil {
			return changed, fmt.Errorf("repair owned TC orphan %s/%d: %w", owned.Program, owned.Handle, err)
		}
		changed = true
	}

	if state.FlannelRule.Identity != "" {
		markerRepairer, ok := markerTarget.(ownedMarkerRepairer)
		if !ok {
			return changed, fmt.Errorf("owned marker orphan repair is unavailable")
		}
		markerChanged, err := markerRepairer.RepairOwnedMarker(ctx, state.FlannelRule)
		if err != nil {
			return changed, fmt.Errorf("repair owned marker orphan: %w", err)
		}
		changed = changed || markerChanged
	}
	return changed, nil
}

func isFixedTCProgram(program string) bool {
	switch program {
	case "tc_init_e", "tc_restore", "tc_init_in", "tc_masq":
		return true
	default:
		return false
	}
}

func findExactAttachment(attachments []reconcile.AttachmentState, wanted reconcile.AttachmentState) (reconcile.AttachmentState, bool) {
	wantedKey := attachmentKey(wanted)
	for _, attachment := range attachments {
		if attachmentKey(attachment) == wantedKey {
			return attachment, true
		}
	}
	return reconcile.AttachmentState{}, false
}

func tcLinkScanResolved(scans []reconcile.TCLinkScanResult, wanted endpoint.LinkIdentity) bool {
	for _, scan := range scans {
		if scan.Link.NetNSInode != wanted.NetNSInode || scan.Link.IfIndex != wanted.IfIndex {
			continue
		}
		return scan.Status == reconcile.TCLinkScanComplete || scan.Status == reconcile.TCLinkScanMissing
	}
	return false
}

func expectedAttachments(desired reconcile.DesiredState, actual reconcile.ActualState) map[attachmentIdentity]struct{} {
	expected := make(map[attachmentIdentity]struct{})
	add := func(link endpoint.LinkIdentity, program string) {
		state, ok := actual.Programs[program]
		if !ok || state.ID == 0 {
			return
		}
		spec, err := datapath.NewFixedFilter(link, program, state.ID, true)
		if err != nil {
			return
		}
		expected[attachmentKey(reconcile.AttachmentState{Link: spec.Link, Hook: string(spec.Hook), Program: spec.Program, Priority: spec.Priority, Handle: spec.Handle, ProgramID: spec.ProgramID, DirectAction: spec.DirectAction})] = struct{}{}
	}
	add(desired.Flannel.UnderlayLink, "tc_init_e")
	add(desired.Flannel.UnderlayLink, "tc_restore")
	for _, endpoint := range desired.LocalEndpoints {
		add(endpoint.PeerLink, "tc_init_in")
		add(endpoint.HostLink, "tc_masq")
	}
	return expected
}

func stateProgramID(state reconcile.OwnershipState, program string) uint32 {
	programState, ok := state.Programs[program]
	if !ok {
		return 0
	}
	return programState.ID
}

func attachmentKey(attachment reconcile.AttachmentState) attachmentIdentity {
	return attachmentIdentity{netns: attachment.Link.NetNSInode, ifindex: attachment.Link.IfIndex, hook: attachment.Hook, program: attachment.Program, priority: attachment.Priority, handle: attachment.Handle, programID: attachment.ProgramID, direct: attachment.DirectAction}
}
