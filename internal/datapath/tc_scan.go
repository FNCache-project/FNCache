package datapath

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/cat-cc-Lcos/FNCache/internal/endpoint"
	"github.com/cat-cc-Lcos/FNCache/internal/hostnet/discovery"
	"github.com/cat-cc-Lcos/FNCache/internal/reconcile"
	"github.com/vishvananda/netlink"
)

type TCScanner struct {
	manager *TCManager
	now     func() time.Time
}

func NewTCScanner(manager *TCManager) (*TCScanner, error) {
	if manager == nil {
		return nil, fmt.Errorf("TC manager is required")
	}
	return &TCScanner{manager: manager, now: time.Now}, nil
}

func (s *TCScanner) Scan(ctx context.Context, links []endpoint.LinkIdentity) (reconcile.ActualState, error) {
	return s.scan(ctx, links, false)
}

func (s *TCScanner) ScanWithCompleteness(ctx context.Context, links []endpoint.LinkIdentity, endpointScanComplete bool) (reconcile.ActualState, error) {
	return s.scan(ctx, links, endpointScanComplete)
}

func (s *TCScanner) scan(ctx context.Context, links []endpoint.LinkIdentity, endpointScanComplete bool) (reconcile.ActualState, error) {
	actual := reconcile.ActualState{ScannedAt: s.now()}
	scanned := make([]TCFilterState, 0)
	complete := endpointScanComplete && len(links) != 0
	seen := make(map[struct {
		ns    uint64
		index int
	}]struct{}, len(links))
	for _, link := range links {
		key := struct {
			ns    uint64
			index int
		}{link.NetNSInode, link.IfIndex}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if err := ctx.Err(); err != nil {
			return reconcile.ActualState{}, err
		}
		filters, err := s.manager.ListFilters(ctx, link)
		if err != nil {
			if status, missing := tcLinkScanStatusForError(err); missing {
				actual.TCLinkScans = append(actual.TCLinkScans, reconcile.TCLinkScanResult{Link: link, Status: status})
				complete = false
				continue
			}
			return reconcile.ActualState{}, fmt.Errorf("scan TC filters on ifindex %d: %w", link.IfIndex, err)
		}
		actual.TCLinkScans = append(actual.TCLinkScans, reconcile.TCLinkScanResult{Link: link, Status: reconcile.TCLinkScanComplete})
		for _, filter := range filters {
			scanned = append(scanned, filter)
			actual.Attachments = append(actual.Attachments, reconcile.AttachmentState{
				Link: filter.Link, Hook: string(filter.Hook), Program: filter.Program,
				Priority: filter.Priority, Handle: filter.Handle, ProgramID: filter.ProgramID, DirectAction: filter.DirectAction,
			})
			if filter.Program == "" || filter.ProgramID == 0 {
				complete = false
				actual.Conflicts = append(actual.Conflicts, discovery.Conflict{
					Kind: "tc-filter", Identity: tcFilterIdentity(filter), Detail: "filter program identity is not verifiable",
				})
			} else if !filter.DirectAction && filter.Priority == FixedTCPriority && isFixedAttachment(filter) {
				actual.Conflicts = append(actual.Conflicts, discovery.Conflict{
					Kind: "tc-filter", Identity: tcFilterIdentity(filter), Detail: "TC BPF filter is not direct-action",
				})
			}
		}
	}
	if complete {
		if err := s.manager.finalizeLegacyMigrations(ctx, scanned); err != nil {
			return reconcile.ActualState{}, fmt.Errorf("finalize legacy TC migrations: %w", err)
		}
	}
	return actual, nil
}

func tcLinkScanStatusForError(err error) (reconcile.TCLinkScanStatus, bool) {
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		return reconcile.TCLinkScanMissing, true
	}
	if errors.Is(err, os.ErrNotExist) {
		return reconcile.TCLinkScanUnresolved, true
	}
	return "", false
}

func tcFilterIdentity(filter TCFilterState) string {
	return fmt.Sprintf("%d/%d/%s/%d/%d", filter.Link.IfIndex, filter.Link.NetNSInode, filter.Hook, filter.Priority, filter.Handle)
}
