package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/cat-cc-Lcos/FNCache/internal/observability"
)

const (
	operationalFailureMarkerName    = "operational-failure-v1.json"
	operationalFailureMarkerVersion = 1
	operationalFailureRetention     = 10 * time.Minute
)

type persistedOperationalFailures struct {
	Version        int              `json:"version"`
	InstallationID string           `json:"installationID"`
	Failures       map[string]int64 `json:"failures"`
}

func loadOperationalFailures(stateDir, installationID string, now time.Time) (map[string]time.Time, error) {
	if installationID == "" {
		return nil, nil
	}
	if stateDir == "" || !filepath.IsAbs(stateDir) {
		return nil, fmt.Errorf("operational failure state directory must be absolute")
	}
	data, err := os.ReadFile(filepath.Join(stateDir, operationalFailureMarkerName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read operational failure marker: %w", err)
	}
	var marker persistedOperationalFailures
	if err := json.Unmarshal(data, &marker); err != nil {
		return nil, fmt.Errorf("decode operational failure marker: %w", err)
	}
	if marker.Version != operationalFailureMarkerVersion {
		return nil, fmt.Errorf("unsupported operational failure marker version %d", marker.Version)
	}
	if marker.InstallationID != installationID {
		return nil, nil
	}

	failures := make(map[string]time.Time, len(marker.Failures))
	for reason, unixSeconds := range marker.Failures {
		if !knownOperationalFailureReason(reason) || unixSeconds <= 0 {
			continue
		}
		occurredAt := time.Unix(unixSeconds, 0)
		age := now.Sub(occurredAt)
		if age < -time.Minute || age > operationalFailureRetention {
			continue
		}
		failures[reason] = occurredAt
	}
	return failures, nil
}

func persistOperationalFailures(stateDir, installationID string, failures map[string]time.Time, now time.Time) error {
	if installationID == "" {
		return nil
	}
	if stateDir == "" || !filepath.IsAbs(stateDir) {
		return fmt.Errorf("operational failure state directory must be absolute")
	}
	marker := persistedOperationalFailures{
		Version: operationalFailureMarkerVersion, InstallationID: installationID, Failures: make(map[string]int64),
	}
	for reason, occurredAt := range failures {
		if !knownOperationalFailureReason(reason) || occurredAt.IsZero() {
			continue
		}
		age := now.Sub(occurredAt)
		if age < -time.Minute || age > operationalFailureRetention {
			continue
		}
		marker.Failures[reason] = occurredAt.Unix()
	}
	if len(marker.Failures) == 0 {
		return nil
	}
	data, err := json.Marshal(marker)
	if err != nil {
		return fmt.Errorf("encode operational failure marker: %w", err)
	}
	temporary, err := os.CreateTemp(stateDir, ".oncache-operational-failure-*.tmp")
	if err != nil {
		return fmt.Errorf("create operational failure marker: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("set operational failure marker permissions: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write operational failure marker: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync operational failure marker: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close operational failure marker: %w", err)
	}
	if err := os.Rename(temporaryPath, filepath.Join(stateDir, operationalFailureMarkerName)); err != nil {
		return fmt.Errorf("publish operational failure marker: %w", err)
	}
	return nil
}

func knownOperationalFailureReason(reason string) bool {
	switch reason {
	case "AGENT_FAILURE", "DATAPATH_DRIFT", "HEARTBEAT_STALE", "MARKER_DRIFT", "STATE_MISMATCH", "OWNERSHIP_CONFLICT", "OTHER":
		return true
	default:
		return false
	}
}

func (r *DynamicRuntime) recordOperationalFailure(reason string) {
	if r == nil {
		return
	}
	if !knownOperationalFailureReason(reason) {
		reason = "OTHER"
	}
	occurredAt := time.Now()
	r.statusMu.Lock()
	if r.operationalFailures == nil {
		r.operationalFailures = make(map[string]time.Time)
	}
	r.operationalFailures[reason] = occurredAt
	r.failureRecordedDuringRun = true
	failures := make(map[string]time.Time, len(r.operationalFailures))
	for knownReason, at := range r.operationalFailures {
		failures[knownReason] = at
	}
	r.statusMu.Unlock()

	if r.operationalMetrics != nil {
		r.operationalMetrics.RecordOperationalFailure(reason, occurredAt)
	}
	if err := persistOperationalFailures(r.config.StateDir, r.config.InstallationID, failures, occurredAt); err != nil {
		logEvent(context.Background(), r.logger, observability.Event{
			Level:   slog.LevelWarn,
			Message: "operational failure marker persistence failed",
			Attrs:   []any{"kind", "Agent", "reason", "OPERATIONAL_FAILURE_STATE_WRITE_FAILED", "error", err.Error()},
		})
	}
}

func (r *DynamicRuntime) ensureOperationalFailureRecorded() {
	if r == nil {
		return
	}
	r.statusMu.RLock()
	recorded := r.failureRecordedDuringRun
	r.statusMu.RUnlock()
	if !recorded {
		r.recordOperationalFailure("AGENT_FAILURE")
	}
}
