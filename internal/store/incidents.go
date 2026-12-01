package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// CronIncidentRecord represents a logged cron monitor state transition in cron_incidents.
type CronIncidentRecord struct {
	ID        int64  `json:"id"`
	JobKey    string `json:"job_key"`
	Node      string `json:"node"`
	ToolName  string `json:"tool_name"`
	Target    string `json:"target"`
	PrevState string `json:"prev_state"`
	NextState string `json:"next_state"`
	RawStatus string `json:"raw_status"`
	Summary   string `json:"summary"`
	JobID     string `json:"job_id"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
}

const (
	defaultIncidentLimit = 50

	selectCronStateSQL = `SELECT job_key, tool_name, target, consecutive_non_ok, active_alert, last_status, last_tick_at, last_alert_flip_at, last_job_id, last_summary FROM cron_state WHERE job_key = ?;`
	upsertCronStateSQL = `INSERT INTO cron_state (job_key, tool_name, target, consecutive_non_ok, active_alert, last_status, last_tick_at, last_alert_flip_at, last_job_id, last_summary)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(job_key) DO UPDATE SET
	tool_name=excluded.tool_name, target=excluded.target, consecutive_non_ok=excluded.consecutive_non_ok,
	active_alert=excluded.active_alert, last_status=excluded.last_status, last_tick_at=excluded.last_tick_at,
	last_alert_flip_at=excluded.last_alert_flip_at, last_job_id=excluded.last_job_id, last_summary=excluded.last_summary;`
	insertCronIncidentSQL = `INSERT INTO cron_incidents (job_key, node, tool_name, target, prev_state, next_state, raw_status, summary, job_id, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);`
	listCronIncidentsSQL = `SELECT id, job_key, node, tool_name, target, prev_state, next_state, raw_status, summary, job_id, created_at, expires_at
FROM cron_incidents ORDER BY created_at DESC, id DESC LIMIT ?;`
)

// RecordCronTick updates cron_state using Two-Tick Alert Hysteresis and logs state transitions.
// active_alert flips to true only after consecutive_non_ok >= 2, and resets to false on OK.
func (s *JobStore) RecordCronTick(
	ctx context.Context, key, tool, target, status, jobID, summary string, durationMS int64, now time.Time,
) (CronStateRecord, bool, error) {
	return s.RecordCronTickWithNode(ctx, key, "", tool, target, status, jobID, summary, durationMS, now)
}

// RecordCronTickWithNode updates cron_state with hysteresis and logs state-change incidents attributed to node.
func (s *JobStore) RecordCronTickWithNode(
	ctx context.Context, key, node, tool, target, status, jobID, summary string, durationMS int64, now time.Time,
) (CronStateRecord, bool, error) {
	return s.applyCronTick(ctx, key, node, tool, target, status, jobID, summary, durationMS, now)
}

// ListCronIncidents returns recent cron state-change incidents ordered newest first via the read-only pool.
func (s *JobStore) ListCronIncidents(ctx context.Context, limit int) ([]CronIncidentRecord, error) {
	if limit <= 0 {
		limit = defaultIncidentLimit
	}
	rows, err := s.roDB.QueryContext(ctx, listCronIncidentsSQL, limit)
	if err != nil {
		return nil, fmt.Errorf("list cron incidents: %w", err)
	}
	defer rows.Close()

	var incidents []CronIncidentRecord
	for rows.Next() {
		rec, scanErr := scanCronIncident(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		incidents = append(incidents, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate cron incidents: %w", err)
	}
	return incidents, nil
}

func (s *JobStore) applyCronTick(
	ctx context.Context, key, node, tool, target, status, jobID, summary string, durationMS int64, now time.Time,
) (CronStateRecord, bool, error) {
	if strings.TrimSpace(key) == "" {
		return CronStateRecord{}, false, errors.New("cron job key must not be empty")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUTC := now.UTC()
	nowUnix := nowUTC.Unix()
	normStatus := strings.ToUpper(strings.TrimSpace(status))
	if normStatus == "" {
		normStatus = "FAIL"
	}
	normNode := strings.TrimSpace(node)

	tx, err := s.rwDB.BeginTx(ctx, nil)
	if err != nil {
		return CronStateRecord{}, false, fmt.Errorf("begin cron tick tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	prev, exists, err := readCronStateTx(ctx, tx, key)
	if err != nil {
		return CronStateRecord{}, false, err
	}
	next, flipped := nextCronHysteresisState(&prev, exists, key, tool, target, normStatus, jobID, summary, nowUnix)
	if err := upsertCronStateTx(ctx, tx, &next); err != nil {
		return CronStateRecord{}, false, err
	}
	if prevState, nextState, shouldLog := resolveCronIncidentTransition(&prev, exists, &next, normStatus); shouldLog {
		inc := CronIncidentRecord{
			JobKey: key, Node: normNode, ToolName: tool, Target: target,
			PrevState: prevState, NextState: nextState, RawStatus: normStatus,
			Summary: summary, JobID: jobID, CreatedAt: nowUnix,
			ExpiresAt: nowUTC.Add(DefaultRetention).Unix(),
		}
		if err := insertCronIncidentTx(ctx, tx, &inc); err != nil {
			return CronStateRecord{}, false, err
		}
	}
	if jobID != "" && durationMS > 0 {
		if _, err := tx.ExecContext(ctx, "UPDATE jobs SET duration_ms = ? WHERE job_id = ? AND duration_ms = 0;", durationMS, jobID); err != nil {
			return CronStateRecord{}, false, fmt.Errorf("backfill job duration: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return CronStateRecord{}, false, fmt.Errorf("commit cron tick tx: %w", err)
	}
	return next, flipped, nil
}

func resolveCronIncidentTransition(prev *CronStateRecord, exists bool, next *CronStateRecord, normStatus string) (string, string, bool) {
	prevState := "Healthy"
	if exists {
		prevState = deriveCronLogicalState(prev)
	}
	if normStatus == "OK" {
		if exists && (prevState == "Warning" || prevState == "Failed") {
			return prevState, "Recovered", true
		}
		return prevState, "Healthy", false
	}
	nextState := deriveCronLogicalState(next)
	if prevState != nextState {
		return prevState, nextState, true
	}
	return prevState, nextState, false
}

func deriveCronLogicalState(rec *CronStateRecord) string {
	status := strings.ToUpper(strings.TrimSpace(rec.LastStatus))
	if status == "OK" || status == "" {
		return "Healthy"
	}
	if rec.ActiveAlert || status == "FAIL" || status == "ERROR" || status == "ERR" || status == "CRITICAL" || status == "DOWN" {
		return "Failed"
	}
	return "Warning"
}

func insertCronIncidentTx(ctx context.Context, tx *sql.Tx, rec *CronIncidentRecord) error {
	if _, err := tx.ExecContext(
		ctx, insertCronIncidentSQL,
		rec.JobKey, rec.Node, rec.ToolName, rec.Target, rec.PrevState, rec.NextState,
		rec.RawStatus, rec.Summary, rec.JobID, rec.CreatedAt, rec.ExpiresAt,
	); err != nil {
		return fmt.Errorf("insert cron incident %q: %w", rec.JobKey, err)
	}
	return nil
}

func scanCronIncident(scanner rowScanner) (CronIncidentRecord, error) {
	var rec CronIncidentRecord
	if err := scanner.Scan(
		&rec.ID, &rec.JobKey, &rec.Node, &rec.ToolName, &rec.Target,
		&rec.PrevState, &rec.NextState, &rec.RawStatus, &rec.Summary, &rec.JobID,
		&rec.CreatedAt, &rec.ExpiresAt,
	); err != nil {
		return CronIncidentRecord{}, fmt.Errorf("scan cron incident: %w", err)
	}
	return rec, nil
}

func scanCronState(scanner rowScanner) (CronStateRecord, error) {
	var rec CronStateRecord
	var activeInt int
	if err := scanner.Scan(
		&rec.JobKey, &rec.ToolName, &rec.Target, &rec.ConsecutiveNonOK, &activeInt,
		&rec.LastStatus, &rec.LastTickAt, &rec.LastAlertFlipAt, &rec.LastJobID, &rec.LastSummary,
	); err != nil {
		return CronStateRecord{}, fmt.Errorf("scan cron state: %w", err)
	}
	rec.ActiveAlert = activeInt != 0
	return rec, nil
}

func readCronStateTx(ctx context.Context, tx *sql.Tx, key string) (CronStateRecord, bool, error) {
	rec, err := scanCronState(tx.QueryRowContext(ctx, selectCronStateSQL, key))
	if errors.Is(err, sql.ErrNoRows) {
		return CronStateRecord{}, false, nil
	}
	if err != nil {
		return CronStateRecord{}, false, fmt.Errorf("read cron state %q: %w", key, err)
	}
	return rec, true, nil
}

func nextCronHysteresisState(
	prev *CronStateRecord, exists bool, key, tool, target, status, jobID, summary string, nowUnix int64,
) (CronStateRecord, bool) {
	next := CronStateRecord{
		JobKey: key, ToolName: tool, Target: target, LastStatus: status,
		LastTickAt: nowUnix, LastAlertFlipAt: prev.LastAlertFlipAt, LastJobID: jobID, LastSummary: summary,
	}
	if status == "OK" {
		flipped := exists && prev.ActiveAlert
		if flipped {
			next.LastAlertFlipAt = nowUnix
		}
		return next, flipped
	}
	next.ConsecutiveNonOK = prev.ConsecutiveNonOK + 1
	next.ActiveAlert = prev.ActiveAlert || next.ConsecutiveNonOK >= 2
	flipped := next.ActiveAlert != prev.ActiveAlert
	if flipped {
		next.LastAlertFlipAt = nowUnix
	}
	return next, flipped
}

func upsertCronStateTx(ctx context.Context, tx *sql.Tx, rec *CronStateRecord) error {
	if _, err := tx.ExecContext(
		ctx, upsertCronStateSQL, rec.JobKey, rec.ToolName, rec.Target, rec.ConsecutiveNonOK, boolToInt(rec.ActiveAlert),
		rec.LastStatus, rec.LastTickAt, rec.LastAlertFlipAt, rec.LastJobID, rec.LastSummary,
	); err != nil {
		return fmt.Errorf("upsert cron state %q: %w", rec.JobKey, err)
	}
	return nil
}
