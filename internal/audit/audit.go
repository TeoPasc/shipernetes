// Package audit keeps a tamper-evident log: every record stores the hash of the
// previous one, so changing or removing a record in the middle breaks the chain.
// Removing the newest records cannot be detected from the database alone, so
// keep the head hash printed by "audit verify" somewhere else if that matters.
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/store"
)

var genesis = strings.Repeat("0", 64)

type Record struct {
	Seq      int64           `json:"seq"`
	Time     string          `json:"time"`
	Actor    string          `json:"actor"`
	Action   string          `json:"action"`
	Target   string          `json:"target,omitempty"`
	Outcome  string          `json:"outcome"`
	Detail   json.RawMessage `json:"detail,omitempty"`
	PrevHash string          `json:"prevHash"`
	Hash     string          `json:"hash"`
}

type VerifyResult struct {
	Checked   int64  `json:"checked"`
	OK        bool   `json:"ok"`
	BrokenSeq int64  `json:"brokenSeq,omitempty"`
	Reason    string `json:"reason,omitempty"`
	HeadHash  string `json:"headHash"`
}

type Log struct {
	db  *sql.DB
	mu  sync.Mutex
	now func() time.Time
}

func New(s *store.Store) *Log {
	return &Log{db: s.DB(), now: time.Now}
}

func compute(prev, ts, actor, action, target, outcome, detail string) string {
	h := sha256.New()
	for _, p := range []string{prev, ts, actor, action, target, outcome, detail} {
		fmt.Fprintf(h, "%d:%s|", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Append adds a record. Sensitive-looking keys in detail are redacted first.
func (l *Log) Append(ctx context.Context, actor, action, target, outcome string, detail map[string]any) (Record, error) {
	if actor == "" || action == "" || outcome == "" {
		return Record{}, errors.New("audit: actor, action and outcome are required")
	}
	dj := "{}"
	if len(detail) > 0 {
		b, err := json.Marshal(Redact(detail))
		if err != nil {
			return Record{}, fmt.Errorf("audit: encode detail: %w", err)
		}
		dj = string(b)
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return Record{}, fmt.Errorf("audit: begin: %w", err)
	}
	defer tx.Rollback()

	prev := genesis
	if err := tx.QueryRowContext(ctx, `SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&prev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Record{}, fmt.Errorf("audit: read head: %w", err)
	}
	ts := l.now().UTC().Format(time.RFC3339Nano)
	hash := compute(prev, ts, actor, action, target, outcome, dj)
	res, err := tx.ExecContext(ctx, `INSERT INTO audit_log(ts,actor,action,target,outcome,detail_json,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?)`,
		ts, actor, action, target, outcome, dj, prev, hash)
	if err != nil {
		return Record{}, fmt.Errorf("audit: insert: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Record{}, fmt.Errorf("audit: id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Record{}, fmt.Errorf("audit: commit: %w", err)
	}
	return Record{Seq: id, Time: ts, Actor: actor, Action: action, Target: target, Outcome: outcome,
		Detail: json.RawMessage(dj), PrevHash: prev, Hash: hash}, nil
}

// List returns records newest first. before is a sequence number to page from (0 = newest).
func (l *Log) List(ctx context.Context, limit int, before int64) ([]Record, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := l.db.QueryContext(ctx, `SELECT seq,ts,actor,action,COALESCE(target,''),outcome,COALESCE(detail_json,'{}'),prev_hash,hash
FROM audit_log WHERE (? = 0 OR seq < ?) ORDER BY seq DESC LIMIT ?`, before, before, limit)
	if err != nil {
		return nil, fmt.Errorf("audit: list: %w", err)
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var r Record
		var d string
		if err := rows.Scan(&r.Seq, &r.Time, &r.Actor, &r.Action, &r.Target, &r.Outcome, &d, &r.PrevHash, &r.Hash); err != nil {
			return nil, fmt.Errorf("audit: scan: %w", err)
		}
		r.Detail = json.RawMessage(d)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Verify walks the whole chain from the first record.
func (l *Log) Verify(ctx context.Context) (VerifyResult, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT seq,ts,actor,action,COALESCE(target,''),outcome,COALESCE(detail_json,'{}'),prev_hash,hash FROM audit_log ORDER BY seq ASC`)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("audit: verify: %w", err)
	}
	defer rows.Close()
	res := VerifyResult{OK: true, HeadHash: genesis}
	prev := genesis
	for rows.Next() {
		var r Record
		var d string
		if err := rows.Scan(&r.Seq, &r.Time, &r.Actor, &r.Action, &r.Target, &r.Outcome, &d, &r.PrevHash, &r.Hash); err != nil {
			return VerifyResult{}, fmt.Errorf("audit: scan: %w", err)
		}
		res.Checked++
		if r.PrevHash != prev {
			res.OK, res.BrokenSeq, res.Reason = false, r.Seq, "previous hash does not match (a record was removed or reordered)"
			return res, nil
		}
		if compute(r.PrevHash, r.Time, r.Actor, r.Action, r.Target, r.Outcome, d) != r.Hash {
			res.OK, res.BrokenSeq, res.Reason = false, r.Seq, "record content was changed"
			return res, nil
		}
		prev = r.Hash
		res.HeadHash = r.Hash
	}
	return res, rows.Err()
}

var sensitive = []string{"password", "secret", "token", "credential", "apikey", "api_key", "authorization", "privatekey", "private_key", "kubeconfig"}

// LooksSensitive reports whether a key name looks like it holds a secret.
func LooksSensitive(k string) bool { return isSensitive(k) }

func isSensitive(k string) bool {
	k = strings.ToLower(k)
	for _, s := range sensitive {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// Redact replaces values of sensitive-looking keys, recursively through maps.
func Redact(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitive(k) {
			out[k] = "[redacted]"
			continue
		}
		if m, ok := v.(map[string]any); ok {
			out[k] = Redact(m)
			continue
		}
		out[k] = v
	}
	return out
}
