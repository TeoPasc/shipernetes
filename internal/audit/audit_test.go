package audit

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/YOUR_GITHUB_USER/shipernetes/internal/store"
)

func newLog(t *testing.T) (*Log, *store.Store) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return New(s), s
}

func fill(t *testing.T, l *Log, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := l.Append(context.Background(), "alice", "test.action", "target", "success", map[string]any{"i": i}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestChainVerifies(t *testing.T) {
	l, _ := newLog(t)
	fill(t, l, 3)
	res, err := l.Verify(context.Background())
	if err != nil || !res.OK || res.Checked != 3 {
		t.Fatalf("expected a valid chain of 3, got %+v (%v)", res, err)
	}
	if res.HeadHash == genesis {
		t.Fatal("head hash should move after appends")
	}
}

func TestEmptyLogVerifies(t *testing.T) {
	l, _ := newLog(t)
	res, err := l.Verify(context.Background())
	if err != nil || !res.OK || res.Checked != 0 {
		t.Fatalf("empty log should verify: %+v (%v)", res, err)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	l, s := newLog(t)
	fill(t, l, 3)
	if _, err := s.DB().Exec(`UPDATE audit_log SET actor = 'mallory' WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}
	res, err := l.Verify(context.Background())
	if err != nil || res.OK || res.BrokenSeq != 2 {
		t.Fatalf("expected a break at record 2, got %+v (%v)", res, err)
	}
}

func TestRemovedRecordIsDetected(t *testing.T) {
	l, s := newLog(t)
	fill(t, l, 3)
	if _, err := s.DB().Exec(`DELETE FROM audit_log WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}
	res, err := l.Verify(context.Background())
	if err != nil || res.OK || res.BrokenSeq != 3 {
		t.Fatalf("expected a break at record 3, got %+v (%v)", res, err)
	}
}

func TestSensitiveValuesAreRedacted(t *testing.T) {
	l, _ := newLog(t)
	_, err := l.Append(context.Background(), "alice", "integration.configure", "x", "success",
		map[string]any{"password": "hunter2", "nested": map[string]any{"token": "abc123"}, "kind": "visible"})
	if err != nil {
		t.Fatal(err)
	}
	recs, err := l.List(context.Background(), 10, 0)
	if err != nil || len(recs) != 1 {
		t.Fatalf("unexpected list: %+v (%v)", recs, err)
	}
	d := string(recs[0].Detail)
	if strings.Contains(d, "hunter2") || strings.Contains(d, "abc123") {
		t.Fatalf("secret leaked into audit detail: %s", d)
	}
	if !strings.Contains(d, "visible") {
		t.Fatalf("non-sensitive detail should remain: %s", d)
	}
	if res, _ := l.Verify(context.Background()); !res.OK {
		t.Fatal("chain must still verify after redaction")
	}
}

func TestListPaging(t *testing.T) {
	l, _ := newLog(t)
	fill(t, l, 5)
	first, _ := l.List(context.Background(), 2, 0)
	if len(first) != 2 || first[0].Seq != 5 {
		t.Fatalf("expected newest first, got %+v", first)
	}
	next, _ := l.List(context.Background(), 2, first[1].Seq)
	if len(next) != 2 || next[0].Seq != 3 {
		t.Fatalf("paging failed: %+v", next)
	}
}

func TestAppendValidates(t *testing.T) {
	l, _ := newLog(t)
	if _, err := l.Append(context.Background(), "", "a", "t", "success", nil); err == nil {
		t.Fatal("missing actor must fail")
	}
}
