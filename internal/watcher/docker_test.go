package watcher

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dbpkg "github.com/LogicalSapien/runway/internal/db"
)

// fakeDaemon speaks just enough of the Docker Engine API for the watcher:
// version negotiation and the event stream.
func fakeDaemon(t *testing.T, events []map[string]any) <-chan string {
	t.Helper()
	filters := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.45")
		switch {
		case strings.HasSuffix(r.URL.Path, "/_ping"):
		case strings.HasSuffix(r.URL.Path, "/events"):
			select {
			case filters <- r.URL.Query().Get("filters"):
			default:
			}
			w.Header().Set("Content-Type", "application/json")
			enc := json.NewEncoder(w)
			for _, e := range events {
				_ = enc.Encode(e)
			}
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("DOCKER_HOST", "tcp://"+strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("DOCKER_API_VERSION", "")
	t.Setenv("DOCKER_CERT_PATH", "")
	t.Setenv("DOCKER_TLS_VERIFY", "")
	return filters
}

func event(action, id string, attrs map[string]string) map[string]any {
	return map[string]any{
		"Type":     "container",
		"Action":   action,
		"Actor":    map[string]any{"ID": id, "Attributes": attrs},
		"timeNano": int64(1_700_000_000_000_000_000),
	}
}

func TestWatchRecordsManualActRuns(t *testing.T) {
	manual := map[string]string{"name": "act-CI-test-abcdef012345", "act.repo": "o/r", "act.sha": "abc123"}
	failed := map[string]string{"name": "act-CI-lint-abcdef012345", "act.repo": "o/failed", "exitCode": "2"}
	dispatched := map[string]string{"name": "act-CI-x-abcdef012345", "act.dispatcher": "runway"}
	other := map[string]string{"name": "postgres"}
	filters := fakeDaemon(t, []map[string]any{
		event("start", "other", other), event("die", "other", other),
		event("start", "disp", dispatched), event("die", "disp", dispatched),
		event("start", "ok", manual), event("die", "ok", manual),
		event("start", "bad", failed), event("die", "bad", failed),
	})

	dir := t.TempDir()
	database, err := dbpkg.Open(filepath.Join(dir, "runway.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	w, err := NewDockerWatcher(database)
	if err != nil {
		t.Fatal(err)
	}
	w.logsDir = "" // log storage is not asserted; see the PR notes
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Watch(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	want := map[string]string{"o/r": "success", "o/failed": "failure"}
	var got map[string]string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		runs, err := dbpkg.ListRuns(database, dbpkg.ListRunsFilter{Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		got = map[string]string{}
		for _, r := range runs {
			got[r.Repo] = r.Status
		}
		if fmt.Sprint(got) == fmt.Sprint(want) {
			break
		}
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("runs = %v, want %v", got, want)
	}

	var f map[string]map[string]bool
	if err := json.Unmarshal([]byte(<-filters), &f); err != nil {
		t.Fatal(err)
	}
	if !f["type"]["container"] || !f["event"]["start"] || !f["event"]["die"] {
		t.Errorf("event filters = %v", f)
	}
}
