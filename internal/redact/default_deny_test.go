package redact

import (
	"strings"
	"testing"
)

// IO-232, item 225: act prints "::add-mask::" itself as "***", so Runway never learns a
// masked value; and act's own masking is not applied to the ::set-env:: /
// ::set-output:: lines it writes under Runway (terraform-grafana runs 853-874
// stored GRAFANA_WATCHDOG_HEARTBEAT_URL in clear; provision run 891 the
// UPRIGHT_*_SYNTHETIC_USER JSON). A name heuristic cannot tell those apart, so
// every value is masked unless its name is explicitly public.
func TestSetEnvValueMaskedWhateverTheName(t *testing.T) {
	SetPublicNames(nil)
	r := New(nil)
	url := "https://hc.example.test/ping/" + strings.Repeat("k3Y", 6)
	user := `{"username":"synthetic","password":"Pw-` + strings.Repeat("x7", 5) + `"}`
	got := feed(r,
		"[T/plan]   ⚙  ::set-env:: TF_VAR_grafana_watchdog_heartbeat_url="+url,
		"[T/plan]   ⚙  ::set-output:: GRAFANA_WATCHDOG_HEARTBEAT_URL="+url,
		"[P/prov]   ⚙  ::set-env:: UPRIGHT_GALLERY_STG_SYNTHETIC_USER="+user,
		"[P/prov]   | later echo of "+url,
	)
	mustNotContain(t, got, url, "Pw-", "synthetic")
	if !strings.HasSuffix(got[0], "TF_VAR_grafana_watchdog_heartbeat_url=***") {
		t.Fatalf("name must stay visible, value masked: %q", got[0])
	}
}

func TestMultiLineValueOfAnyNameMasked(t *testing.T) {
	SetPublicNames(nil)
	r := New(nil)
	got := feed(r,
		"[D/d]   ⚙  ::set-env:: DB_LIST=",
		"app1:Secr3tOne",
		"app2:Secr3tTwo",
		"[D/d]   ✅  Success - Fetch [1s]",
	)
	mustNotContain(t, got, "Secr3tOne", "Secr3tTwo")
	if got[3] != "[D/d]   ✅  Success - Fetch [1s]" {
		t.Fatalf("job line after the value must pass through, got %q", got[3])
	}
}

func TestPublicNamesAndTrivialValuesStayReadable(t *testing.T) {
	SetPublicNames([]string{"route", "BETTER_AUTH_URL"})
	defer SetPublicNames(nil)
	r := New(nil)
	got := feed(r,
		"[W/j]   ⚙  ::set-output:: route=connect",
		"[W/j]   ⚙  ::set-env:: BETTER_AUTH_URL=https://example.test",
		"[W/j]   ⚙  ::set-output:: cache-hit=true",
		"[W/j]   ⚙  ::set-env:: DELAY=30",
		"[W/j]   ⚙  ::set-env:: HOST_NAME=web-1.example.test",
	)
	want := []string{"route=connect", "BETTER_AUTH_URL=https://example.test", "cache-hit=true", "DELAY=30", "HOST_NAME=***"}
	for i, w := range want {
		if !strings.HasSuffix(got[i], w) {
			t.Fatalf("line %d: want suffix %q, got %q", i, w, got[i])
		}
	}
}

func TestSecretNameNeverPublic(t *testing.T) {
	SetPublicNames([]string{"API_TOKEN"})
	defer SetPublicNames(nil)
	got := New(nil).Line("[W/j]   ⚙  ::set-env:: API_TOKEN=abcdef123456")
	if strings.Contains(got, "abcdef123456") {
		t.Fatalf("a secret-named value must be masked even if listed public: %q", got)
	}
}

func TestParsePublicNames(t *testing.T) {
	got := parsePublicNames(" route, host ,,BAD NAME,ok-name ")
	for _, n := range []string{"route", "host", "ok-name"} {
		if !got[n] {
			t.Errorf("%s missing", n)
		}
	}
	if got["BAD NAME"] || len(got) != 3 {
		t.Errorf("unexpected %v", got)
	}
}

// Review of #5: a trivial first line must not end masking of the value's later lines.
func TestTrivialFirstLineStillMasksContinuation(t *testing.T) {
	SetPublicNames(nil)
	for _, first := range []string{"true", "1", "123456"} {
		r := New(nil)
		got := feed(r,
			"[D/d]   ⚙  ::set-env:: CONFIG="+first,
			"user=admin",
			"password=Hunter2Hunter2",
			"[D/d]   ✅  Success - Fetch [1s]",
		)
		mustNotContain(t, got, "admin", "Hunter2Hunter2")
		if !strings.HasSuffix(got[0], "CONFIG="+first) {
			t.Fatalf("trivial first line may stay readable, got %q", got[0])
		}
		if got[3] != "[D/d]   ✅  Success - Fetch [1s]" {
			t.Fatalf("job line after the value must pass through, got %q", got[3])
		}
	}
}

// Review of #5: names with characters outside [A-Za-z0-9_-] (dots) are values too.
func TestDottedNameMasked(t *testing.T) {
	SetPublicNames(nil)
	got := New(nil).Line("[W/j]   ⚙  ::set-env:: K.X=SuperSecretValue9")
	if strings.Contains(got, "SuperSecretValue9") || !strings.HasSuffix(got, "K.X=***") {
		t.Fatalf("dotted name leaked: %q", got)
	}
	got = New(nil).Line("[W/j]   ⚙  ::set-output:: a.b/c=SuperSecretValue9")
	if strings.Contains(got, "SuperSecretValue9") {
		t.Fatalf("odd name leaked: %q", got)
	}
}

// Review of #5: a continuation line that looks like another job's prefix must not end masking.
func TestFakeJobPrefixInValueDoesNotEndMasking(t *testing.T) {
	SetPublicNames(nil)
	r := New(nil)
	got := feed(r,
		"[D/d]   ⚙  ::set-env:: BLOB=",
		"[a/b] header",
		"tail-Secr3tValue",
		"[D/d]   ✅  Success - Fetch [1s]",
	)
	mustNotContain(t, got, "header", "tail-Secr3tValue")
	if got[3] != "[D/d]   ✅  Success - Fetch [1s]" {
		t.Fatalf("own job line must end masking, got %q", got[3])
	}
}
