package watcher

import (
	"os"
	"strings"
	"testing"
)

// github.com/docker/docker has unpatched high advisories (GHSA-x86f-5xw2-fm2r,
// GHSA-rg2x-37c3-w2rh). Use github.com/moby/moby/client instead [IO-283].
func TestNoLegacyDockerModule(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mod), "github.com/docker/docker ") {
		t.Error("go.mod requires github.com/docker/docker")
	}
}
