package node

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/lanrith/discovery-bridge/internal/catalog"
)

func TestRefreshReportsLossAndRecoveryWithoutCatalogData(t *testing.T) {
	t.Parallel()
	var h refreshHealth
	var messages []string
	record := func(format string, args ...any) { messages = append(messages, fmt.Sprintf(format, args...)) }

	h.observe(0, errors.New("sensitive payload"), record)
	h.observe(time.Second, nil, record)
	h.observe(2*time.Second, nil, record)
	h.observe(7*time.Second, fmt.Errorf("private response: %w", catalog.ErrEpochChange), record)
	h.observe(12*time.Second, catalog.ErrRollback, record)
	h.observe(67*time.Second, catalog.ErrRollback, record)
	h.observe(72*time.Second, nil, record)
	h.observe(77*time.Second, nil, record)

	want := []string{
		"catalog refresh failed reason=unavailable_or_invalid failures=1 last_success_age=never",
		"catalog refresh recovered failures=1",
		"catalog refresh failed reason=epoch_conflict failures=1 last_success_age=5s",
		"catalog refresh failed reason=generation_rollback failures=3 last_success_age=1m5s",
		"catalog refresh recovered failures=3",
	}
	if !slices.Equal(messages, want) {
		t.Fatalf("unexpected refresh diagnostics: %q", messages)
	}
}
