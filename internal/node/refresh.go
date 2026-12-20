package node

import (
	"errors"
	"time"

	"github.com/lanrith/discovery-bridge/internal/catalog"
)

// refreshHealth is local to the worker's serial refresh loop. It cannot
// change feed state or renew a lease. Only fixed reason codes reach logs.
type refreshHealth struct {
	lastSuccess time.Duration
	hasSuccess  bool
	failures    int
	nextReport  time.Duration
}

func (h *refreshHealth) observe(now time.Duration, err error, printf func(string, ...any)) {
	if err == nil {
		if h.failures > 0 {
			printf("catalog refresh recovered failures=%d", h.failures)
		}
		*h = refreshHealth{lastSuccess: now, hasSuccess: true}
		return
	}
	h.failures++
	if now < h.nextReport {
		return
	}
	h.nextReport = now + time.Minute

	reason := "unavailable_or_invalid"
	switch {
	case errors.Is(err, catalog.ErrRollback):
		reason = "generation_rollback"
	case errors.Is(err, catalog.ErrEpochChange):
		reason = "epoch_conflict"
	}
	age := "never"
	if h.hasSuccess {
		age = (now - h.lastSuccess).Truncate(time.Second).String()
	}
	printf("catalog refresh failed reason=%s failures=%d last_success_age=%s", reason, h.failures, age)
}
