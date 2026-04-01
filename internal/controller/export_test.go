package controller

import (
	"github.com/cordeiroph/MacOSSysExt/internal/authagg"
	"github.com/cordeiroph/MacOSSysExt/internal/eventbus"
)

// NewHandlerForTest constructs a Handler with pre-built components so tests
// can exercise Handler methods without initialising the sysext CGo client.
// subscribeFn and unsubscribeFn may be nil (subscriptions are then skipped).
func NewHandlerForTest(bus *eventbus.EventBus, agg *authagg.Aggregator) *Handler {
	return &Handler{bus: bus, agg: agg}
}

// NewHandlerForTestWithSubs is like NewHandlerForTest but wires custom
// subscribe/unsubscribe callbacks so tests can verify sysext subscription calls.
func NewHandlerForTestWithSubs(
	bus *eventbus.EventBus,
	agg *authagg.Aggregator,
	subscribeFn func([]int) error,
	unsubscribeFn func([]int) error,
) *Handler {
	return &Handler{bus: bus, agg: agg, subscribeSys: subscribeFn, unsubscribeSys: unsubscribeFn}
}
