package notifications

import "strings"

// countryListsRecord is the country lists' last known state in the store's file. It has a field
// of its own, not a key in health: ObserveSubscriptions deletes every health key that is no
// subscription.
type countryListsRecord struct {
	Stale bool `json:"stale"`
}

// ObserveCountryLists records the country lists' state - stale or not, with the reasons the
// verdict gave - and publishes its transitions. Stale as the first state known, or after a fresh
// one, publishes "Country lists are out of date: <reasons joined by "; ">"; fresh after stale
// publishes "Country lists are up to date again". Fresh as the first state known publishes
// nothing, and so does the same state again, whatever its reasons. The state and its event are
// saved together, so a restart does not repeat one.
func (s *Store) ObserveCountryLists(stale bool, reasons []string) error {
	if s.unopened() {
		return errUnavailable
	}
	if err := s.ensureEpoch(); err != nil {
		return err
	}
	at := s.now()
	for {
		s.mu.Lock()
		previous := s.countryLists
		if previous != nil && *previous == stale {
			s.mu.Unlock()
			return nil
		}
		var text string
		switch {
		case stale:
			text = "Country lists are out of date: " + strings.Join(reasons, "; ")
		case previous != nil:
			text = "Country lists are up to date again"
		}
		if text != "" {
			if s.sequence == ^uint64(0) {
				s.mu.Unlock()
				return errSequence
			}
			// Lease the event's ID before the state changes, as ObserveSubscriptions does.
			if s.sequence >= s.reservedThrough {
				s.mu.Unlock()
				if err := s.flushForEvents(1); err != nil {
					return err
				}
				continue
			}
		}
		state := stale
		s.countryLists = &state
		s.revision++
		if text != "" {
			s.appendEventLocked(text, at)
		}
		s.mu.Unlock()
		return s.Flush()
	}
}
