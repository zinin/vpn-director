package notifications

import (
	"sort"
	"strings"
)

// ObserveVPNOnlyDrift records a VPN-only service's uncovered IPv4 prefixes from
// a complete check (all configured sources succeeded) and publishes durable
// transitions. First drift or a changed uncovered set publishes one alert
// naming the sorted uncovered CIDRs; an empty uncovered set after a previously
// recorded drift clears the stored entry and publishes a recovery message. An
// unchanged set, or an empty set with no prior drift, publishes nothing. The
// drift map and event are saved together so restarts do not repeat
// notifications.
func (s *Store) ObserveVPNOnlyDrift(serviceID, serviceName string, uncovered []string) error {
	return s.observeVPNOnlyDrift(serviceID, serviceName, uncovered, false)
}

// ObserveVPNOnlyDriftPartial records uncovered IPv4 prefixes from a partial
// check (when at least one configured source failed). Unlike a full check, it
// never clears or shrinks previously recorded drift CIDRs; it merges uncovered
// prefixes into the existing set so transient single-source outages do not flap
// alerts, while any genuinely new CIDR still publishes an alert immediately.
func (s *Store) ObserveVPNOnlyDriftPartial(serviceID, serviceName string, uncovered []string) error {
	return s.observeVPNOnlyDrift(serviceID, serviceName, uncovered, true)
}

func (s *Store) observeVPNOnlyDrift(serviceID, serviceName string, uncovered []string, partial bool) error {
	if s.unopened() {
		return errUnavailable
	}
	if err := s.ensureEpoch(); err != nil {
		return err
	}
	if serviceID == "" {
		return nil
	}
	if serviceName == "" {
		serviceName = serviceID
	}
	joined := joinSortedUniqueCIDRs(uncovered)
	at := s.now()
	for {
		s.mu.Lock()
		previous, hadDrift := s.vpnOnlyDrift[serviceID]
		effective := joined
		if partial {
			if joined == "" {
				s.mu.Unlock()
				return nil
			}
			if hadDrift {
				merged := splitCommaCIDRs(previous)
				merged = append(merged, uncovered...)
				effective = joinSortedUniqueCIDRs(merged)
			}
		}
		if effective == "" {
			if !hadDrift {
				s.mu.Unlock()
				return nil
			}
		} else if hadDrift && previous == effective {
			s.mu.Unlock()
			return nil
		}
		var text string
		if effective != "" {
			text = "VPN-only (" + serviceName + "): new IPv4 prefixes detected outside the built-in list: " + effective + ". Update VPN Director when a new release adds them."
		} else {
			text = "VPN-only (" + serviceName + "): prefix list is up to date again."
		}
		if s.sequence == ^uint64(0) {
			s.mu.Unlock()
			return errSequence
		}
		// Lease the event's ID before the state changes, as ObserveCountryLists does.
		if s.sequence >= s.reservedThrough {
			s.mu.Unlock()
			if err := s.flushForEvents(1); err != nil {
				return err
			}
			continue
		}
		if effective == "" {
			delete(s.vpnOnlyDrift, serviceID)
		} else {
			if s.vpnOnlyDrift == nil {
				s.vpnOnlyDrift = make(map[string]string)
			}
			s.vpnOnlyDrift[serviceID] = effective
		}
		s.revision++
		s.appendEventLocked(text, at)
		s.mu.Unlock()
		return s.Flush()
	}
}

func splitCommaCIDRs(joined string) []string {
	if joined == "" {
		return nil
	}
	return strings.Split(joined, ",")
}

func joinSortedUniqueCIDRs(cidrs []string) string {
	if len(cidrs) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(cidrs))
	clean := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		clean = append(clean, c)
	}
	if len(clean) == 0 {
		return ""
	}
	sort.Strings(clean)
	return strings.Join(clean, ", ")
}
