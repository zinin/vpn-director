package notifications

import (
	"strings"

	"github.com/zinin/vpn-director/server/internal/ipsethealth"
)

type ipsetHealthState struct {
	Healthy bool `json:"healthy"`
}

// ObserveIPSetHealth persists confirmed country ipset health transitions and
// emits at most one alert per healthy->unhealthy or unhealthy->healthy change.
func (s *Store) ObserveIPSetHealth(report ipsethealth.Report) error {
	if s.unopened() {
		return errUnavailable
	}
	if err := s.ensureEpoch(); err != nil {
		return err
	}
	at := s.now()
	for {
		s.mu.Lock()
		if len(report.Countries) == 0 {
			if s.ipsetHealth == nil {
				s.mu.Unlock()
				return nil
			}
			s.ipsetHealth = nil
			s.revision++
			s.mu.Unlock()
			return s.Flush()
		}
		if s.ipsetHealth == nil && !report.Initialized {
			s.mu.Unlock()
			return nil
		}
		if s.ipsetHealth != nil && s.ipsetHealth.Healthy == report.Healthy {
			s.mu.Unlock()
			return nil
		}

		var text string
		var events uint64
		if !report.Healthy {
			detail := strings.Join(report.Reasons, "; ")
			if detail == "" {
				detail = "unknown error"
			}
			text = "Country IP lists need attention: " + detail
			events = 1
		} else if s.ipsetHealth != nil {
			text = "Country IP lists are healthy again"
			events = 1
		}

		if events > ^uint64(0)-s.sequence {
			s.mu.Unlock()
			return errSequence
		}
		if events > 0 && (s.sequence >= s.reservedThrough || events > s.reservedThrough-s.sequence) {
			s.mu.Unlock()
			if err := s.flushForEvents(events); err != nil {
				return err
			}
			continue
		}

		s.ipsetHealth = &ipsetHealthState{Healthy: report.Healthy}
		s.revision++
		if text != "" {
			s.appendEventLocked(text, at)
		}
		s.mu.Unlock()
		return s.Flush()
	}
}
