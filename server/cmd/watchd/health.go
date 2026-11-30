package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/zinin/vpn-director/server/internal/ipsethealth"
	"github.com/zinin/vpn-director/server/internal/notifications"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
	"github.com/zinin/vpn-director/server/internal/watchdapi"
)

const (
	ipsetHealthInterval        = time.Minute
	ipsetUnhealthyConfirmTicks = 2
)

func publishSubscriptionHealth(ctx context.Context, load func() ([]vpnconfig.Subscription, error), source watchdapi.Source, queue *notifications.Store) {
	if load == nil {
		<-ctx.Done()
		return
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		subs, err := load()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("Subscription health load failed; keeping the previous health")
		} else {
			snapshot := source.Snapshot()
			if ctx.Err() != nil {
				return
			}
			if err := queue.ObserveSubscriptions(subs, snapshot); err != nil {
				slog.Warn("Subscription health notification storage update failed; delivery will retry")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func publishIPSetHealth(ctx context.Context, load func() (ipsethealth.Report, error), stopped func() bool, queue *notifications.Store, interval time.Duration) {
	if load == nil {
		<-ctx.Done()
		return
	}
	if interval <= 0 {
		interval = ipsetHealthInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	unhealthyStreak := 0
	for {
		if ctx.Err() != nil {
			return
		}
		if stopped != nil && stopped() {
			unhealthyStreak = 0
		} else {
			report, err := load()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				slog.Warn("IPSet health load failed; keeping the previous health")
			} else if !report.Healthy && len(report.Countries) > 0 {
				unhealthyStreak++
				if unhealthyStreak >= ipsetUnhealthyConfirmTicks {
					if err := queue.ObserveIPSetHealth(report); err != nil {
						slog.Warn("IPSet health notification storage update failed; delivery will retry")
					}
				}
			} else {
				unhealthyStreak = 0
				if err := queue.ObserveIPSetHealth(report); err != nil {
					slog.Warn("IPSet health notification storage update failed; delivery will retry")
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
