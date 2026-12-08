package main

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/zinin/vpn-director/server/internal/notifications"
	"github.com/zinin/vpn-director/server/internal/service"
	"github.com/zinin/vpn-director/server/internal/vpnconfig"
	"github.com/zinin/vpn-director/server/internal/vpnonlydrift"
)

const (
	vpnOnlyDriftInitialDelay = 2 * time.Minute
	vpnOnlyDriftInterval     = 24 * time.Hour
)

type vpnOnlyDriftMonitor struct {
	loadVPN      func() (*vpnconfig.VPNDirectorConfig, error)
	fetch        vpnonlydrift.FetchFunc
	services     func() []vpnconfig.VPNOnlyServiceSpec
	onCheck      func()
	initialDelay time.Duration
	interval     time.Duration
}

// vpnOnlyDriftForMode returns nil in --dev mode so development sessions never
// make external drift-source calls (ARIN RDAP, RIPEstat, published lists), and
// the daily production monitor otherwise.
func vpnOnlyDriftForMode(dev bool, configSvc service.ConfigStore, vpnSvc *service.VPNDirectorService, tablesPath string) *vpnOnlyDriftMonitor {
	if dev {
		return nil
	}
	return newVPNOnlyDriftMonitor(configSvc, vpnSvc, tablesPath)
}

func newVPNOnlyDriftMonitor(configSvc service.ConfigStore, vpnSvc *service.VPNDirectorService, tablesPath string) *vpnOnlyDriftMonitor {
	fetcher := vpnonlydrift.Fetcher{
		LoadVPN: configSvc.LoadVPNConfig,
		LoadPlatform: func(ctx context.Context) (vpnconfig.PlatformInfo, error) {
			if vpnSvc == nil {
				return vpnconfig.PlatformInfo{}, errors.New("vpn service unavailable")
			}
			return vpnSvc.ForContext(ctx).Platform()
		},
		TablesPath: tablesPath,
	}
	return &vpnOnlyDriftMonitor{
		loadVPN:      configSvc.LoadVPNConfig,
		fetch:        fetcher.Fetch,
		initialDelay: vpnOnlyDriftInitialDelay,
		interval:     vpnOnlyDriftInterval,
	}
}

// runVPNOnlyDrift waits initialDelay, checks enabled VPN-only services once,
// and repeats every interval until ctx ends. It never returns early before ctx
// is done because runtime's worker wrapper cancels the daemon when any worker exits.
func runVPNOnlyDrift(ctx context.Context, m *vpnOnlyDriftMonitor, queue *notifications.Store) {
	if m == nil || m.loadVPN == nil || m.fetch == nil || queue == nil {
		<-ctx.Done()
		return
	}
	if m.initialDelay > 0 {
		timer := time.NewTimer(m.initialDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	if ctx.Err() != nil {
		return
	}
	checkVPNOnlyDriftOnce(ctx, m, queue)

	interval := m.interval
	if interval <= 0 {
		interval = vpnOnlyDriftInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			checkVPNOnlyDriftOnce(ctx, m, queue)
		}
	}
}

func checkVPNOnlyDriftOnce(ctx context.Context, m *vpnOnlyDriftMonitor, queue *notifications.Store) {
	if ctx.Err() != nil || m == nil || m.loadVPN == nil || m.fetch == nil || queue == nil {
		return
	}
	defer func() {
		if m.onCheck != nil {
			m.onCheck()
		}
	}()
	cfg, err := m.loadVPN()
	if err != nil {
		slog.Warn("VPN-only drift check skipped: could not load configuration", "error", err)
		return
	}
	servicesFn := m.services
	if servicesFn == nil {
		servicesFn = vpnconfig.KnownVPNOnlyServices
	}
	for _, spec := range servicesFn() {
		if ctx.Err() != nil {
			return
		}
		if !vpnconfig.VPNOnlyEnabled(cfg, spec.ID) {
			continue
		}
		res, err := vpnonlydrift.CheckService(ctx, spec, m.fetch)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, vpnonlydrift.ErrNoDriftSources) {
				slog.Debug("VPN-only drift check skipped: the catalog names no drift source", "service", spec.ID)
				continue
			}
			slog.Warn("VPN-only drift check failed; keeping previous state", "service", spec.ID, "error", err)
			continue
		}
		if res.CheckedSources == 0 {
			continue
		}
		partial := res.CheckedSources < res.ConfiguredSources
		if len(res.Uncovered) == 0 && partial {
			slog.Warn("VPN-only drift check incomplete; keeping previous state until all sources succeed",
				"service", spec.ID, "checked_sources", res.CheckedSources, "configured_sources", res.ConfiguredSources)
			continue
		}
		if len(res.Uncovered) > 0 {
			slog.Warn("VPN-only prefix drift detected", "service", spec.ID, "uncovered", res.Uncovered, "sources", res.CheckedSources)
		} else {
			slog.Debug("VPN-only drift check up to date", "service", spec.ID, "sources", res.CheckedSources)
		}
		var obsErr error
		if partial {
			obsErr = queue.ObserveVPNOnlyDriftPartial(spec.ID, spec.Name, res.Uncovered)
		} else {
			obsErr = queue.ObserveVPNOnlyDrift(spec.ID, spec.Name, res.Uncovered)
		}
		if obsErr != nil {
			slog.Warn("VPN-only drift notification storage update failed; will retry", "service", spec.ID, "error", obsErr)
		}
	}
}
