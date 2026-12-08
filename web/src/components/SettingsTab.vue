<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import api from '../api'
import type {
  PlatformTunnel,
  VersionResponse,
  UpdateCheckResponse,
  VPNOnlyMode,
  VPNOnlyResponse,
  VPNOnlyServiceItem,
} from '../types'
import {
  claimPolling,
  releasePolling,
  updateBaseline,
  updateMessage,
  updateTarget,
  updating,
} from '../updateState'

const versionInfo = ref<VersionResponse | null>(null)
const updateInfo = ref<UpdateCheckResponse | null>(null)
const config = ref('')
const showConfig = ref(false)
const showChangelog = ref(false)
const loading = ref(false)
const checking = ref(false)
const error = ref('')

const vpnOnly = ref<VPNOnlyResponse | null>(null)
const vpnOnlyLoading = ref(false)
const vpnOnlyBusy = ref('')
const vpnOnlyError = ref('')
const showReconnectHint = ref(false)
const platformTunnels = ref<PlatformTunnel[]>([])
const platformLoaded = ref(false)
const platformLoading = ref(false)
const platformError = ref('')
const pendingPolicy = ref<{ id: string; value: string } | null>(null)
let unmounted = false
let vpnOnlyRequest = 0
let platformRequest = 0

interface VPNOnlyPolicyOption {
  value: string
  label: string
  disabled?: boolean
}

function isForbiddenTunnel(tunnel: string): boolean {
  const lower = tunnel.toLowerCase()
  return lower === 'xray' || lower === 'main'
}

function isValidTunnelTarget(tunnel: string): boolean {
  if (!tunnel || tunnel === '.' || tunnel === '..' || isForbiddenTunnel(tunnel)) return false
  return /^[A-Za-z0-9_.-]+$/.test(tunnel)
}

const vpnOnlyServices = computed(() => vpnOnly.value?.services ?? [])
const eligiblePlatformTunnels = computed<PlatformTunnel[]>(() => {
  const seen = new Set<string>()
  const out: PlatformTunnel[] = []
  for (const t of platformTunnels.value) {
    if (!isValidTunnelTarget(t.id) || seen.has(t.id)) continue
    seen.add(t.id)
    out.push(t)
  }
  return out
})
const vpnOnlyAnyActiveOrConfigured = computed(() =>
  vpnOnlyServices.value.some(
    (s) =>
      s.configured ||
      s.active ||
      s.mode !== 'off' ||
      (!!s.runtime_mode && s.runtime_mode !== 'off'),
  ),
)
const vpnOnlyFilterState = computed<'ok' | 'error' | 'off'>(() => {
  const data = vpnOnly.value
  if (!data || !data.runtime_known) return 'error'
  if (data.layer1_ok) return 'ok'
  if (
    vpnOnlyAnyActiveOrConfigured.value ||
    data.layer2_active ||
    data.layer2_routes > 0 ||
    !!data.last_error
  ) {
    return 'error'
  }
  return 'off'
})

function encodePolicyValue(mode: VPNOnlyMode, tunnel?: string): string {
  if (mode === 'tunnel') return `tunnel:${tunnel ?? ''}`
  return mode
}

function decodePolicyValue(value: string): { mode: VPNOnlyMode; tunnel?: string } {
  if (value === 'block') return { mode: 'block' }
  if (value.startsWith('tunnel:')) {
    return { mode: 'tunnel', tunnel: value.slice('tunnel:'.length) }
  }
  return { mode: 'off' }
}

function currentPolicyValue(svc: VPNOnlyServiceItem): string {
  return encodePolicyValue(svc.mode, svc.tunnel)
}

function shownPolicyValue(svc: VPNOnlyServiceItem): string {
  const p = pendingPolicy.value
  return p !== null && p.id === svc.id ? p.value : currentPolicyValue(svc)
}

function servicePolicyOptions(svc: VPNOnlyServiceItem): VPNOnlyPolicyOption[] {
  const awaitingPlatform = platformLoading.value || (!platformLoaded.value && !platformError.value)
  const opts: VPNOnlyPolicyOption[] = [
    { value: 'off', label: 'Off' },
    { value: 'block', label: 'Block direct WAN (any VPN)' },
  ]
  for (const t of eligiblePlatformTunnels.value) {
    const desc = t.description ? ` — ${t.description}` : ''
    const down = t.connected ? '' : ' (down)'
    opts.push({
      value: `tunnel:${t.id}`,
      label: `Force via ${t.id}${desc}${down}`,
      disabled: awaitingPlatform && !(svc.mode === 'tunnel' && svc.tunnel === t.id),
    })
  }

  const ensureTunnelOption = (tunnel: string) => {
    const val = `tunnel:${tunnel}`
    if (opts.some((o) => o.value === val)) return
    if (!isValidTunnelTarget(tunnel)) {
      opts.push({
        value: val,
        label: tunnel ? `Force via ${tunnel} (invalid)` : 'Force via (invalid)',
        disabled: true,
      })
      return
    }
    const suffix = platformLoaded.value && !platformError.value ? ' (unknown)' : ''
    opts.push({
      value: val,
      label: `Force via ${tunnel}${suffix}`,
      disabled: awaitingPlatform && !(svc.mode === 'tunnel' && svc.tunnel === tunnel),
    })
  }

  for (const t of vpnOnly.value?.configured_tunnels ?? []) {
    if (isValidTunnelTarget(t)) {
      ensureTunnelOption(t)
    }
  }
  if (svc.mode === 'tunnel') {
    ensureTunnelOption(svc.tunnel)
  }
  const p = pendingPolicy.value
  if (p !== null && p.id === svc.id && p.value.startsWith('tunnel:')) {
    ensureTunnelOption(p.value.slice('tunnel:'.length))
  }
  return opts
}

function configuredPolicyLabel(svc: VPNOnlyServiceItem): string {
  if (svc.mode === 'block') return 'block direct WAN (any VPN)'
  if (svc.mode === 'tunnel') {
    return isValidTunnelTarget(svc.tunnel)
      ? `force via ${svc.tunnel}`
      : svc.tunnel
        ? `force via ${svc.tunnel} (invalid)`
        : 'force via (invalid)'
  }
  return 'off'
}

function vpnOnlyBadge(svc: VPNOnlyServiceItem): { label: string; cls: string } {
  const data = vpnOnly.value
  if (!data || !data.runtime_known) {
    return { label: 'Status unknown', cls: 'badge badge-warn' }
  }
  if (svc.mode === 'tunnel') {
    if (svc.active && isValidTunnelTarget(svc.tunnel)) {
      if (svc.route_state === 'active') {
        return { label: `Active · via ${svc.tunnel}`, cls: 'badge badge-green' }
      }
      if (svc.route_state === 'stopped') {
        return { label: 'Stopped · WAN blocked', cls: 'badge badge-warn' }
      }
      if (svc.route_state === 'tunnel_down') {
        return { label: `${svc.tunnel} down · Blocked`, cls: 'badge badge-red' }
      }
    }
    return { label: 'Degraded', cls: 'badge badge-red' }
  }
  if (svc.mode === 'block') {
    if (svc.active && svc.route_state !== 'degraded') {
      return { label: 'Active · Any VPN', cls: 'badge badge-green' }
    }
    return { label: 'Degraded', cls: 'badge badge-red' }
  }
  if (svc.active || (svc.runtime_mode && svc.runtime_mode !== 'off')) {
    return { label: 'Active (not in config)', cls: 'badge badge-warn' }
  }
  return { label: 'Off', cls: 'badge badge-grey' }
}

function vpnOnlyShowBlockTunnelRecovery(svc: VPNOnlyServiceItem): boolean {
  return !!vpnOnly.value?.runtime_known && svc.mode === 'block' && svc.runtime_mode === 'tunnel'
}

function vpnOnlyConfirmedTunnel(svc: VPNOnlyServiceItem): string {
  const t = svc.confirmed_tunnel ?? ''
  return isValidTunnelTarget(t) ? t : ''
}

function vpnOnlyShowReapply(svc: VPNOnlyServiceItem): boolean {
  const data = vpnOnly.value
  if (!data || !data.runtime_known) return false
  if (vpnOnlyShowBlockTunnelRecovery(svc)) return false
  if (svc.mode === 'tunnel') {
    if (!isValidTunnelTarget(svc.tunnel)) return false
    return !svc.active || svc.route_state === 'degraded' || svc.route_state === ''
  }
  if (svc.mode === 'block') {
    return !svc.active || svc.route_state === 'degraded'
  }
  return false
}

function vpnOnlyShowDisable(svc: VPNOnlyServiceItem): boolean {
  const data = vpnOnly.value
  if (!data || !data.runtime_known) return false
  return svc.mode === 'off' && (svc.active || (!!svc.runtime_mode && svc.runtime_mode !== 'off'))
}

function isTunnelDown(tunnel: string): boolean {
  return eligiblePlatformTunnels.value.some((t) => t.id === tunnel && !t.connected)
}

function isTunnelUnlisted(tunnel: string): boolean {
  return (
    platformLoaded.value &&
    !platformError.value &&
    !eligiblePlatformTunnels.value.some((t) => t.id === tunnel)
  )
}

function confirmDownTunnel(svc: VPNOnlyServiceItem, tunnel: string): boolean {
  return confirm(
    `${tunnel} is down: until it comes up, traffic to ${svc.name} will be blocked (fail-closed, never via WAN or other VPNs). Force via ${tunnel} anyway?`,
  )
}

function confirmUnlistedTunnel(svc: VPNOnlyServiceItem, tunnel: string): boolean {
  return confirm(
    `${tunnel} is not on the router's tunnel list: until it is available, traffic to ${svc.name} will be blocked (fail-closed, never via WAN or other VPNs). Force via ${tunnel} anyway?`,
  )
}

async function loadPlatform() {
  if (unmounted) return
  const request = ++platformRequest
  platformLoading.value = true
  try {
    const resp = await api.getPlatform()
    if (unmounted || request !== platformRequest) return
    platformTunnels.value = resp.data.tunnels ?? []
    platformError.value = ''
    platformLoaded.value = true
  } catch (e: any) {
    if (unmounted || request !== platformRequest) return
    platformTunnels.value = []
    platformError.value = e.response?.data?.error || e.message
    platformLoaded.value = false
  } finally {
    if (!unmounted && request === platformRequest) {
      platformLoading.value = false
    }
  }
}

async function loadVPNOnly(clearError = true) {
  if (unmounted) return
  const request = ++vpnOnlyRequest
  vpnOnlyLoading.value = true
  if (clearError) {
    vpnOnlyError.value = ''
  }
  try {
    const resp = await api.getVPNOnly()
    if (unmounted || request !== vpnOnlyRequest) return
    vpnOnly.value = resp.data
  } catch (e: any) {
    if (unmounted || request !== vpnOnlyRequest) return
    if (clearError || !vpnOnlyError.value) {
      vpnOnlyError.value = e.response?.data?.error || e.message
    }
  } finally {
    if (!unmounted && request === vpnOnlyRequest) {
      vpnOnlyLoading.value = false
    }
  }
}

async function refreshVPNOnly() {
  await Promise.all([loadVPNOnly(), loadPlatform()])
}

async function applyVPNOnlyPolicy(
  id: string,
  mode: VPNOnlyMode,
  tunnel: string | undefined,
  action: 'policy' | 'reapply' | 'disable' | 'restore' | 'switch-block',
  select?: HTMLSelectElement,
  previousValue?: string,
) {
  if (unmounted || vpnOnlyBusy.value) {
    if (select && previousValue !== undefined) {
      select.value = previousValue
    }
    return
  }
  // Fence any in-flight GET /api/vpn-only started before this mutation and
  // clear its loading flag immediately: its finally block skips clearing
  // vpnOnlyLoading once fenced, so a failed POST without saved: true would
  // otherwise leave Refresh permanently stuck on "...".
  vpnOnlyRequest++
  vpnOnlyLoading.value = false
  vpnOnlyBusy.value = `${id}:${action}`
  if (action === 'policy') {
    pendingPolicy.value = { id, value: encodePolicyValue(mode, tunnel) }
  }
  vpnOnlyError.value = ''
  try {
    if (action === 'restore') {
      await api.restoreVPNOnly(id, tunnel)
    } else {
      await api.setVPNOnly(id, mode, tunnel)
    }
    if (unmounted) return
    if (mode !== 'off') {
      showReconnectHint.value = true
    }
    await loadVPNOnly()
    if (unmounted) return
    if (mode === 'off' && !vpnOnlyAnyActiveOrConfigured.value) {
      showReconnectHint.value = false
    }
    if (showConfig.value) {
      await loadConfig()
    }
  } catch (e: any) {
    if (unmounted) return
    vpnOnlyError.value = e.response?.data?.error || e.message
    if (e.response?.data?.saved || action === 'restore') {
      await loadVPNOnly(false)
      if (unmounted) return
      if (select) {
        const latest = vpnOnlyServices.value.find((s) => s.id === id)
        select.value = latest ? currentPolicyValue(latest) : (previousValue ?? 'off')
      }
      if (showConfig.value) {
        await loadConfig()
      }
    } else {
      pendingPolicy.value = null
      if (select && previousValue !== undefined) {
        select.value = previousValue
      }
    }
  } finally {
    if (!unmounted) {
      pendingPolicy.value = null
      vpnOnlyBusy.value = ''
    }
  }
}

async function onPolicyChange(svc: VPNOnlyServiceItem, event: Event) {
  const select = event.target as HTMLSelectElement
  const nextValue = select.value
  const prevValue = currentPolicyValue(svc)
  if (unmounted || vpnOnlyBusy.value) {
    select.value = prevValue
    return
  }
  if (nextValue === prevValue) return

  const { mode, tunnel } = decodePolicyValue(nextValue)
  if (mode === 'tunnel') {
    if (!tunnel || !isValidTunnelTarget(tunnel)) {
      select.value = prevValue
      return
    }
    if (platformLoading.value || (!platformLoaded.value && !platformError.value)) {
      select.value = prevValue
      return
    }
    if (isTunnelDown(tunnel) && !confirmDownTunnel(svc, tunnel)) {
      select.value = prevValue
      return
    }
    if (isTunnelUnlisted(tunnel) && !confirmUnlistedTunnel(svc, tunnel)) {
      select.value = prevValue
      return
    }
  }

  await applyVPNOnlyPolicy(svc.id, mode, tunnel, 'policy', select, prevValue)
}

async function reapplyVPNOnlyService(svc: VPNOnlyServiceItem) {
  if (unmounted || vpnOnlyBusy.value) return
  vpnOnlyRequest++
  vpnOnlyLoading.value = false
  vpnOnlyBusy.value = `${svc.id}:reapply`
  vpnOnlyError.value = ''
  try {
    await api.reapplyVPNOnly()
    if (unmounted) return
    showReconnectHint.value = true
    await loadVPNOnly()
    if (unmounted) return
    if (showConfig.value) {
      await loadConfig()
    }
  } catch (e: any) {
    if (unmounted) return
    vpnOnlyError.value = e.response?.data?.error || e.message
    await loadVPNOnly(false)
  } finally {
    if (!unmounted) {
      vpnOnlyBusy.value = ''
    }
  }
}

async function restoreVPNOnlyTunnel(svc: VPNOnlyServiceItem) {
  const target = vpnOnlyConfirmedTunnel(svc)
  if (!target) return
  await applyVPNOnlyPolicy(svc.id, 'tunnel', target, 'restore')
}

async function switchVPNOnlyToBlock(svc: VPNOnlyServiceItem) {
  await applyVPNOnlyPolicy(svc.id, 'block', undefined, 'switch-block')
}

async function disableVPNOnlyService(svc: VPNOnlyServiceItem) {
  await applyVPNOnlyPolicy(svc.id, 'off', undefined, 'disable')
}

// checking is part of the guard: during a forced check updateInfo still holds
// the previous answer, so the button would offer to install a version the
// server is at that moment re-checking.
const canUpdate = computed(() => !!updateInfo.value?.update_available && !updating.value && !checking.value)

async function loadVersion() {
  error.value = ''
  try {
    const resp = await api.getVersion()
    versionInfo.value = resp.data
  } catch (e: any) {
    error.value = e.response?.data?.error || e.message
  }
}

async function loadUpdate(force = false) {
  error.value = ''
  // Only a check the user asked for clears the message: updateMessage is module
  // state now, and the other two callers are a remount - which must show the
  // message it left behind - and doUpdate, which overwrites it a line later.
  if (force) {
    updateMessage.value = ''
  }
  checking.value = true
  try {
    const resp = await api.checkUpdate(force)
    updateInfo.value = resp.data
  } catch (e: any) {
    error.value = e.response?.data?.error || e.message
  } finally {
    checking.value = false
  }
}

async function loadConfig() {
  error.value = ''
  loading.value = true
  try {
    const resp = await api.getConfig()
    config.value = JSON.stringify(resp.data, null, 2)
  } catch (e: any) {
    error.value = e.response?.data?.error || e.message
  } finally {
    loading.value = false
  }
}

async function toggleConfig() {
  showConfig.value = !showConfig.value
  if (showConfig.value && !config.value) {
    await loadConfig()
  }
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

const pollIntervalMs = 3000
const softWaitMs = 5 * 60 * 1000
const hardWaitMs = 20 * 60 * 1000

async function updateStillRunning(): Promise<boolean | 'unknown'> {
  try {
    const st = await api.updateStatus()
    return !!st.data?.in_progress
  } catch {
    return 'unknown'
  }
}

type PollOutcome = 'updated' | 'unchanged' | 'timeout'

// waitForVersion polls /api/version until the new build answers. Five minutes
// is the spec's restart window; past that we keep going while
// /api/update/status says the script is still running (a slow download), up
// to twenty minutes so a hung router cannot pin the tab forever.
async function waitForVersion(target: string, baseline: string): Promise<PollOutcome> {
  const started = Date.now()
  while (Date.now() - started < hardWaitMs) {
    await sleep(pollIntervalMs)
    try {
      const resp = await api.pollVersion()
      const version = resp.data?.version
      if (target && version === target) {
        return 'updated'
      }
      if (target && version) {
        // The old build is answering. If the script is gone with it, the update
        // ended without installing anything - a pre-flight refusal writes
        // notify.json and exits in a second - and sitting out the five-minute
        // restart window would only leave "the server is restarting" on screen
        // long after nothing is restarting.
        const running = await updateStillRunning()
        if (running === false) {
          return 'unchanged'
        }
      }
      if (!target && version) {
        const running = await updateStillRunning()
        if (running === false) {
          // Without a target the version changing is the only evidence of a
          // new build: a failed update looks exactly the same from here, since
          // the script's EXIT trap restarts the old binaries and drops the
          // lock. Reloading on that would present the old build as updated.
          return baseline && version === baseline ? 'unchanged' : 'updated'
        }
      }
    } catch {
      // server is down mid-restart, keep waiting
    }
    if (Date.now() - started < softWaitMs) {
      continue
    }
    const running = await updateStillRunning()
    if (running === true || running === 'unknown') {
      continue
    }
    return 'timeout'
  }
  return 'timeout'
}

// runPolling owns the waiting screen. It survives this component: if the user
// leaves the tab the loop keeps going against the module state, and a remount
// re-renders the same screen instead of starting a second loop.
async function runPolling() {
  if (!claimPolling()) return
  try {
    updateMessage.value = 'Updating, the server is restarting...'
    const outcome = await waitForVersion(updateTarget.value, updateBaseline.value)
    if (outcome === 'updated') {
      // Reload so the browser picks up the new bundle.
      window.location.reload()
      return
    }
    updateMessage.value =
      outcome === 'unchanged'
        ? 'The update finished without installing a new version. Check the logs.'
        : 'The new version did not come up within 20 minutes. Check the logs.'
  } finally {
    updating.value = false
    // Both producers write the target before calling this, so clearing it here
    // - not in doUpdate - keeps a timed-out attempt from leaving a stale
    // version behind for the next attempt or for the onMounted rejoin to poll.
    updateTarget.value = ''
    updateBaseline.value = ''
    releasePolling()
  }
}

async function doUpdate() {
  const target = updateInfo.value?.latest
  if (!target) return
  if (!confirm(`Update VPN Director to ${target}?`)) return

  updating.value = true
  error.value = ''
  updateMessage.value = 'Starting update...'
  try {
    const resp = await api.update()
    if (resp.data.update_available === false) {
      await loadUpdate()
      updateMessage.value = 'Already running the latest version.'
      updating.value = false
      return
    }
    updateTarget.value = resp.data.to || target
  } catch (e: any) {
    updateMessage.value = 'Error: ' + (e.response?.data?.error || e.message)
    updating.value = false
    return
  }
  await runPolling()
}

// resumeFromServer covers the case the module state cannot: a page reload, or a
// second browser, meeting an update it never started. /api/update/status is the
// only way to tell "still updating" from "done".
async function resumeFromServer() {
  try {
    const resp = await api.updateStatus()
    if (!resp.data.in_progress) return
  } catch {
    // The server is unreachable; the normal error paths already say so.
    return
  }
  // The target does not come from the cached check: it can name the version
  // this router already runs while the bot updates to a newer one, and the
  // first /api/version answer would then end the poll and reload onto the old
  // SPA while the script is still going. With no target the loop waits for the
  // version to change instead.
  if (!updateTarget.value && !updateBaseline.value) {
    // No target to wait for, so record what is running now: that is the only
    // thing a later answer can be compared against.
    try {
      const cur = await api.pollVersion()
      updateBaseline.value = cur.data?.version || ''
    } catch {
      // Mid-restart. Without a baseline the loop keeps its old behaviour.
    }
  }
  updating.value = true
  void runPolling()
}

onMounted(async () => {
  if (updating.value) {
    // An update started before the tab was left. Rejoin its screen instead of
    // asking a restarting server for a version and a release list.
    //
    // With no target yet there is nothing to poll for: doUpdate is still
    // awaiting /api/update, the answer that carries the version to wait for.
    // That call outlives this component - an in-flight async call keeps its
    // closure alive - so it starts the real loop itself once the answer lands.
    // Claiming the loop here would poll for '' and lock doUpdate out of it.
    if (updateTarget.value) {
      void runPolling()
    }
    return
  }
  await Promise.all([
    refreshVPNOnly(),
    (async () => {
      await loadVersion()
      await loadUpdate()
      await resumeFromServer()
    })(),
  ])
})

onUnmounted(() => {
  unmounted = true
  vpnOnlyRequest++
  platformRequest++
})
</script>

<template>
  <div class="card">
    <div class="vpnonly-header">
      <div class="card-title vpnonly-title">VPN-Only Services</div>
      <button
        class="btn btn-blue vpnonly-refresh"
        :disabled="vpnOnlyLoading || platformLoading || !!vpnOnlyBusy"
        @click="refreshVPNOnly()"
      >
        {{ vpnOnlyLoading || platformLoading ? '...' : '⟳ Refresh' }}
      </button>
    </div>

    <p v-if="vpnOnlyError" class="error-msg vpnonly-error">{{ vpnOnlyError }}</p>

    <div
      v-if="vpnOnly && vpnOnly.runtime_known && vpnOnly.ipv6_enabled"
      class="vpnonly-banner vpnonly-banner-warn"
      role="alert"
    >
      ⚠ Router IPv6 is enabled and is not blocked by VPN-only rules (IPv4 only).
    </div>

    <div
      v-if="vpnOnly && !vpnOnly.runtime_known"
      class="vpnonly-banner vpnonly-banner-error"
      role="alert"
    >
      ⚠ Live kernel status unavailable{{ vpnOnly.runtime_error ? `: ${vpnOnly.runtime_error}` : '' }}.
    </div>

    <div
      v-if="vpnOnly && vpnOnly.runtime_known && vpnOnly.last_error"
      class="vpnonly-banner vpnonly-banner-error"
      role="alert"
    >
      ⚠ Enforcement error: {{ vpnOnly.last_error }}
    </div>

    <div
      v-if="showReconnectHint"
      class="vpnonly-banner vpnonly-banner-info"
      role="status"
    >
      ℹ Existing connections may persist until apps reconnect.
    </div>

    <div v-if="vpnOnly">
      <div v-for="svc in vpnOnlyServices" :key="svc.id" class="vpnonly-row">
        <div class="vpnonly-row-top">
          <div class="vpnonly-service-heading">
            <span class="vpnonly-service-name">{{ svc.name }}</span>
            <span v-if="svc.asn" class="vpnonly-asn">({{ svc.asn }})</span>
            <span :class="vpnOnlyBadge(svc).cls">{{ vpnOnlyBadge(svc).label }}</span>
          </div>
        </div>

        <p v-if="svc.description" class="vpnonly-meta">{{ svc.description }}</p>

        <div v-if="(svc.cidrs ?? []).length > 0" class="vpnonly-cidrs">
          {{ (svc.cidrs ?? []).join(', ') }}
        </div>

        <div class="vpnonly-policy-row">
          <label class="vpnonly-policy-label" :for="'vpnonly-policy-' + svc.id">Policy:</label>
          <select
            :id="'vpnonly-policy-' + svc.id"
            class="vpnonly-policy-select"
            :aria-label="'Policy for ' + svc.name"
            :value="shownPolicyValue(svc)"
            :disabled="!!vpnOnlyBusy"
            @change="onPolicyChange(svc, $event)"
          >
            <option
              v-for="opt in servicePolicyOptions(svc)"
              :key="opt.value"
              :value="opt.value"
              :disabled="opt.disabled"
            >
              {{ opt.label }}
            </option>
          </select>
          <button
            v-if="vpnOnlyShowReapply(svc)"
            class="btn btn-yellow vpnonly-action-btn"
            :disabled="!!vpnOnlyBusy"
            @click="reapplyVPNOnlyService(svc)"
          >
            {{ vpnOnlyBusy === `${svc.id}:reapply` ? '...' : 'Re-apply' }}
          </button>
          <button
            v-if="vpnOnlyShowBlockTunnelRecovery(svc) && vpnOnlyConfirmedTunnel(svc)"
            class="btn btn-yellow vpnonly-action-btn"
            :disabled="!!vpnOnlyBusy"
            @click="restoreVPNOnlyTunnel(svc)"
          >
            {{ vpnOnlyBusy === `${svc.id}:restore` ? '...' : `Restore via ${vpnOnlyConfirmedTunnel(svc)}` }}
          </button>
          <button
            v-if="vpnOnlyShowBlockTunnelRecovery(svc)"
            class="btn vpnonly-action-btn"
            :disabled="!!vpnOnlyBusy"
            @click="switchVPNOnlyToBlock(svc)"
          >
            {{ vpnOnlyBusy === `${svc.id}:switch-block` ? '...' : 'Switch to block' }}
          </button>
          <button
            v-if="vpnOnlyShowDisable(svc)"
            class="btn btn-red vpnonly-action-btn"
            :disabled="!!vpnOnlyBusy"
            @click="disableVPNOnlyService(svc)"
          >
            {{ vpnOnlyBusy === `${svc.id}:disable` ? '...' : 'Disable' }}
          </button>
        </div>

        <p v-if="!vpnOnly.runtime_known" class="vpnonly-meta">
          Configured in vpn-director.json: {{ configuredPolicyLabel(svc) }}
        </p>

        <p v-if="vpnOnly.runtime_known && vpnOnlyShowDisable(svc)" class="vpnonly-note-warn">
          Active in kernel, but absent from config — click Disable to disarm.
        </p>

        <p
          v-if="vpnOnly.runtime_known && svc.mode === 'tunnel' && !isValidTunnelTarget(svc.tunnel)"
          class="vpnonly-note-err"
        >
          Invalid tunnel in config — select a valid policy above.
        </p>

        <p v-if="vpnOnly.runtime_known && svc.route_error" class="vpnonly-note-err">
          {{ svc.route_error }}
        </p>
      </div>

      <p v-if="vpnOnlyServices.length === 0" class="vpnonly-meta">
        No VPN-only services in catalog.
      </p>

      <p v-if="platformError" class="vpnonly-note-warn">
        Tunnel list unavailable ({{ platformError }}); only Off, Block direct WAN, and configured tunnels are offered.
      </p>

      <p
        v-else-if="platformLoaded && eligiblePlatformTunnels.length === 0"
        class="vpnonly-meta"
      >
        No VPN tunnels available for forced routing. On Asuswrt-Merlin, set OpenVPN "Redirect Internet traffic through tunnel" to "VPN Director (policy rules)", or configure WireGuard / tunnel_director.interfaces.
      </p>

      <p class="vpnonly-meta">
        Forced-tunnel rules use ip rule priority pref_base - 2 / -1 (default 16382/16383); firmware policies ahead of it (Merlin non-policy OpenVPN / native VPN Director UI rules, Keenetic NDM policies) take precedence and fail closed.
      </p>

      <div v-if="vpnOnly.runtime_known" class="vpnonly-layers">
        Filter:
        <strong
          :class="
            vpnOnlyFilterState === 'ok'
              ? 'vpnonly-ok'
              : vpnOnlyFilterState === 'error'
                ? 'vpnonly-err'
                : ''
          "
        >{{ vpnOnlyFilterState }}</strong>
        · Main routes: {{ vpnOnly.layer2_routes }} · IPv4 only
      </div>
      <div v-else class="vpnonly-layers">
        IPv4 only
      </div>
    </div>
    <p v-else-if="vpnOnlyLoading" style="color: #999; font-size: 0.875rem;">Loading...</p>
  </div>

  <div class="card">
    <div class="card-title">Version</div>
    <p v-if="error" class="error-msg">{{ error }}</p>
    <div v-if="versionInfo">
      <div class="kv">
        <span class="kv-label">Version</span>
        <span>{{ versionInfo.version }}</span>
      </div>
      <div class="kv">
        <span class="kv-label">Commit</span>
        <span style="font-family: monospace; font-size: 0.85rem;">{{ versionInfo.commit }}</span>
      </div>
      <div class="kv" v-if="updateInfo && !updateInfo.dev">
        <span class="kv-label">Latest</span>
        <span>{{ updateInfo.latest || '—' }}</span>
      </div>
      <div class="kv" v-if="updateInfo?.dev">
        <span class="kv-label">Latest</span>
        <span>dev build, updates disabled</span>
      </div>
    </div>
    <p v-else style="color: #999; font-size: 0.875rem;">Loading...</p>

    <div class="actions">
      <button class="btn" :disabled="checking || updating" @click="loadUpdate(true)">
        {{ checking ? '...' : '⟳ Check for updates' }}
      </button>
      <button class="btn btn-primary" :disabled="!canUpdate" @click="doUpdate">
        {{ updating ? 'Updating...' : (updateInfo?.latest ? `⬆ Update to ${updateInfo.latest}` : '⬆ Update') }}
      </button>
      <button
        v-if="updateInfo?.changelog"
        class="btn btn-blue"
        @click="showChangelog = !showChangelog"
      >
        {{ showChangelog ? 'Hide changelog' : 'Changelog' }}
      </button>
    </div>
    <p v-if="updateMessage" style="font-size: 0.875rem;">{{ updateMessage }}</p>
    <pre
      v-if="showChangelog && updateInfo?.changelog"
      style="font-size: 12px; white-space: pre-wrap; line-height: 1.5; max-height: 300px; overflow-y: auto; background: #1a1a2e; padding: 0.75rem; border-radius: 4px; border: 1px solid #333;"
    >{{ updateInfo.changelog }}</pre>
  </div>

  <div class="card">
    <div class="card-title">Configuration</div>
    <div class="actions">
      <button class="btn" @click="toggleConfig">
        {{ showConfig ? 'Hide Config' : 'Show Config' }}
      </button>
      <button v-if="showConfig" class="btn btn-blue" :disabled="loading" @click="loadConfig">
        {{ loading ? '...' : '⟳ Reload' }}
      </button>
    </div>
    <pre
      v-if="showConfig"
      style="font-size: 11px; white-space: pre-wrap; line-height: 1.5; max-height: 500px; overflow-y: auto; background: #1a1a2e; padding: 0.75rem; border-radius: 4px; border: 1px solid #333;"
    >{{ config || 'Loading...' }}</pre>
  </div>
</template>

<style scoped>
.vpnonly-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.75rem;
  margin-bottom: 0.75rem;
  padding-bottom: 0.5rem;
  border-bottom: 1px solid #333;
}

.vpnonly-title {
  margin-bottom: 0;
  padding-bottom: 0;
  border-bottom: none;
}

.vpnonly-refresh {
  padding: 0.35rem 0.75rem;
  font-size: 0.8rem;
}

.vpnonly-error {
  margin-top: 0;
  margin-bottom: 0.75rem;
}

.vpnonly-banner {
  padding: 0.6rem 0.75rem;
  border-radius: 4px;
  font-size: 0.85rem;
  line-height: 1.45;
  margin-bottom: 0.75rem;
}

.vpnonly-banner-warn {
  background: rgba(240, 160, 32, 0.14);
  border: 1px solid #f0a020;
  color: #fc0;
}

.vpnonly-banner-error {
  background: rgba(255, 107, 107, 0.12);
  border: 1px solid #ff6b6b;
  color: #ff6b6b;
}

.vpnonly-banner-info {
  background: rgba(116, 192, 252, 0.12);
  border: 1px solid #74c0fc;
  color: #74c0fc;
}

.vpnonly-row {
  padding: 0.65rem 0;
  border-bottom: 1px solid #2a2a3a;
}

.vpnonly-row:first-child {
  padding-top: 0;
}

.vpnonly-row-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 0.5rem;
}

.vpnonly-service-heading {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.5rem;
}

.vpnonly-service-name {
  font-size: 0.95rem;
  font-weight: 600;
}

.vpnonly-asn {
  color: #999;
  font-size: 0.85rem;
  font-family: monospace;
}

.vpnonly-policy-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.5rem;
  margin-top: 0.55rem;
}

.vpnonly-policy-label {
  color: #999;
  font-size: 0.85rem;
}

.vpnonly-policy-select {
  width: auto;
  min-width: 240px;
  max-width: 100%;
  flex: 1 1 240px;
}

.vpnonly-action-btn {
  padding: 0.4rem 0.85rem;
  font-size: 0.85rem;
}

.vpnonly-meta {
  color: #999;
  font-size: 0.825rem;
  margin-top: 0.35rem;
  line-height: 1.4;
}

.vpnonly-note-warn {
  color: #f0a020;
  font-size: 0.825rem;
  margin-top: 0.35rem;
}

.vpnonly-note-err {
  color: #ff6b6b;
  font-size: 0.825rem;
  margin-top: 0.35rem;
}

.vpnonly-cidrs {
  font-family: monospace;
  font-size: 0.8rem;
  color: #ccc;
  background: #1a1a2e;
  border: 1px solid #333;
  border-radius: 4px;
  padding: 0.4rem 0.6rem;
  margin-top: 0.45rem;
  overflow-wrap: anywhere;
  max-height: 5.5rem;
  overflow-y: auto;
}

.vpnonly-layers {
  color: #999;
  font-size: 0.825rem;
  margin-top: 0.65rem;
}

.vpnonly-ok {
  color: #51cf66;
}

.vpnonly-err {
  color: #ff6b6b;
}

.badge-warn {
  background: #5c4d00;
  color: #fc0;
}
</style>
