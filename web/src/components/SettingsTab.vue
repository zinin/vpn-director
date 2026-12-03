<script setup lang="ts">
import { ref, computed, onMounted, onUnmounted } from 'vue'
import api from '../api'
import type {
  VersionResponse,
  UpdateCheckResponse,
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
let unmounted = false
let vpnOnlyRequest = 0

const vpnOnlyServices = computed(() => vpnOnly.value?.services ?? [])
const vpnOnlyAnyActiveOrConfigured = computed(() =>
  vpnOnlyServices.value.some((s) => s.configured || s.active),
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

function vpnOnlyBadge(svc: VPNOnlyServiceItem): { label: string; cls: string } {
  const data = vpnOnly.value
  if (!data || !data.runtime_known) {
    return { label: 'Status unknown', cls: 'badge badge-warn' }
  }
  if (svc.active) {
    return { label: 'Active', cls: 'badge badge-green' }
  }
  if (svc.configured) {
    return { label: 'Degraded', cls: 'badge badge-red' }
  }
  return { label: 'Off', cls: 'badge badge-grey' }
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

async function setVPNOnlyService(id: string, enabled: boolean) {
  if (unmounted || vpnOnlyBusy.value) return
  // Fence any in-flight GET /api/vpn-only started before this mutation and
  // clear its loading flag immediately: its finally block skips clearing
  // vpnOnlyLoading once fenced, so a failed POST without saved: true would
  // otherwise leave Refresh permanently stuck on "...".
  vpnOnlyRequest++
  vpnOnlyLoading.value = false
  vpnOnlyBusy.value = `${id}:${enabled ? 'on' : 'off'}`
  vpnOnlyError.value = ''
  try {
    await api.setVPNOnly(id, enabled)
    if (unmounted) return
    if (enabled) {
      showReconnectHint.value = true
    }
    await loadVPNOnly()
    if (unmounted) return
    if (!enabled && !vpnOnlyAnyActiveOrConfigured.value) {
      showReconnectHint.value = false
    }
    if (showConfig.value) {
      await loadConfig()
    }
  } catch (e: any) {
    if (unmounted) return
    vpnOnlyError.value = e.response?.data?.error || e.message
    if (e.response?.data?.saved) {
      await loadVPNOnly(false)
      if (unmounted) return
      if (showConfig.value) {
        await loadConfig()
      }
    }
  } finally {
    if (!unmounted) {
      vpnOnlyBusy.value = ''
    }
  }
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
    loadVPNOnly(),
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
})
</script>

<template>
  <div class="card">
    <div class="vpnonly-header">
      <div class="card-title vpnonly-title">VPN-Only Services (Block Direct WAN)</div>
      <button
        class="btn btn-blue vpnonly-refresh"
        :disabled="vpnOnlyLoading || !!vpnOnlyBusy"
        @click="loadVPNOnly()"
      >
        {{ vpnOnlyLoading ? '...' : '⟳ Refresh' }}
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
      ℹ Existing direct connections may persist until apps reconnect.
    </div>

    <div v-if="vpnOnly">
      <div v-for="svc in vpnOnlyServices" :key="svc.id" class="vpnonly-row">
        <div class="vpnonly-row-top">
          <div class="vpnonly-service-heading">
            <span class="vpnonly-service-name">{{ svc.name }}</span>
            <span v-if="svc.asn" class="vpnonly-asn">({{ svc.asn }})</span>
            <span :class="vpnOnlyBadge(svc).cls">{{ vpnOnlyBadge(svc).label }}</span>
          </div>
          <div class="vpnonly-row-actions">
            <button
              v-if="vpnOnly.runtime_known && svc.configured && !svc.active"
              class="btn btn-yellow"
              :disabled="!!vpnOnlyBusy"
              @click="setVPNOnlyService(svc.id, true)"
            >
              {{ vpnOnlyBusy === `${svc.id}:on` ? '...' : 'Re-apply' }}
            </button>
            <button
              :class="svc.configured || svc.active ? 'btn btn-red' : 'btn btn-green'"
              :disabled="!!vpnOnlyBusy"
              @click="setVPNOnlyService(svc.id, !(svc.configured || svc.active))"
            >
              {{
                vpnOnlyBusy === `${svc.id}:${svc.configured || svc.active ? 'off' : 'on'}`
                  ? '...'
                  : svc.configured || svc.active
                    ? 'Disable'
                    : 'Enable'
              }}
            </button>
          </div>
        </div>

        <p v-if="svc.description" class="vpnonly-meta">{{ svc.description }}</p>

        <p v-if="!vpnOnly.runtime_known" class="vpnonly-meta">
          Configured in vpn-director.json: {{ svc.configured ? 'yes' : 'no' }}
        </p>

        <p v-if="vpnOnly.runtime_known && svc.active && !svc.configured" class="vpnonly-note-warn">
          Active in kernel, but absent from config — click Disable to disarm.
        </p>

        <div v-if="(svc.cidrs ?? []).length > 0" class="vpnonly-cidrs">
          {{ (svc.cidrs ?? []).join(', ') }}
        </div>
      </div>

      <p v-if="vpnOnlyServices.length === 0" class="vpnonly-meta">
        No VPN-only services in catalog.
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

.vpnonly-row-actions {
  display: flex;
  gap: 0.5rem;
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
