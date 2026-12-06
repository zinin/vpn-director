/** A server as GET /api/servers shows it: no credentials. protocol is its
 *  label, e.g. "vless·reality", "trojan·tls", "ss", "hysteria2". fingerprint
 *  matches it with its row of GET /api/monitor. */
export interface Server {
  name: string
  address: string
  port: number
  ips: string[]
  protocol: string
  fingerprint: string
}

/** What the server monitor (vpn-director-watchd) knows of a server. */
export type HealthStatus = 'alive' | 'dead' | 'unknown' | 'rejected'

/** One server's status in GET /api/monitor; index and fingerprint match it
 *  with its row of GET /api/servers. Times are RFC 3339; Go writes a zero time
 *  as 0001-01-01T00:00:00Z. */
export interface ServerHealth {
  index: number
  fingerprint: string
  status: HealthStatus
  latency_ms: number
  checked_at: string
  since: string
  next_at: string
  error?: string
}

export interface MonitorSubscription {
  id: string
  alive: number
  total: number
  servers: ServerHealth[] | null
}

export type MonitorState =
  | 'ok'
  | 'stopped'
  | 'disabled'
  | 'no_xray'
  | 'wan_down'
  | 'prober_error'
  | 'not_running'

export interface MonitorResponse {
  state: MonitorState
  message?: string
  interval_seconds: number
  lag_seconds: number
  subscriptions: MonitorSubscription[] | null
}

/** The subscription automation's availability, independent of the monitor. */
export type WatchState =
  | 'starting'
  | 'active'
  | 'stopped'
  | 'incompatible'
  | 'error'
  | 'not_running'

/** GET /api/watch: cached automation, recovery intent and notification health. */
export interface WatchResponse {
  state: WatchState
  updated_at: string
  message?: string
  action?: string
  committed_failover: boolean
  pending_restore: boolean
  notifications: {
    pending: number
    storage_error?: string
  }
}

export interface ClientInfo {
  ip: string
  route: string
  paused: boolean
  self_control: boolean
}

export interface StatusResponse {
  output: string
}

export interface VersionResponse {
  version: string
  commit: string
}

export interface UpdateCheckResponse {
  current?: string
  latest?: string
  update_available: boolean
  changelog?: string
  checked_at?: string
  dev?: boolean
}

export interface UpdateStartResponse {
  ok: boolean
  from?: string
  to?: string
  update_available?: boolean
}

/** Every mutation answers {"ok": true}. */
export interface OkResponse {
  ok: boolean
}

export interface IPResponse {
  ip: string
}

/** The server the running Xray config was generated from. Null until something
 *  selects one: config.json holds only the outbound, and a subscription puts
 *  many names behind one address:port, so it cannot be read back into a name. */
export interface ActiveServer {
  name: string
  address: string
  port: number
  /** The id of the server's subscription. A record from before subscriptions
   *  has none and matches no server. */
  subscription?: string
}

/** One subscription's servers, as GET /api/servers groups them. */
export interface SubscriptionServers {
  id: string
  name: string
  servers: Server[] | null
}

/** Go marshals a nil slice as null: the `?? []` guards at the call sites are
 *  load-bearing, and the nullable types keep them that way. */
export interface ServersResponse {
  subscriptions: SubscriptionServers[] | null
  active: ActiveServer | null
}

/** A subscription as GET /api/subscriptions shows it: the host stands in for
 *  the link, whose path carries the token. A static list has no link. */
export interface Subscription {
  id: string
  name: string
  host: string
  static: boolean
  servers: number
  added: string
  refreshed: string
  error?: string
}

export interface SubscriptionsResponse {
  subscriptions: Subscription[] | null
}

/** One add or refresh. summary is the line to show, e.g.
 *  "Alpha: Imported 32 of 40 servers: 7 composite, 1 DNS error". */
export interface SubscriptionResult {
  ok?: boolean
  id: string
  name: string
  existed: boolean
  summary: string
  error?: string
  count?: number
  total?: number
  skipped?: Record<'unsupported' | 'composite' | 'invalid' | 'placeholder', number>
  dns_errors?: number
}

export interface RefreshResponse {
  results: SubscriptionResult[] | null
}

export interface DeleteSubscriptionResponse {
  ok: boolean
  /** The running server came from the deleted subscription. */
  active_removed: boolean
}

export interface ClientsResponse {
  clients: ClientInfo[] | null
}

export interface ExcludeSetsResponse {
  sets: string[] | null
}

export interface ExcludeIPsResponse {
  ips: string[] | null
}

/** GET /api/logs?source=... — one file. */
export interface LogResponse {
  output: string
  source: string
}

/** GET /api/logs — source name to contents, for every configured source. */
export type AllLogsResponse = Record<string, string>

export interface UpdateStatusResponse {
  in_progress: boolean
}

/** GET /api/config returns the whole vpn-director.json with jwt_secret blanked;
 *  the Settings tab only ever re-serialises it. */
export type ConfigResponse = Record<string, unknown>

/** One tunnel as `vpn-director.sh platform` lists it: a firmware VPN client, or
 *  an interface of `tunnel_director.interfaces` (`type` "interface"); `id` is
 *  what a client's route names. */
export interface PlatformTunnel {
  id: string
  iface: string
  type: string
  connected: boolean
  description: string
}

/** GET /api/platform — the router's platform facts. Go marshals nil slices as
 *  null, hence the nullable arrays. */
export interface PlatformInfo {
  platform: string
  arch: string
  password_file: string
  lan_ifaces: string[] | null
  wan_if: string
  tunnels: PlatformTunnel[] | null
}

export type VPNOnlyMode = 'off' | 'block' | 'tunnel'

export type VPNOnlyRouteState = '' | 'active' | 'stopped' | 'tunnel_down' | 'degraded'

/** One cataloged service entry returned by GET /api/vpn-only. */
export interface VPNOnlyServiceItem {
  id: string
  name: string
  description: string
  asn: string
  cidrs: string[] | null
  configured: boolean
  active: boolean
  mode: VPNOnlyMode
  tunnel: string
  runtime_mode: '' | VPNOnlyMode
  runtime_tunnel: string
  confirmed_tunnel?: string
  route_state: VPNOnlyRouteState
  route_iface: string
  route_error: string
}

/** GET /api/vpn-only — configured VPN-only services and live kernel enforcement state. */
export interface VPNOnlyResponse {
  runtime_known: boolean
  runtime_error: string
  stopped: boolean
  ipv6_enabled: boolean
  layer1_ok: boolean
  layer2_active: boolean
  layer2_routes: number
  last_error: string
  configured_tunnels?: string[]
  services: VPNOnlyServiceItem[] | null
}
