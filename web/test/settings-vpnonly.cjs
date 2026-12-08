const fs = require('node:fs')
const path = require('node:path')
const vm = require('node:vm')
const assert = require('node:assert/strict')
const ts = require('typescript')
const { compileTemplate } = require('vue/compiler-sfc')
const vueRuntime = require('vue')

const sourceRoot = path.join(__dirname, '..', 'src')
const compilerOptions = { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 }
const clone = value => JSON.parse(JSON.stringify(value))

const baseService = {
  id: 'anthropic',
  name: 'Anthropic',
  description: 'Official Anthropic IPv4 subnets (AS399358 / ARIN AP-2440)',
  asn: 'AS399358',
  cidrs: ['153.61.0.0/16', '160.79.104.0/21', '216.73.216.0/22'],
  configured: false,
  active: false,
  mode: 'off',
  tunnel: '',
  runtime_mode: 'off',
  runtime_tunnel: '',
  confirmed_tunnel: '',
  route_state: '',
  route_iface: '',
  route_error: '',
}

const defaultPlatform = {
  platform: 'merlin',
  arch: 'arm64',
  password_file: '/etc/shadow',
  lan_ifaces: ['br0'],
  wan_if: 'eth0',
  tunnels: [
    { id: 'ovpnc1', iface: 'tun11', type: 'openvpn', connected: true, description: 'Netherlands' },
    { id: 'ovpnc2', iface: 'tun12', type: 'openvpn', connected: false, description: 'Germany' },
    { id: 'wgc1', iface: 'wgc1', type: 'wireguard', connected: true, description: 'WireGuard' },
    { id: 'awg1', iface: 'awg1', type: 'interface', connected: true, description: '' },
    { id: 'main', iface: '', type: 'main', connected: true, description: 'Direct WAN' },
    { id: 'xray', iface: '', type: 'xray', connected: true, description: 'Xray' },
  ],
}

const anthropicOff = {
  runtime_known: true,
  runtime_error: '',
  stopped: false,
  ipv6_enabled: false,
  layer1_ok: false,
  layer2_active: false,
  layer2_routes: 0,
  last_error: '',
  services: [{ ...baseService }],
}

const anthropicBlockActive = {
  runtime_known: true,
  runtime_error: '',
  stopped: false,
  ipv6_enabled: true,
  layer1_ok: true,
  layer2_active: true,
  layer2_routes: 3,
  last_error: '',
  services: [
    {
      ...baseService,
      configured: true,
      active: true,
      mode: 'block',
      runtime_mode: 'block',
    },
  ],
}

const anthropicTunnelActive = {
  runtime_known: true,
  runtime_error: '',
  stopped: false,
  ipv6_enabled: true,
  layer1_ok: true,
  layer2_active: true,
  layer2_routes: 3,
  last_error: '',
  services: [
    {
      ...baseService,
      configured: true,
      active: true,
      mode: 'tunnel',
      tunnel: 'ovpnc1',
      runtime_mode: 'tunnel',
      runtime_tunnel: 'ovpnc1',
      route_state: 'active',
      route_iface: 'tun11',
    },
  ],
}

const anthropicTunnelStopped = {
  runtime_known: true,
  runtime_error: '',
  stopped: true,
  ipv6_enabled: false,
  layer1_ok: true,
  layer2_active: true,
  layer2_routes: 3,
  last_error: '',
  services: [
    {
      ...baseService,
      configured: true,
      active: true,
      mode: 'tunnel',
      tunnel: 'ovpnc1',
      runtime_mode: 'tunnel',
      runtime_tunnel: 'ovpnc1',
      route_state: 'stopped',
      route_iface: 'tun11',
    },
  ],
}

const anthropicTunnelDown = {
  runtime_known: true,
  runtime_error: '',
  stopped: false,
  ipv6_enabled: false,
  layer1_ok: true,
  layer2_active: true,
  layer2_routes: 3,
  last_error: '',
  services: [
    {
      ...baseService,
      configured: true,
      active: true,
      mode: 'tunnel',
      tunnel: 'ovpnc2',
      runtime_mode: 'tunnel',
      runtime_tunnel: 'ovpnc2',
      route_state: 'tunnel_down',
      route_iface: 'tun12',
      route_error: 'no default route in table 2001',
    },
  ],
}

const anthropicDegradedBlock = {
  runtime_known: true,
  runtime_error: '',
  stopped: false,
  ipv6_enabled: false,
  layer1_ok: false,
  layer2_active: false,
  layer2_routes: 0,
  last_error: 'ipset create failed',
  services: [
    {
      ...baseService,
      configured: true,
      active: false,
      mode: 'block',
      runtime_mode: 'off',
    },
  ],
}

const anthropicDegradedMismatch = {
  runtime_known: true,
  runtime_error: '',
  stopped: false,
  ipv6_enabled: false,
  layer1_ok: true,
  layer2_active: true,
  layer2_routes: 3,
  last_error: '',
  services: [
    {
      ...baseService,
      configured: true,
      active: true,
      mode: 'tunnel',
      tunnel: 'ovpnc2',
      runtime_mode: 'tunnel',
      runtime_tunnel: 'ovpnc1',
      confirmed_tunnel: 'ovpnc1',
      route_state: 'degraded',
      route_iface: 'tun11',
      route_error: 'config specifies tunnel "ovpnc2", but kernel enforces "ovpnc1"',
    },
  ],
}

const anthropicDegradedBlockMismatch = {
  runtime_known: true,
  runtime_error: '',
  stopped: false,
  ipv6_enabled: false,
  layer1_ok: true,
  layer2_active: true,
  layer2_routes: 3,
  last_error: '',
  services: [
    {
      ...baseService,
      configured: true,
      active: true,
      mode: 'block',
      tunnel: '',
      runtime_mode: 'tunnel',
      runtime_tunnel: 'ovpnc1',
      confirmed_tunnel: 'ovpnc1',
      route_state: 'degraded',
      route_iface: 'tun11',
      route_error: 'config specifies block-only, but kernel still enforces tunnel "ovpnc1"',
    },
  ],
}

const anthropicActiveNotInConfig = {
  runtime_known: true,
  runtime_error: '',
  stopped: false,
  ipv6_enabled: false,
  layer1_ok: true,
  layer2_active: true,
  layer2_routes: 3,
  last_error: '',
  services: [
    {
      ...baseService,
      configured: false,
      active: true,
      mode: 'off',
      tunnel: '',
      runtime_mode: 'block',
      runtime_tunnel: '',
    },
  ],
}

const anthropicUnknown = {
  runtime_known: false,
  runtime_error: '[ERROR] iptables failed',
  stopped: false,
  ipv6_enabled: false,
  layer1_ok: false,
  layer2_active: false,
  layer2_routes: 0,
  last_error: '',
  services: [
    {
      ...baseService,
      configured: true,
      active: false,
      mode: 'tunnel',
      tunnel: 'ovpnc1',
      runtime_mode: '',
      runtime_tunnel: '',
    },
  ],
}

function deferred() {
  let resolve, reject
  const promise = new Promise((yes, no) => { resolve = yes; reject = no })
  return { promise, resolve, reject }
}

async function flush() {
  await new Promise(resolve => setImmediate(resolve))
}

function makeHTTP() {
  const requests = [], held = new Set(), failures = new Map()
  const data = new Map([
    ['/api/version', { version: '1.0.0-test', commit: 'abc1234' }],
    ['/api/update/check', { update_available: false, dev: true }],
    ['/api/update/status', { in_progress: false }],
    ['/api/config', { vpn_only: { services: [], routes: {} } }],
    ['/api/vpn-only', anthropicOff],
    ['/api/platform', defaultPlatform],
  ])
  function request(method, url, body, options) {
    const d = deferred()
    const r = { method, url, body: body === undefined ? undefined : clone(body), options, ...d, settled: false }
    requests.push(r)
    if (method === 'GET' && !held.has(url)) {
      r.settled = true
      if (failures.has(url)) {
        d.reject(failures.get(url))
      } else {
        assert.ok(data.has(url), 'Unexpected GET ' + url)
        d.resolve({ data: clone(data.get(url)) })
      }
    }
    return d.promise
  }
  const http = {
    get: (url, options) => request('GET', url, undefined, options),
    post: (url, body, options) => request('POST', url, body, options),
    delete: (url, options) => request('DELETE', url, undefined, options),
    interceptors: { response: { use: () => {} } },
  }
  return {
    http, requests,
    set: (url, value) => { failures.delete(url); data.set(url, clone(value)) },
    failGet: (url, error) => failures.set(url, error),
    hold: url => held.add(url),
    release: url => held.delete(url),
    pending: (url, method) => requests.filter(r => r.url === url && (!method || r.method === method) && !r.settled),
    answer: (r, value) => { assert.ok(r && !r.settled, 'Expected an outstanding request'); r.settled = true; r.resolve({ data: clone(value) }) },
    reject: (r, error) => { assert.ok(r && !r.settled, 'Expected an outstanding request'); r.settled = true; r.reject(error) },
  }
}

function bindingNames(script) {
  const source = ts.createSourceFile('component.ts', script, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const names = []
  function add(name) {
    if (ts.isIdentifier(name)) names.push(name.text)
    else for (const element of name.elements) if (element.name) add(element.name)
  }
  for (const statement of source.statements) {
    if (ts.isVariableStatement(statement)) for (const declaration of statement.declarationList.declarations) add(declaration.name)
    if (ts.isFunctionDeclaration(statement) && statement.name) add(statement.name)
    if (ts.isImportDeclaration(statement) && statement.importClause && !statement.importClause.isTypeOnly) {
      const clause = statement.importClause
      if (clause.name) add(clause.name)
      if (clause.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) add(clause.namedBindings.name)
        else for (const element of clause.namedBindings.elements) if (!element.isTypeOnly) add(element.name)
      }
    }
  }
  return names
}

function instantiateSettings(http = makeHTTP(), opts = {}) {
  const filename = path.join(sourceRoot, 'components', 'SettingsTab.vue')
  const mounted = [], unmount = []
  const confirms = []
  let confirmReply = opts.confirmReply ?? (() => true)
  const cache = new Map()
  const vnode = (type, properties, children) => ({ type, props: properties ?? {}, children })
  const isRef = value => value && value.__v_isRef === true
  const unref = value => isRef(value) ? value.value : value
  const vue = {
    ...vueRuntime,
    ref: value => ({ __v_isRef: true, value }),
    computed: fn => ({ __v_isRef: true, get value() { return fn() } }),
    unref, isRef,
    onMounted: fn => mounted.push(fn),
    onUnmounted: fn => unmount.push(fn),
    openBlock: () => {}, createElementBlock: vnode, createElementVNode: vnode,
    createVNode: vnode, createBlock: vnode,
    createTextVNode: text => vnode('#text', {}, text),
    createCommentVNode: () => vnode('#comment', {}, ''),
    renderList: (items, renderItem) => (items ?? []).map(renderItem),
    Fragment: '#fragment',
    normalizeClass: value => Array.isArray(value) ? value.filter(Boolean).join(' ') : String(value ?? ''),
    toDisplayString: value => value == null ? '' : String(value),
  }

  let currentDir = path.dirname(filename)
  function load(target) {
    if (cache.has(target)) return cache.get(target)
    const text = fs.readFileSync(target, 'utf8')
    const prevDir = currentDir
    currentDir = path.dirname(target)
    const c = makeContext()
    try { vm.runInNewContext(ts.transpileModule(text, { compilerOptions }).outputText, c, { filename: target }) }
    finally { currentDir = prevDir }
    cache.set(target, c.exports)
    return c.exports
  }

  function makeContext() {
    return {
      exports: {},
      require: name => {
        if (name === 'vue') return vue
        if (name === 'axios') return { default: { create: () => http.http } }
        assert.ok(name.startsWith('.'), 'Unexpected module ' + name)
        return load(path.resolve(currentDir, name + '.ts'))
      },
      Date, setTimeout, clearTimeout,
      confirm: msg => {
        confirms.push(msg)
        return typeof confirmReply === 'function' ? confirmReply(msg) : Boolean(confirmReply)
      },
      window: { location: { reload: () => {} } },
    }
  }

  const component = fs.readFileSync(filename, 'utf8')
  const script = component.match(/<script setup lang="ts">([\s\S]*?)<\/script>/)[1]
  const template = component.match(/<template>([\s\S]*)<\/template>/)[1]
  const exposed = bindingNames(script)
  const c = makeContext()
  vm.runInNewContext(
    ts.transpileModule(script + '\nexport const __testBindings = {' + exposed.join(',') + '}', { compilerOptions }).outputText,
    c,
    { filename },
  )
  const x = c.exports.__testBindings
  const compiled = compileTemplate({ source: template, filename, id: 'settings-vpnonly-test' })
  assert.deepEqual(compiled.errors, [], 'SettingsTab template must compile')
  const renderContext = { exports: {}, require: name => { assert.equal(name, 'vue'); return vue } }
  vm.runInNewContext(ts.transpileModule(compiled.code, { compilerOptions }).outputText, renderContext, { filename: filename + ':template' })
  const scope = new Proxy(x, { get: (target, key) => unref(target[key]) })
  const render = () => renderContext.exports.render(scope, [])

  return {
    x, http, render, confirms,
    setConfirm: fn => { confirmReply = fn },
    mount: async () => { mounted.forEach(fn => fn()); await flush() },
    unmount: () => unmount.forEach(fn => fn()),
  }
}

function nodes(tree) {
  if (Array.isArray(tree)) return tree.flatMap(nodes)
  if (!tree || typeof tree !== 'object') return []
  return [tree, ...nodes(tree.children)]
}

function text(tree) {
  if (Array.isArray(tree)) return tree.map(text).join(' ')
  if (tree == null) return ''
  if (typeof tree !== 'object') return String(tree)
  if (tree.type === '#comment') return ''
  return text(tree.children).replace(/\s+/g, ' ').trim()
}

function findRefreshButton(page) {
  const buttons = nodes(page.render()).filter(
    n => n.type === 'button' && String(n.props?.class ?? '').includes('vpnonly-refresh'),
  )
  assert.equal(buttons.length, 1, 'Expected one VPN-only Refresh button')
  return buttons[0]
}

function findPolicySelect(page) {
  const selects = nodes(page.render()).filter(n => n.type === 'select')
  assert.equal(selects.length, 1, 'Expected one VPN-only policy <select>')
  return selects[0]
}

function selectOptions(selectNode) {
  return nodes(selectNode)
    .filter(n => n.type === 'option')
    .map(n => ({ value: n.props.value, label: text(n), disabled: !!n.props.disabled }))
}

function findRowButtons(page) {
  const rows = nodes(page.render()).filter(
    n => n.type === 'div' && String(n.props?.class ?? '').includes('vpnonly-row'),
  )
  assert.ok(rows.length >= 1, 'Expected at least one vpnonly-row')
  return nodes(rows[0]).filter(n => n.type === 'button')
}

let passes = 0, failures = 0
async function test(name, fn) {
  try { await fn(); passes++; console.log('PASS ' + name) }
  catch (e) { failures++; console.error('FAIL ' + name + ': ' + (e.stack || e.message)) }
}

;(async () => {
  await test('initial mount fetches /api/vpn-only and /api/platform and builds policy select options excluding xray/main', async () => {
    const http = makeHTTP()
    const page = instantiateSettings(http)
    await page.mount()

    assert.ok(http.requests.some(r => r.method === 'GET' && r.url === '/api/vpn-only'), 'Expected GET /api/vpn-only')
    assert.ok(http.requests.some(r => r.method === 'GET' && r.url === '/api/platform'), 'Expected GET /api/platform')

    const select = findPolicySelect(page)
    assert.equal(select.props.value, 'off')
    const opts = selectOptions(select)
    assert.deepEqual(
      opts.map(o => ({ value: o.value, label: o.label })),
      [
        { value: 'off', label: 'Off' },
        { value: 'block', label: 'Block direct WAN (any VPN)' },
        { value: 'tunnel:ovpnc1', label: 'Force via ovpnc1 — Netherlands' },
        { value: 'tunnel:ovpnc2', label: 'Force via ovpnc2 — Germany (down)' },
        { value: 'tunnel:wgc1', label: 'Force via wgc1 — WireGuard' },
        { value: 'tunnel:awg1', label: 'Force via awg1' },
      ],
    )

    // Clicking Refresh reloads both /api/vpn-only and /api/platform.
    const vpnGetsBefore = http.requests.filter(r => r.method === 'GET' && r.url === '/api/vpn-only').length
    const platGetsBefore = http.requests.filter(r => r.method === 'GET' && r.url === '/api/platform').length
    await findRefreshButton(page).props.onClick()
    await flush()
    assert.equal(http.requests.filter(r => r.method === 'GET' && r.url === '/api/vpn-only').length, vpnGetsBefore + 1)
    assert.equal(http.requests.filter(r => r.method === 'GET' && r.url === '/api/platform').length, platGetsBefore + 1)
  })

  await test('fallback options prevent blank select for unlisted configured tunnel and hand-edited empty tunnel', async () => {
    const http = makeHTTP()
    http.set('/api/vpn-only', {
      ...anthropicTunnelActive,
      services: [
        {
          ...baseService,
          configured: true,
          active: true,
          mode: 'tunnel',
          tunnel: 'ovpnc9',
          runtime_mode: 'tunnel',
          runtime_tunnel: 'ovpnc9',
          route_state: 'degraded',
          route_error: 'tunnel not listed',
        },
      ],
    })
    const page1 = instantiateSettings(http)
    await page1.mount()

    const select1 = findPolicySelect(page1)
    assert.equal(select1.props.value, 'tunnel:ovpnc9')
    const unknownOpt = selectOptions(select1).find(o => o.value === 'tunnel:ovpnc9')
    assert.ok(unknownOpt, 'Expected fallback option for unlisted tunnel')
    assert.equal(unknownOpt.label, 'Force via ovpnc9 (unknown)')

    // Hand-edited empty tunnel: routes: { anthropic: "" }
    http.set('/api/vpn-only', {
      ...anthropicDegradedBlock,
      services: [
        {
          ...baseService,
          configured: true,
          active: true,
          mode: 'tunnel',
          tunnel: '',
          runtime_mode: 'tunnel',
          runtime_tunnel: '',
          route_state: 'degraded',
          route_error: 'invalid tunnel target',
        },
      ],
    })
    const page2 = instantiateSettings(http)
    await page2.mount()

    const select2 = findPolicySelect(page2)
    assert.equal(select2.props.value, 'tunnel:')
    const invalidOpt = selectOptions(select2).find(o => o.value === 'tunnel:')
    assert.ok(invalidOpt, 'Expected fallback option for empty hand-edited tunnel')
    assert.equal(invalidOpt.label, 'Force via (invalid)')
    assert.equal(page2.x.vpnOnlyBadge(page2.x.vpnOnly.value.services[0]).label, 'Degraded')
    // No Re-apply button when tunnel is invalid (POST would 400).
    assert.equal(findRowButtons(page2).filter(b => text(b) === 'Re-apply').length, 0)
  })

  await test('renders all status badges, notes, and Re-apply / Disable action buttons accurately', async () => {
    // 1. Off
    {
      const http = makeHTTP()
      http.set('/api/vpn-only', anthropicOff)
      const page = instantiateSettings(http)
      await page.mount()
      const badge = page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0])
      assert.equal(badge.label, 'Off')
      assert.match(badge.cls, /badge-grey/)
      assert.equal(findRowButtons(page).length, 0)
    }

    // 2. Active · Any VPN
    {
      const http = makeHTTP()
      http.set('/api/vpn-only', anthropicBlockActive)
      const page = instantiateSettings(http)
      await page.mount()
      const badge = page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0])
      assert.equal(badge.label, 'Active · Any VPN')
      assert.match(badge.cls, /badge-green/)
      assert.equal(findRowButtons(page).length, 0)
    }

    // 3. Active · via ovpnc1
    {
      const http = makeHTTP()
      http.set('/api/vpn-only', anthropicTunnelActive)
      const page = instantiateSettings(http)
      await page.mount()
      const badge = page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0])
      assert.equal(badge.label, 'Active · via ovpnc1')
      assert.match(badge.cls, /badge-green/)
      assert.equal(findRowButtons(page).length, 0)
    }

    // 4. Stopped · WAN blocked
    {
      const http = makeHTTP()
      http.set('/api/vpn-only', anthropicTunnelStopped)
      const page = instantiateSettings(http)
      await page.mount()
      const badge = page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0])
      assert.equal(badge.label, 'Stopped · WAN blocked')
      assert.match(badge.cls, /badge-warn/)
      assert.equal(findRowButtons(page).length, 0)
    }

    // 5. ovpnc2 down · Blocked
    {
      const http = makeHTTP()
      http.set('/api/vpn-only', anthropicTunnelDown)
      const page = instantiateSettings(http)
      await page.mount()
      const badge = page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0])
      assert.equal(badge.label, 'ovpnc2 down · Blocked')
      assert.match(badge.cls, /badge-red/)
      assert.equal(findRowButtons(page).length, 0)
    }

    // 6. Degraded (tunnel mismatch) + route_error + Re-apply button calling POST /api/vpn-only/reapply (no config write)
    {
      const http = makeHTTP()
      http.set('/api/vpn-only', anthropicDegradedMismatch)
      const page = instantiateSettings(http)
      await page.mount()
      await page.x.toggleConfig() // Open config viewer to verify reload on success.
      const badge = page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0])
      assert.equal(badge.label, 'Degraded')
      assert.match(badge.cls, /badge-red/)
      const rendered = text(page.render())
      assert.match(rendered, /config specifies tunnel "ovpnc2", but kernel enforces "ovpnc1"/)
      const buttons = findRowButtons(page)
      assert.equal(buttons.length, 1)
      assert.equal(text(buttons[0]), 'Re-apply')
      assert.match(String(buttons[0].props.class), /btn-yellow/)

      const cfgGetsBefore = http.requests.filter(r => r.method === 'GET' && r.url === '/api/config').length
      http.set('/api/vpn-only', anthropicTunnelDown)
      const reapplyPromise = buttons[0].props.onClick()
      assert.equal(http.pending('/api/vpn-only', 'POST').length, 0, 'Ordinary Re-apply must NOT POST /api/vpn-only')
      const postReq = http.pending('/api/vpn-only/reapply', 'POST')[0]
      assert.ok(postReq, 'Re-apply must POST /api/vpn-only/reapply')
      assert.equal(postReq.body, undefined)
      http.answer(postReq, { ok: true })
      await reapplyPromise
      assert.equal(page.x.vpnOnlyBusy.value, '')
      assert.equal(page.x.showReconnectHint.value, true)
      assert.equal(http.requests.filter(r => r.method === 'GET' && r.url === '/api/config').length, cfgGetsBefore + 1)

      // Error on POST /api/vpn-only/reapply surfaces error, reloads /api/vpn-only, and clears busy state.
      http.set('/api/vpn-only', anthropicDegradedMismatch)
      await page.x.loadVPNOnly()
      const vpnGetsBefore = http.requests.filter(r => r.method === 'GET' && r.url === '/api/vpn-only').length
      const errButtons = findRowButtons(page)
      const failPromise = errButtons[0].props.onClick()
      const failReq = http.pending('/api/vpn-only/reapply', 'POST')[0]
      assert.ok(failReq)
      http.reject(failReq, { response: { status: 500, data: { error: 'failed to apply vpn-only configuration: boom' } } })
      await failPromise
      assert.equal(page.x.vpnOnlyError.value, 'failed to apply vpn-only configuration: boom')
      assert.equal(page.x.vpnOnlyBusy.value, '')
      assert.equal(http.requests.filter(r => r.method === 'GET' && r.url === '/api/vpn-only').length, vpnGetsBefore + 1)
    }

    // 7. Case 3 Degraded (block mode with active kernel tunnel) -> Restore via <tunnel> + Switch to block (no Re-apply)
    {
      const http = makeHTTP()
      http.set('/api/vpn-only', anthropicDegradedBlockMismatch)
      const page = instantiateSettings(http)
      await page.mount()
      const badge = page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0])
      assert.equal(badge.label, 'Degraded')
      assert.match(badge.cls, /badge-red/)
      assert.match(text(page.render()), /config specifies block-only, but kernel still enforces tunnel "ovpnc1"/)
      const buttons = findRowButtons(page)
      assert.equal(buttons.length, 2)
      assert.equal(text(buttons[0]), 'Restore via ovpnc1')
      assert.match(String(buttons[0].props.class), /btn-yellow/)
      assert.equal(text(buttons[1]), 'Switch to block')

      // 7a. Restore via ovpnc1 posts { service, tunnel } to /api/vpn-only/restore (server verifies runtime status without platform inventory).
      http.set('/api/vpn-only', anthropicTunnelActive)
      const restorePromise = buttons[0].props.onClick()
      const restoreReq = http.pending('/api/vpn-only/restore', 'POST')[0]
      assert.ok(restoreReq, 'Restore must POST /api/vpn-only/restore')
      assert.deepEqual(restoreReq.body, { service: 'anthropic', tunnel: 'ovpnc1' })
      http.answer(restoreReq, { ok: true })
      await restorePromise
      assert.equal(page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0]).label, 'Active · via ovpnc1')

      // 7b. Switch to block posts { service, mode: 'block' }.
      http.set('/api/vpn-only', anthropicDegradedBlockMismatch)
      await page.x.loadVPNOnly()
      const recoveryButtons = findRowButtons(page)
      assert.equal(recoveryButtons.length, 2)
      http.set('/api/vpn-only', anthropicBlockActive)
      const switchPromise = recoveryButtons[1].props.onClick()
      const switchReq = http.pending('/api/vpn-only', 'POST')[0]
      assert.ok(switchReq, 'Switch to block must POST /api/vpn-only')
      assert.deepEqual(switchReq.body, { service: 'anthropic', mode: 'block' })
      http.answer(switchReq, { ok: true })
      await switchPromise
      assert.equal(page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0]).label, 'Active · Any VPN')

      // 7c. Invalid confirmed_tunnel in block-vs-tunnel mismatch hides Restore and shows only Switch to block.
      http.set('/api/vpn-only', {
        ...anthropicDegradedBlockMismatch,
        services: [{ ...anthropicDegradedBlockMismatch.services[0], runtime_tunnel: 'xray', confirmed_tunnel: 'xray' }],
      })
      await page.x.loadVPNOnly()
      const invalidRecoveryButtons = findRowButtons(page)
      assert.equal(invalidRecoveryButtons.length, 1)
      assert.equal(text(invalidRecoveryButtons[0]), 'Switch to block')

      // 7d. Unconfirmed tunnel (confirmed_tunnel empty) hides Restore even when runtime_tunnel looks valid.
      http.set('/api/vpn-only', {
        ...anthropicDegradedBlockMismatch,
        services: [{ ...anthropicDegradedBlockMismatch.services[0], runtime_tunnel: 'ovpnc2', confirmed_tunnel: '' }],
      })
      await page.x.loadVPNOnly()
      const unconfirmedButtons = findRowButtons(page)
      assert.equal(unconfirmedButtons.length, 1)
      assert.equal(text(unconfirmedButtons[0]), 'Switch to block')

      // 7e. Pending failed switch A (ovpnc1) -> B (ovpnc2) offers Restore via confirmed ovpnc1, NOT ovpnc2.
      http.set('/api/vpn-only', {
        ...anthropicDegradedBlockMismatch,
        services: [{ ...anthropicDegradedBlockMismatch.services[0], runtime_tunnel: 'ovpnc2', confirmed_tunnel: 'ovpnc1' }],
      })
      await page.x.loadVPNOnly()
      const switchMismatchButtons = findRowButtons(page)
      assert.equal(switchMismatchButtons.length, 2)
      assert.equal(text(switchMismatchButtons[0]), 'Restore via ovpnc1')
      const confirmedRestorePromise = switchMismatchButtons[0].props.onClick()
      const confirmedRestoreReq = http.pending('/api/vpn-only/restore', 'POST')[0]
      assert.deepEqual(confirmedRestoreReq.body, { service: 'anthropic', tunnel: 'ovpnc1' })
      http.answer(confirmedRestoreReq, { ok: true })
      await confirmedRestorePromise
    }

    // 8. Active (not in config) + red Disable button posting mode: 'off'
    {
      const http = makeHTTP()
      http.set('/api/vpn-only', anthropicActiveNotInConfig)
      const page = instantiateSettings(http)
      await page.mount()
      const badge = page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0])
      assert.equal(badge.label, 'Active (not in config)')
      assert.match(badge.cls, /badge-warn/)
      const buttons = findRowButtons(page)
      assert.equal(buttons.length, 1)
      assert.equal(text(buttons[0]), 'Disable')
      assert.match(String(buttons[0].props.class), /btn-red/)

      http.set('/api/vpn-only', anthropicOff)
      const disablePromise = buttons[0].props.onClick()
      const postReq = http.pending('/api/vpn-only', 'POST')[0]
      assert.deepEqual(postReq.body, { service: 'anthropic', mode: 'off' })
      http.answer(postReq, { ok: true })
      await disablePromise
      assert.equal(page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0]).label, 'Off')
    }

    // 9. Status unknown
    {
      const http = makeHTTP()
      http.set('/api/vpn-only', anthropicUnknown)
      const page = instantiateSettings(http)
      await page.mount()
      const badge = page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0])
      assert.equal(badge.label, 'Status unknown')
      assert.match(badge.cls, /badge-warn/)
      const renderedText = text(page.render())
      assert.match(renderedText, /Status unknown/)
      assert.match(renderedText, /Live kernel status unavailable: \[ERROR\] iptables failed/)
      assert.doesNotMatch(renderedText, /Filter:\s*ok/)
      assert.equal(findRowButtons(page).length, 0)
    }
  })

  await test('selecting a connected tunnel posts mode=tunnel and shows reconnect hint, IPv6 warning, and layer summary', async () => {
    const http = makeHTTP()
    const page = instantiateSettings(http)
    await page.mount()

    const select = findPolicySelect(page)
    http.set('/api/vpn-only', anthropicTunnelActive)
    const target = { value: 'tunnel:ovpnc1' }
    const changePromise = select.props.onChange({ target })
    assert.equal(page.confirms.length, 0, 'Connected tunnel must not trigger confirm')

    const postReq = http.pending('/api/vpn-only', 'POST')[0]
    assert.ok(postReq, 'Expected POST /api/vpn-only')
    assert.deepEqual(postReq.body, { service: 'anthropic', mode: 'tunnel', tunnel: 'ovpnc1' })
    http.answer(postReq, { ok: true })
    await changePromise

    const renderedText = text(page.render())
    assert.match(renderedText, /Active · via ovpnc1/)
    assert.match(renderedText, /Router IPv6 is enabled and is not blocked/)
    assert.match(renderedText, /Existing connections may persist until apps reconnect/)
    assert.match(renderedText, /Filter:\s*ok\s*· Main routes:\s*3\s*· IPv4 only/)
    assert.equal(findPolicySelect(page).props.value, 'tunnel:ovpnc1')
  })

  await test('selecting block and off posts exact mode payloads without tunnel field', async () => {
    const http = makeHTTP()
    const page = instantiateSettings(http)
    await page.mount()

    http.set('/api/vpn-only', anthropicBlockActive)
    let target = { value: 'block' }
    let p = findPolicySelect(page).props.onChange({ target })
    let postReq = http.pending('/api/vpn-only', 'POST')[0]
    assert.deepEqual(postReq.body, { service: 'anthropic', mode: 'block' })
    assert.equal('tunnel' in postReq.body, false)
    http.answer(postReq, { ok: true })
    await p
    assert.equal(page.x.showReconnectHint.value, true)

    http.set('/api/vpn-only', anthropicOff)
    target = { value: 'off' }
    p = findPolicySelect(page).props.onChange({ target })
    postReq = http.pending('/api/vpn-only', 'POST')[0]
    assert.deepEqual(postReq.body, { service: 'anthropic', mode: 'off' })
    assert.equal('tunnel' in postReq.body, false)
    http.answer(postReq, { ok: true })
    await p
    assert.equal(page.x.showReconnectHint.value, false)
  })

  await test('selecting a (down) or (unknown) tunnel prompts confirm: Cancel reverts select with 0 POSTs, OK sends POST', async () => {
    // 1. (down) tunnel -> Cancel
    const http = makeHTTP()
    const page = instantiateSettings(http, { confirmReply: false })
    await page.mount()

    const downTarget = { value: 'tunnel:ovpnc2' }
    await findPolicySelect(page).props.onChange({ target: downTarget })
    assert.equal(page.confirms.length, 1, 'Expected confirm() for down tunnel')
    assert.match(page.confirms[0], /ovpnc2/)
    assert.equal(http.requests.filter(r => r.method === 'POST').length, 0, 'Cancel must send 0 POSTs')
    assert.equal(downTarget.value, 'off', 'Cancel must revert DOM select.value')
    assert.equal(findPolicySelect(page).props.value, 'off', 'Cancel must keep rendered select on off')
    assert.equal(page.x.vpnOnlyBusy.value, '')

    // 2. (down) tunnel -> OK
    page.setConfirm(true)
    http.set('/api/vpn-only', anthropicTunnelDown)
    const downOkTarget = { value: 'tunnel:ovpnc2' }
    const okPromise = findPolicySelect(page).props.onChange({ target: downOkTarget })
    assert.equal(page.confirms.length, 2)
    const postReq = http.pending('/api/vpn-only', 'POST')[0]
    assert.ok(postReq, 'Confirm OK must send POST')
    assert.deepEqual(postReq.body, { service: 'anthropic', mode: 'tunnel', tunnel: 'ovpnc2' })
    http.answer(postReq, { ok: true })
    await okPromise
    assert.equal(findPolicySelect(page).props.value, 'tunnel:ovpnc2')

    // 3. (unknown) tunnel -> Cancel
    page.setConfirm(false)
    const unknownTarget = { value: 'tunnel:ovpnc9' }
    const postsBefore = http.requests.filter(r => r.method === 'POST').length
    await findPolicySelect(page).props.onChange({ target: unknownTarget })
    assert.equal(page.confirms.length, 3, 'Expected confirm() for unknown tunnel')
    assert.match(page.confirms[2], /ovpnc9/)
    assert.equal(http.requests.filter(r => r.method === 'POST').length, postsBefore, 'Cancel must send 0 POSTs')
    assert.equal(unknownTarget.value, 'tunnel:ovpnc2', 'Cancel must revert DOM select.value to previous tunnel')
    assert.equal(findPolicySelect(page).props.value, 'tunnel:ovpnc2')

    // 4. (unknown) tunnel -> OK
    page.setConfirm(true)
    const unknownOkTarget = { value: 'tunnel:ovpnc9' }
    const pUnknown = findPolicySelect(page).props.onChange({ target: unknownOkTarget })
    const postUnknown = http.pending('/api/vpn-only', 'POST')[0]
    assert.ok(postUnknown)
    assert.deepEqual(postUnknown.body, { service: 'anthropic', mode: 'tunnel', tunnel: 'ovpnc9' })
    http.answer(postUnknown, { ok: true })
    await pUnknown
  })

  await test('POST failure with saved: false reverts select, shows error, skips reload, and clears busy state', async () => {
    const http = makeHTTP()
    const page = instantiateSettings(http)
    await page.mount()
    await page.x.toggleConfig() // Open config viewer to confirm it is NOT reloaded on saved: false.

    const vpnGetsBefore = http.requests.filter(r => r.method === 'GET' && r.url === '/api/vpn-only').length
    const cfgGetsBefore = http.requests.filter(r => r.method === 'GET' && r.url === '/api/config').length

    const target = { value: 'tunnel:ovpnc1' }
    const changePromise = findPolicySelect(page).props.onChange({ target })
    // While in flight, select reflects pending choice and is disabled.
    assert.equal(findPolicySelect(page).props.value, 'tunnel:ovpnc1')
    assert.equal(findPolicySelect(page).props.disabled, true)

    const postReq = http.pending('/api/vpn-only', 'POST')[0]
    http.reject(postReq, {
      response: { status: 400, data: { error: 'unknown vpn-only tunnel: "ovpnc1"', saved: false } },
    })
    await changePromise

    assert.equal(target.value, 'off', 'saved: false must revert DOM select.value')
    assert.equal(findPolicySelect(page).props.value, 'off', 'saved: false must revert rendered select value')
    assert.equal(findPolicySelect(page).props.disabled, false, 'busy state must clear')
    assert.equal(page.x.vpnOnlyBusy.value, '')
    assert.equal(page.x.vpnOnlyError.value, 'unknown vpn-only tunnel: "ovpnc1"')
    assert.equal(http.requests.filter(r => r.method === 'GET' && r.url === '/api/vpn-only').length, vpnGetsBefore)
    assert.equal(http.requests.filter(r => r.method === 'GET' && r.url === '/api/config').length, cfgGetsBefore)
  })

  await test('POST failure with saved: true reloads /api/vpn-only and /api/config (when open), keeps error, and clears busy state', async () => {
    const http = makeHTTP()
    const page = instantiateSettings(http)
    await page.mount()
    await page.x.toggleConfig() // Open config viewer.

    const vpnGetsBefore = http.requests.filter(r => r.method === 'GET' && r.url === '/api/vpn-only').length
    const cfgGetsBefore = http.requests.filter(r => r.method === 'GET' && r.url === '/api/config').length

    http.set('/api/vpn-only', anthropicDegradedBlock)
    http.set('/api/config', { vpn_only: { services: ['anthropic'], routes: {} } })
    const target = { value: 'block' }
    const changePromise = findPolicySelect(page).props.onChange({ target })
    const postReq = http.pending('/api/vpn-only', 'POST')[0]
    http.reject(postReq, {
      response: {
        status: 500,
        data: { error: 'configuration saved, but apply failed: ipset create failed', saved: true },
      },
    })
    await changePromise

    assert.equal(page.x.vpnOnlyError.value, 'configuration saved, but apply failed: ipset create failed')
    assert.equal(page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0]).label, 'Degraded')
    assert.equal(page.x.showReconnectHint.value, false)
    assert.equal(page.x.vpnOnlyBusy.value, '')
    assert.equal(findPolicySelect(page).props.disabled, false)
    assert.equal(findPolicySelect(page).props.value, 'block')
    assert.equal(http.requests.filter(r => r.method === 'GET' && r.url === '/api/vpn-only').length, vpnGetsBefore + 1)
    assert.equal(http.requests.filter(r => r.method === 'GET' && r.url === '/api/config').length, cfgGetsBefore + 1)
    assert.match(page.x.config.value, /"anthropic"/)
  })

  await test('fenced in-flight Refresh GET does not leave Refresh stuck disabled after 503 policy failure', async () => {
    const http = makeHTTP()
    const page = instantiateSettings(http)
    await page.mount()

    assert.equal(page.x.vpnOnlyLoading.value, false)
    assert.equal(findRefreshButton(page).props.disabled, false)

    // Start a Refresh GET and hold it in flight.
    http.hold('/api/vpn-only')
    const refreshPromise = page.x.loadVPNOnly()
    assert.equal(page.x.vpnOnlyLoading.value, true)
    assert.equal(findRefreshButton(page).props.disabled, true)
    assert.equal(text(findRefreshButton(page)), '...')

    const inFlightGet = http.pending('/api/vpn-only', 'GET')[0]
    assert.ok(inFlightGet, 'Expected in-flight Refresh GET')

    // Change policy while Refresh GET is still in flight.
    const target = { value: 'block' }
    const changePromise = findPolicySelect(page).props.onChange({ target })
    const postReq = http.pending('/api/vpn-only', 'POST')[0]
    assert.ok(postReq, 'Expected POST /api/vpn-only')

    // Reject POST with 503 lock contention (no saved: true).
    http.reject(postReq, { response: { status: 503, data: { error: 'configuration is busy, try again' } } })
    await changePromise

    // Resolve the stale in-flight Refresh GET afterwards (with active payload).
    http.answer(inFlightGet, anthropicBlockActive)
    await refreshPromise

    // Refresh button MUST be re-enabled and show normal label, not stuck on '...'.
    assert.equal(page.x.vpnOnlyLoading.value, false, 'vpnOnlyLoading must be false after fenced GET + 503 POST')
    assert.equal(findRefreshButton(page).props.disabled, false, 'Refresh button must be re-enabled')
    assert.equal(text(findRefreshButton(page)), '⟳ Refresh', 'Refresh button must restore its label')
    assert.equal(page.x.vpnOnlyError.value, 'configuration is busy, try again')
    assert.equal(target.value, 'off', '503 failure must revert select')
    // Stale GET response must stay fenced and not overwrite vpnOnly state.
    assert.equal(page.x.vpnOnly.value.services[0].active, false)
  })

  await test('empty platform.tunnels shows Merlin VPN Director policy-mode hint, and failed platform hides empty-tunnels hint', async () => {
    const http = makeHTTP()
    http.set('/api/platform', { ...defaultPlatform, tunnels: [] })
    const page = instantiateSettings(http)
    await page.mount()

    const renderedText = text(page.render())
    assert.match(renderedText, /VPN Director \(policy rules\)/, 'Empty platform.tunnels must show Merlin policy-mode hint')
    assert.match(renderedText, /pref_base - 2 \/ -1 \(default 16382\/16383\)/, 'Should note pref_base - 2 / -1 (default 16382/16383)')

    // Platform error should show unavailable note instead of Merlin empty-tunnels hint,
    // and must not label a configured tunnel (unknown).
    const httpErr = makeHTTP()
    httpErr.failGet('/api/platform', { response: { status: 503, data: { error: 'platform unavailable' } } })
    httpErr.set('/api/vpn-only', anthropicTunnelActive)
    const pageErr = instantiateSettings(httpErr)
    await pageErr.mount()

    const errText = text(pageErr.render())
    assert.match(errText, /platform unavailable/)
    assert.doesNotMatch(errText, /No VPN tunnels available/)
    const ovpnc1Opt = selectOptions(findPolicySelect(pageErr)).find(o => o.value === 'tunnel:ovpnc1')
    assert.ok(ovpnc1Opt)
    assert.equal(ovpnc1Opt.label, 'Force via ovpnc1')
  })

  await test('isValidTunnelTarget matches router shell rules (rejects XRAY, MAIN, ., .., wg:0, ovpn/1, a=b)', async () => {
    const http = makeHTTP()
    const page = instantiateSettings(http)
    await page.mount()

    for (const valid of ['ovpnc1', 'wgc1', 'wg0.5', 'my-awg_1', 'OpenVPN0']) {
      assert.equal(page.x.isValidTunnelTarget(valid), true, `expected ${valid} to be valid`)
    }
    for (const invalid of ['', 'xray', 'XRAY', 'Xray', 'main', 'MAIN', 'Main', '.', '..', 'wg:0', 'ovpn/1', 'a=b', 'wg 0', 'wg0\n']) {
      assert.equal(page.x.isValidTunnelTarget(invalid), false, `expected ${JSON.stringify(invalid)} to be invalid`)
    }

    // Configured invalid tunnel target (e.g. wg:0 or XRAY) renders disabled (invalid) option and hides Re-apply.
    for (const bad of ['XRAY', 'MAIN', '..', 'wg:0', 'ovpn/1', 'a=b']) {
      const httpBad = makeHTTP()
      httpBad.set('/api/vpn-only', {
        ...anthropicTunnelActive,
        services: [{
          ...anthropicTunnelActive.services[0],
          tunnel: bad,
          runtime_tunnel: bad,
          route_state: 'degraded',
          route_error: 'invalid tunnel',
        }],
      })
      const pageBad = instantiateSettings(httpBad)
      await pageBad.mount()
      const opt = selectOptions(findPolicySelect(pageBad)).find(o => o.value === `tunnel:${bad}`)
      assert.ok(opt, `expected disabled option for ${bad}`)
      assert.equal(opt.disabled, true)
      assert.equal(opt.label, `Force via ${bad} (invalid)`)
      assert.equal(pageBad.x.vpnOnlyShowReapply(pageBad.x.vpnOnly.value.services[0]), false)
    }
  })

  await test('configured_tunnels unlisted by platform appear in select with (unknown) and trigger confirmUnlistedTunnel', async () => {
    const http = makeHTTP()
    http.set('/api/vpn-only', {
      ...anthropicOff,
      configured_tunnels: ['awg9', 'ovpnc1', 'XRAY'],
    })
    const page = instantiateSettings(http, { confirmReply: false })
    await page.mount()

    const opts = selectOptions(findPolicySelect(page))
    // ovpnc1 is deduplicated (keeps platform description); awg9 appears with (unknown); invalid XRAY is skipped.
    assert.equal(opts.filter(o => o.value === 'tunnel:ovpnc1').length, 1)
    assert.equal(opts.find(o => o.value === 'tunnel:ovpnc1').label, 'Force via ovpnc1 — Netherlands')
    const awg9Opt = opts.find(o => o.value === 'tunnel:awg9')
    assert.ok(awg9Opt, 'Expected configured unlisted tunnel awg9 in <select>')
    assert.equal(awg9Opt.label, 'Force via awg9 (unknown)')
    assert.equal(awg9Opt.disabled, false)
    assert.equal(opts.some(o => o.value === 'tunnel:XRAY'), false)

    // Selecting awg9 prompts confirmUnlistedTunnel: Cancel reverts with 0 POSTs, OK sends POST.
    const cancelTarget = { value: 'tunnel:awg9' }
    await findPolicySelect(page).props.onChange({ target: cancelTarget })
    assert.equal(page.confirms.length, 1)
    assert.match(page.confirms[0], /awg9 is not on the router's tunnel list/)
    assert.equal(http.requests.filter(r => r.method === 'POST').length, 0)
    assert.equal(cancelTarget.value, 'off')

    page.setConfirm(true)
    const okTarget = { value: 'tunnel:awg9' }
    const okPromise = findPolicySelect(page).props.onChange({ target: okTarget })
    assert.equal(page.confirms.length, 2)
    const postReq = http.pending('/api/vpn-only', 'POST')[0]
    assert.ok(postReq)
    assert.deepEqual(postReq.body, { service: 'anthropic', mode: 'tunnel', tunnel: 'awg9' })
    http.answer(postReq, { ok: true })
    await okPromise

    // When /api/platform fails, configured_tunnels appear WITHOUT (unknown) suffix and select without confirm.
    const httpErr = makeHTTP()
    httpErr.failGet('/api/platform', { response: { status: 503, data: { error: 'platform down' } } })
    httpErr.set('/api/vpn-only', {
      ...anthropicOff,
      configured_tunnels: ['awg9'],
    })
    const pageErr = instantiateSettings(httpErr)
    await pageErr.mount()

    const errOpt = selectOptions(findPolicySelect(pageErr)).find(o => o.value === 'tunnel:awg9')
    assert.ok(errOpt, 'Expected configured tunnel awg9 when platform fails')
    assert.equal(errOpt.label, 'Force via awg9')

    const errTarget = { value: 'tunnel:awg9' }
    const errPromise = findPolicySelect(pageErr).props.onChange({ target: errTarget })
    assert.equal(pageErr.confirms.length, 0, 'Must not prompt unknown confirm when platform failed')
    const errPost = httpErr.pending('/api/vpn-only', 'POST')[0]
    assert.ok(errPost)
    assert.deepEqual(errPost.body, { service: 'anthropic', mode: 'tunnel', tunnel: 'awg9' })
    httpErr.answer(errPost, { ok: true })
    await errPromise
  })

  await test('disables selecting Force via until /api/platform finishes loading so down/unlisted confirmation is never bypassed', async () => {
    const http = makeHTTP()
    http.hold('/api/platform')
    http.set('/api/vpn-only', {
      ...anthropicOff,
      configured_tunnels: ['ovpnc2'],
    })
    const page = instantiateSettings(http)
    await page.mount()

    // While /api/platform is still in flight: Off & Block are selectable, Force via ovpnc2 is disabled.
    const optsBefore = selectOptions(findPolicySelect(page))
    const optOff = optsBefore.find(o => o.value === 'off')
    const optBlock = optsBefore.find(o => o.value === 'block')
    const optOvpn2 = optsBefore.find(o => o.value === 'tunnel:ovpnc2')
    assert.ok(optOff && !optOff.disabled)
    assert.ok(optBlock && !optBlock.disabled)
    assert.ok(optOvpn2 && optOvpn2.disabled, 'Force via ovpnc2 must be disabled while /api/platform is loading')

    // Even a programmatic change event before /api/platform settles must NOT POST without confirmation.
    const targetBefore = { value: 'tunnel:ovpnc2' }
    await findPolicySelect(page).props.onChange({ target: targetBefore })
    assert.equal(http.requests.filter(r => r.method === 'POST').length, 0)
    assert.equal(targetBefore.value, 'off')

    // Once /api/platform resolves (ovpnc2 is down), Force via ovpnc2 unlocks and prompts confirm().
    const platReq = http.pending('/api/platform', 'GET')[0]
    assert.ok(platReq)
    http.answer(platReq, defaultPlatform)
    await flush()

    const optAfter = selectOptions(findPolicySelect(page)).find(o => o.value === 'tunnel:ovpnc2')
    assert.ok(optAfter && !optAfter.disabled, 'Force via ovpnc2 must unlock after /api/platform resolves')

    page.setConfirm(false)
    const targetAfter = { value: 'tunnel:ovpnc2' }
    await findPolicySelect(page).props.onChange({ target: targetAfter })
    assert.equal(page.confirms.length, 1)
    assert.match(page.confirms[0], /ovpnc2 is down/)
    assert.equal(http.requests.filter(r => r.method === 'POST').length, 0)
    assert.equal(targetAfter.value, 'off')
  })

  await test('disables selecting Force via while a subsequent Refresh /api/platform request is in flight', async () => {
    const http = makeHTTP()
    http.set('/api/platform', defaultPlatform) // ovpnc1 is initially connected: true
    http.set('/api/vpn-only', anthropicOff)
    const page = instantiateSettings(http)
    await page.mount()

    // Initial load settled: ovpnc1 is selectable.
    let opt1 = selectOptions(findPolicySelect(page)).find(o => o.value === 'tunnel:ovpnc1')
    assert.ok(opt1 && !opt1.disabled)

    // Hold the subsequent /api/platform refresh (simulating ovpnc1 going down since initial load).
    http.hold('/api/platform')
    const refreshPromise = page.x.refreshVPNOnly()
    await flush()

    // While /api/platform refresh is in flight, Force via ovpnc1 MUST be disabled and onPolicyChange MUST NOT POST.
    opt1 = selectOptions(findPolicySelect(page)).find(o => o.value === 'tunnel:ovpnc1')
    assert.ok(opt1 && opt1.disabled, 'Force via ovpnc1 must be disabled while Refresh /api/platform is in flight')

    const midTarget = { value: 'tunnel:ovpnc1' }
    await findPolicySelect(page).props.onChange({ target: midTarget })
    assert.equal(http.requests.filter(r => r.method === 'POST').length, 0)
    assert.equal(midTarget.value, 'off')

    // Now /api/platform resolves with ovpnc1 disconnected -> unlocks and prompts down-tunnel confirmation.
    const platReq = http.pending('/api/platform', 'GET')[0]
    assert.ok(platReq)
    http.answer(platReq, {
      ...defaultPlatform,
      tunnels: defaultPlatform.tunnels.map(t => t.id === 'ovpnc1' ? { ...t, connected: false } : t),
    })
    await refreshPromise
    await flush()

    opt1 = selectOptions(findPolicySelect(page)).find(o => o.value === 'tunnel:ovpnc1')
    assert.ok(opt1 && !opt1.disabled)
    page.setConfirm(false)
    const afterTarget = { value: 'tunnel:ovpnc1' }
    await findPolicySelect(page).props.onChange({ target: afterTarget })
    assert.equal(page.confirms.length, 1)
    assert.match(page.confirms[0], /ovpnc1 is down/)
    assert.equal(http.requests.filter(r => r.method === 'POST').length, 0)
    assert.equal(afterTarget.value, 'off')
  })

  await test('five catalog services render five rows, each with its own policy select and name', async () => {
    const ids = [
      ['anthropic', 'Anthropic', 'AS399358'],
      ['telegram', 'Telegram', 'AS62041'],
      ['meta', 'Meta', 'AS32934'],
      ['google', 'Google', 'AS15169'],
      ['cloudflare', 'Cloudflare', 'AS13335'],
    ]
    const http = makeHTTP()
    http.set('/api/vpn-only', {
      ...anthropicOff,
      services: ids.map(([id, name, asn]) => ({ ...baseService, id, name, asn, description: name + ' networks' })),
    })
    const page = instantiateSettings(http)
    await page.mount()

    const rows = nodes(page.render()).filter(
      n => n.type === 'div' && String(n.props?.class ?? '').split(/\s+/).includes('vpnonly-row'),
    )
    assert.equal(rows.length, 5, 'Expected one vpnonly-row per catalog service')
    rows.forEach((row, i) => {
      const [, name, asn] = ids[i]
      assert.ok(text(row).includes(name), 'Row ' + i + ' should name ' + name)
      assert.ok(text(row).includes(asn), 'Row ' + i + ' should show ' + asn)
      assert.equal(nodes(row).filter(n => n.type === 'select').length, 1, 'Row ' + i + ' should hold one policy select')
    })
  })

  console.log(`RESULT ${passes} PASS / ${failures} FAIL`)
  if (failures > 0) process.exit(1)
})()
