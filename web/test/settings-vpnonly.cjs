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

const anthropicOff = {
  runtime_known: true,
  runtime_error: '',
  ipv6_enabled: false,
  layer1_ok: false,
  layer2_active: false,
  layer2_routes: 0,
  last_error: '',
  services: [
    {
      id: 'anthropic',
      name: 'Anthropic',
      description: 'Official Anthropic IPv4 subnets (AS399358 / ARIN AP-2440)',
      asn: 'AS399358',
      cidrs: ['153.61.0.0/16', '160.79.104.0/21', '216.73.216.0/22'],
      configured: false,
      active: false,
    },
  ],
}

const anthropicActive = {
  runtime_known: true,
  runtime_error: '',
  ipv6_enabled: true,
  layer1_ok: true,
  layer2_active: true,
  layer2_routes: 3,
  last_error: '',
  services: [
    {
      ...anthropicOff.services[0],
      configured: true,
      active: true,
    },
  ],
}

const anthropicDegraded = {
  runtime_known: true,
  runtime_error: '',
  ipv6_enabled: false,
  layer1_ok: false,
  layer2_active: false,
  layer2_routes: 0,
  last_error: 'ipset create failed',
  services: [
    {
      ...anthropicOff.services[0],
      configured: true,
      active: false,
    },
  ],
}

const anthropicUnknown = {
  runtime_known: false,
  runtime_error: '[ERROR] iptables failed',
  ipv6_enabled: false,
  layer1_ok: false,
  layer2_active: false,
  layer2_routes: 0,
  last_error: '',
  services: [
    {
      ...anthropicOff.services[0],
      configured: true,
      active: false,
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
  const requests = [], held = new Set()
  const data = new Map([
    ['/api/version', { version: '1.0.0-test', commit: 'abc1234' }],
    ['/api/update/check', { update_available: false, dev: true }],
    ['/api/update/status', { in_progress: false }],
    ['/api/config', { vpn_only: { services: [] } }],
    ['/api/vpn-only', anthropicOff],
  ])
  function request(method, url, body, options) {
    const d = deferred()
    const r = { method, url, body, options, ...d, settled: false }
    requests.push(r)
    if (method === 'GET' && !held.has(url)) {
      r.settled = true
      assert.ok(data.has(url), 'Unexpected GET ' + url)
      d.resolve({ data: clone(data.get(url)) })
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
    set: (url, value) => data.set(url, clone(value)),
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

function instantiateSettings(http = makeHTTP()) {
  const filename = path.join(sourceRoot, 'components', 'SettingsTab.vue')
  const mounted = [], unmount = []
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
      Date, setTimeout, clearTimeout, confirm: () => true,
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
    x, http, render,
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

let passes = 0, failures = 0
async function test(name, fn) {
  try { await fn(); passes++; console.log('PASS ' + name) }
  catch (e) { failures++; console.error('FAIL ' + name + ': ' + (e.stack || e.message)) }
}

;(async () => {
  await test('fenced in-flight Refresh GET does not leave Refresh stuck disabled after 503 toggle failure', async () => {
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

    // Click Enable while Refresh GET is still in flight.
    const togglePromise = page.x.setVPNOnlyService('anthropic', true)
    const postReq = http.pending('/api/vpn-only', 'POST')[0]
    assert.ok(postReq, 'Expected POST /api/vpn-only')

    // Reject POST with 503 lock contention (no saved: true).
    http.reject(postReq, { response: { status: 503, data: { error: 'configuration is busy, try again' } } })
    await togglePromise

    // Resolve the stale in-flight Refresh GET afterwards (with active payload).
    http.answer(inFlightGet, anthropicActive)
    await refreshPromise

    // Refresh button MUST be re-enabled and show normal label, not stuck on '...'.
    assert.equal(page.x.vpnOnlyLoading.value, false, 'vpnOnlyLoading must be false after fenced GET + 503 POST')
    assert.equal(findRefreshButton(page).props.disabled, false, 'Refresh button must be re-enabled')
    assert.equal(text(findRefreshButton(page)), '⟳ Refresh', 'Refresh button must restore its label')
    assert.equal(page.x.vpnOnlyError.value, 'configuration is busy, try again')
    // Stale GET response must stay fenced and not overwrite vpnOnly state.
    assert.equal(page.x.vpnOnly.value.services[0].active, false)
  })

  await test('saved: true 500 apply failure refreshes status to Degraded without clearing error message', async () => {
    const http = makeHTTP()
    const page = instantiateSettings(http)
    await page.mount()

    http.set('/api/vpn-only', anthropicDegraded)
    const togglePromise = page.x.setVPNOnlyService('anthropic', true)
    const postReq = http.pending('/api/vpn-only', 'POST')[0]
    http.reject(postReq, {
      response: {
        status: 500,
        data: { error: 'configuration saved, but apply failed: ipset create failed', saved: true },
      },
    })
    await togglePromise

    assert.equal(page.x.vpnOnlyError.value, 'configuration saved, but apply failed: ipset create failed')
    assert.equal(page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0]).label, 'Degraded')
    assert.equal(page.x.showReconnectHint.value, false)
  })

  await test('successful enable shows Active badge, IPv6 warning banner, and reconnect hint', async () => {
    const http = makeHTTP()
    const page = instantiateSettings(http)
    await page.mount()

    http.set('/api/vpn-only', anthropicActive)
    const togglePromise = page.x.setVPNOnlyService('anthropic', true)
    const postReq = http.pending('/api/vpn-only', 'POST')[0]
    assert.deepEqual(clone(postReq.body), { service: 'anthropic', enabled: true })
    http.answer(postReq, { ok: true })
    await togglePromise

    const renderedText = text(page.render())
    assert.match(renderedText, /Active/)
    assert.match(renderedText, /Router IPv6 is enabled and is not blocked/)
    assert.match(renderedText, /Existing direct connections may persist until apps reconnect/)
    assert.match(renderedText, /Filter:\s*ok\s*· Main routes:\s*3\s*· IPv4 only/)
  })

  await test('runtime_known false shows Status unknown badge and never pretends Active', async () => {
    const http = makeHTTP()
    http.set('/api/vpn-only', anthropicUnknown)
    const page = instantiateSettings(http)
    await page.mount()

    assert.equal(page.x.vpnOnlyBadge(page.x.vpnOnly.value.services[0]).label, 'Status unknown')
    const renderedText = text(page.render())
    assert.match(renderedText, /Status unknown/)
    assert.match(renderedText, /Live kernel status unavailable: \[ERROR\] iptables failed/)
    assert.doesNotMatch(renderedText, /Filter:\s*ok/)
  })

  console.log(`RESULT ${passes} PASS / ${failures} FAIL`)
  if (failures > 0) process.exit(1)
})()
