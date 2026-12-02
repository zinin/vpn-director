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

async function flush() {
  await new Promise(resolve => setImmediate(resolve))
}

function makeHTTP(initialClients) {
  const requests = []
  const data = new Map([
    ['/api/clients', { clients: clone(initialClients) }],
    ['/api/platform', {
      platform: 'merlin',
      arch: 'arm64',
      password_file: '/etc/shadow',
      lan_ifaces: ['br0'],
      wan_if: 'eth0',
      tunnels: [{ id: 'wgc1', iface: 'wgc1', type: 'wireguard', connected: true, description: 'Germany' }],
    }],
  ])
  let nextPostError = null

  function request(method, url, body, options) {
    const rec = { method, url, body: body === undefined ? undefined : clone(body), options }
    requests.push(rec)
    if (method === 'GET') {
      assert.ok(data.has(url), 'Unexpected GET ' + url)
      return Promise.resolve({ data: clone(data.get(url)) })
    }
    if (nextPostError) {
      const err = nextPostError
      nextPostError = null
      return Promise.reject(err)
    }
    return Promise.resolve({ data: { ok: true } })
  }

  const http = {
    get: (url, options) => request('GET', url, undefined, options),
    post: (url, body, options) => request('POST', url, body, options),
    delete: (url, options) => request('DELETE', url, undefined, options),
    interceptors: { response: { use: () => {} } },
  }

  return {
    http,
    requests,
    setClients: clients => data.set('/api/clients', { clients: clone(clients) }),
    failNextPost: err => { nextPostError = err },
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
    if (ts.isVariableStatement(statement)) for (const decl of statement.declarationList.declarations) add(decl.name)
    if (ts.isFunctionDeclaration(statement) && statement.name) add(statement.name)
    if (ts.isImportDeclaration(statement) && statement.importClause && !statement.importClause.isTypeOnly) {
      const clause = statement.importClause
      if (clause.name) add(clause.name)
      if (clause.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) add(clause.namedBindings.name)
        else for (const el of clause.namedBindings.elements) if (!el.isTypeOnly) add(el.name)
      }
    }
  }
  return names
}

function mountClientsTab(http) {
  const mounted = []
  const alerts = []
  const cache = new Map()
  const vnode = (type, props, children) => ({ type, props: props ?? {}, children })
  const isRef = v => v && v.__v_isRef === true
  const unref = v => (isRef(v) ? v.value : v)
  const vue = {
    ...vueRuntime,
    ref: value => ({ __v_isRef: true, value }),
    computed: fn => ({ __v_isRef: true, get value() { return fn() } }),
    unref,
    isRef,
    onMounted: fn => mounted.push(fn),
    openBlock: () => {},
    createElementBlock: vnode,
    createElementVNode: vnode,
    createVNode: vnode,
    createBlock: vnode,
    createTextVNode: text => vnode('#text', {}, text),
    createCommentVNode: () => vnode('#comment', {}, ''),
    withDirectives: node => node,
    renderList: (list, fn) => (Array.isArray(list) ? list.map(fn) : []),
    Fragment: 'Fragment',
  }

  let currentDir = path.join(sourceRoot, 'components')
  const makeContext = () => ({
    exports: {},
    require: name => {
      if (name === 'vue') return vue
      if (name === 'axios') return { default: { create: () => http.http } }
      const resolved = path.resolve(currentDir, name)
      const file = resolved.endsWith('.ts') ? resolved : resolved + '.ts'
      if (cache.has(file)) return cache.get(file)
      const prev = currentDir
      currentDir = path.dirname(file)
      const ctx = makeContext()
      try {
        vm.runInNewContext(ts.transpileModule(fs.readFileSync(file, 'utf8'), { compilerOptions }).outputText, ctx, { filename: file })
      } finally {
        currentDir = prev
      }
      cache.set(file, ctx.exports)
      return ctx.exports
    },
    alert: msg => alerts.push(msg),
    confirm: () => true,
  })

  const filename = path.join(sourceRoot, 'components', 'ClientsTab.vue')
  const source = fs.readFileSync(filename, 'utf8')
  const script = source.match(/<script setup lang="ts">([\s\S]*?)<\/script>/)[1]
  const template = source.match(/<template>([\s\S]*)<\/template>/)[1]
  const ctx = makeContext()
  const exposed = bindingNames(script)
  vm.runInNewContext(
    ts.transpileModule(script + '\nexport const __testBindings = {' + exposed.join(',') + '}', { compilerOptions }).outputText,
    ctx,
    { filename },
  )
  const bindings = ctx.exports.__testBindings
  const compiled = compileTemplate({ source: template, filename, id: 'clients-self-control-test' })
  assert.deepEqual(compiled.errors, [], 'ClientsTab template must compile')
  const renderCtx = { exports: {}, require: name => { assert.equal(name, 'vue'); return vue } }
  vm.runInNewContext(ts.transpileModule(compiled.code, { compilerOptions }).outputText, renderCtx, { filename: filename + ':template' })
  const scope = new Proxy(bindings, { get: (target, key) => unref(target[key]) })
  const render = () => renderCtx.exports.render(scope, [])

  return {
    bindings,
    alerts,
    render,
    mount: async () => {
      for (const fn of mounted) await fn()
      await flush()
    },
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

function tableRows(page) {
  return nodes(page.render()).filter(n => n.type === 'tr').slice(1)
}

function rowCheckbox(row) {
  return nodes(row).find(n => n.type === 'input' && n.props.type === 'checkbox')
}

async function testEligibilityAndRendering() {
  const initial = [
    { ip: '192.168.50.10', route: 'xray', paused: false, self_control: false },
    { ip: '192.168.50.20/32', route: 'wgc1', paused: false, self_control: true },
    { ip: '192.168.50.0/24', route: 'xray', paused: false, self_control: false },
    { ip: '192.168.50.30', route: 'main', paused: false, self_control: false },
    { ip: '8.8.8.8', route: 'xray', paused: false, self_control: false },
  ]
  const http = makeHTTP(initial)
  const page = mountClientsTab(http)
  await page.mount()

  const headers = nodes(page.render()).filter(n => n.type === 'th').map(text)
  assert.ok(headers.includes('Self-Control'), 'Clients table must include Self-Control header, got: ' + headers.join(', '))

  const rows = tableRows(page)
  assert.equal(rows.length, 5)

  const cb0 = rowCheckbox(rows[0])
  assert.ok(cb0, '192.168.50.10 on xray must render a checkbox')
  assert.equal(cb0.props.checked, false)

  const cb1 = rowCheckbox(rows[1])
  assert.ok(cb1, '192.168.50.20/32 on wgc1 must render a checkbox')
  assert.equal(cb1.props.checked, true)

  assert.equal(rowCheckbox(rows[2]), undefined, 'subnet 192.168.50.0/24 must not render a checkbox')
  assert.match(text(rows[2]), /—/)

  assert.equal(rowCheckbox(rows[3]), undefined, 'main client must not render a checkbox')
  assert.match(text(rows[3]), /—/)

  assert.equal(rowCheckbox(rows[4]), undefined, 'non-private IP 8.8.8.8 must not render a checkbox')
  assert.match(text(rows[4]), /—/)
}

async function testToggleSuccessAndReload() {
  const initial = [
    { ip: '192.168.50.10', route: 'xray', paused: false, self_control: false },
  ]
  const http = makeHTTP(initial)
  const page = mountClientsTab(http)
  await page.mount()

  const cb = rowCheckbox(tableRows(page)[0])
  assert.ok(cb && typeof cb.props.onChange === 'function')

  http.setClients([{ ip: '192.168.50.10', route: 'xray', paused: false, self_control: true }])
  const target = { checked: true }
  await cb.props.onChange({ target })
  await flush()

  const posts = http.requests.filter(r => r.method === 'POST' && r.url === '/api/clients/self-control')
  assert.equal(posts.length, 1)
  assert.deepEqual(posts[0].body, { ip: '192.168.50.10', enabled: true })

  const updatedCb = rowCheckbox(tableRows(page)[0])
  assert.equal(updatedCb.props.checked, true)
  assert.equal(page.alerts.length, 0)
}

async function testToggleErrorAlertsAndResets() {
  const initial = [
    { ip: '192.168.50.10', route: 'xray', paused: false, self_control: false },
  ]
  const http = makeHTTP(initial)
  const page = mountClientsTab(http)
  await page.mount()

  const cb = rowCheckbox(tableRows(page)[0])
  const getCountBefore = http.requests.filter(r => r.method === 'GET' && r.url === '/api/clients').length
  http.failNextPost({ response: { status: 404, data: { error: 'client not found' } } })

  const target = { checked: true }
  await cb.props.onChange({ target })
  await flush()

  assert.equal(page.alerts.length, 1)
  assert.match(page.alerts[0], /client not found/)
  assert.equal(target.checked, false, 'checkbox must reset on error')
  const getCountAfter = http.requests.filter(r => r.method === 'GET' && r.url === '/api/clients').length
  assert.equal(getCountAfter, getCountBefore + 1, '404 must reload clients list')
}

;(async () => {
  let passes = 0
  let failures = 0
  for (const [name, fn] of [
    ['eligibility and rendering', testEligibilityAndRendering],
    ['toggle calls API and reloads', testToggleSuccessAndReload],
    ['toggle error alerts, resets, and reloads on 404', testToggleErrorAlertsAndResets],
  ]) {
    try {
      await fn()
      passes++
      console.log('PASS ' + name)
    } catch (e) {
      failures++
      console.error('FAIL ' + name + ': ' + e.message)
    }
  }
  console.log(`RESULT ${passes} PASS / ${failures} FAIL`)
  process.exitCode = failures ? 1 : 0
})()
