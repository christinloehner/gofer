const assert = require("node:assert/strict")
const fs = require("node:fs")
const vm = require("node:vm")

const source = fs.readFileSync("assets/js/app.js", "utf8")
const skipField = source.slice(source.indexOf("function _composeSkipsField"), source.indexOf("// syncComposeOneTimeFrom"))
const updateMode = source.slice(source.indexOf("function updateComposePGPMode"), source.indexOf("// _composeEaseHeight"))
const requests = []
const ctx = vm.createContext({
  encodeURIComponent,
  fetch(url) {
    return new Promise(resolve => requests.push({url, resolve}))
  },
})
vm.runInContext(skipField + updateMode, ctx)

const checkbox = {name: "pgp_sign", checked: false}
const manual = {}
const always = {}
const row = {
  dataset: {},
  querySelector(selector) {
    return selector === "[data-compose-pgp-manual]" ? manual : selector === "[data-compose-pgp-always]" ? always : checkbox
  },
}
const form = {querySelector: () => row}
const tick = () => new Promise(resolve => setImmediate(resolve))

async function run() {
  assert.equal(ctx._composeSkipsField(form, checkbox), true)
  checkbox.checked = true
  assert.equal(ctx._composeSkipsField(form, checkbox), false)

  ctx.updateComposePGPMode(form, "first")
  ctx.updateComposePGPMode(form, "second")
  assert.equal(requests[1].url, "/api/accounts/second/pgp/mode")
  requests[1].resolve({ok: true, json: async () => ({mode: "always"})})
  await tick()
  assert.equal(manual.hidden, true)
  assert.equal(always.hidden, false)

  requests[0].resolve({ok: true, json: async () => ({mode: "manual"})})
  await tick()
  assert.equal(manual.hidden, true, "stale response changed the current account")
  assert.equal(always.hidden, false)

  ctx.updateComposePGPMode(form, "third")
  requests[2].resolve({ok: true, json: async () => ({mode: "off"})})
  await tick()
  assert.equal(manual.hidden, false, "an explicit request remains visible for correction")
  assert.equal(always.hidden, true)
  console.log("compose OpenPGP signing controls: ok")
}

run().catch(error => {
  console.error(error)
  process.exitCode = 1
})
