const assert = require("node:assert/strict")
const fs = require("node:fs")
const vm = require("node:vm")

const source = fs.readFileSync("assets/js/settings.js", "utf8")
const start = source.indexOf("// Opens an account's OpenPGP dialog")
assert.notEqual(start, -1, "settings.js does not open the OpenPGP dialog")
const listener = source.slice(start, source.indexOf("\n})\n", start) + 4)

let settled
const opened = []
vm.runInContext(listener, vm.createContext({
  document: {addEventListener: (name, fn) => { assert.equal(name, "htmx:afterSettle"); settled = fn }},
  window: {templ: {dialog: {open: id => opened.push(id)}}},
  setTimeout: fn => fn(),
}))

settled({target: {querySelector: () => null}})
assert.deepEqual(opened, [])
settled({target: {querySelector: selector => selector === "#account-pgp-dialog" ? {} : null}})
assert.deepEqual(opened, ["account-pgp-dialog"])
console.log("OpenPGP settings dialog opening: ok")
