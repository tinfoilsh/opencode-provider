import assert from "node:assert/strict"
import { once } from "node:events"
import { appendFile, readFile, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { subscriptionAccess } from "../subscription.ts"

const [, , app, store] = process.argv
const initial = JSON.parse(await readFile(store, "utf8"))
let first = true
const access = subscriptionAccess(app, async () => {
  if (!first) return JSON.parse(await readFile(store, "utf8"))
  first = false
  const resume = once(process, "message")
  process.send("read")
  await resume
  return initial
}, (grant) => writeFile(store, JSON.stringify(grant)))

globalThis.fetch = async (_, init) => {
  const token = new URLSearchParams(init.body).get("refresh_token")
  await appendFile(join(process.env.XDG_DATA_HOME, "requests"), `${token}\n`)
  return Response.json({
    access_token: `${initial.access}-renewed`, refresh_token: "next", expires_in: 900, token_type: "Bearer",
  })
}
assert.equal(await access(), `${initial.access}-renewed`)
