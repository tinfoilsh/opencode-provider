import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import test from "node:test"
import { authorizeMax, maxAccess, refreshMax } from "./max.ts"

test("loopback login rejects unrelated callbacks, proves PKCE and rotates the refresh token", async (t) => {
  const local = globalThis.fetch
  const login = await authorizeMax()
  const url = new URL(login.url)
  assert.equal(url.origin, "https://dash.tinfoil.sh")
  const redirect = new URL(url.searchParams.get("redirect_uri"))
  assert.equal(redirect.hostname, "127.0.0.1")
  const wrong = await local(`${redirect}?state=unrelated&code=bad`)
  assert.equal(wrong.status, 400)
  const forms = []
  t.mock.method(globalThis, "fetch", async (endpoint, init) => {
    assert.equal(String(endpoint), "https://api.tinfoil.sh/oauth/token")
    forms.push(new URLSearchParams(init.body))
    return Response.json({
      access_token: `access-${forms.length}`, refresh_token: `refresh-${forms.length}`,
      token_type: "Bearer", expires_in: 900,
    })
  })
  const success = await local(`${redirect}?state=${url.searchParams.get("state")}&code=grant`)
  const token = await login.callback
  assert.equal(success.status, 200)
  assert.equal(token.access, "access-1")
  assert.equal(forms[0].get("code"), "grant")
  assert.equal(forms[0].get("client_id"), "oauthc_tinfoil_opencode")
  assert.equal(forms[0].get("redirect_uri"), redirect.href)
  assert.equal(createHash("sha256").update(forms[0].get("code_verifier")).digest("base64url"), url.searchParams.get("code_challenge"))
  const rotated = await refreshMax(token)
  assert.equal(forms[1].get("refresh_token"), "refresh-1")
  assert.equal(rotated.refresh, "refresh-2")
})

test("Kilo exchanges its own grant and simultaneous requests share a single rotation", async (t) => {
  const local = globalThis.fetch
  const { TinfoilProvider } = await import("./tinfoil.ts")
  const previous = process.env.KILO_PID
  process.env.KILO_PID = String(process.pid)
  t.after(() => {
    if (previous === undefined) delete process.env.KILO_PID
    else process.env.KILO_PID = previous
  })
  const plugin = await TinfoilProvider({ client: {} })
  t.after(() => plugin.dispose())
  assert.ok(plugin.auth.methods.some((method) => method.type === "api"))
  const login = await plugin.auth.methods.find((method) => method.type === "oauth").authorize()
  assert.equal(login.method, "auto")
  const url = new URL(login.url)
  assert.equal(url.searchParams.get("client_id"), "oauthc_tinfoil_kilo")
  const forms = []
  t.mock.method(globalThis, "fetch", async (_, init) => {
    const form = new URLSearchParams(init.body)
    assert.equal(form.get("client_id"), "oauthc_tinfoil_kilo")
    forms.push(form)
    return Response.json({
      access_token: `access-${forms.length}`, refresh_token: `refresh-${forms.length}`,
      token_type: "Bearer", expires_in: 900,
    })
  })
  await local(`${url.searchParams.get("redirect_uri")}?state=${url.searchParams.get("state")}&code=grant`)
  const grant = await login.callback()
  assert.equal(grant.type, "success")
  let current = { ...grant, type: "oauth", expires: 0 }
  const read = async () => current
  const save = async (next) => { current = next }
  const access = maxAccess("kilo", read, save)
  assert.deepEqual(await Promise.all([access(), access()]), ["access-2", "access-2"])
  assert.equal(current.refresh, "refresh-2")
  assert.equal(forms[1].get("refresh_token"), "refresh-1")
  assert.equal(await access(), "access-2")
  assert.equal(forms.length, 2)
})

test("a Kilo logout during renewal cannot repopulate credentials", async (t) => {
  let current = { type: "oauth", access: "old", refresh: "previous", expires: 0 }
  const access = maxAccess("kilo", async () => current, async (next) => { current = next })
  t.mock.method(globalThis, "fetch", async () => {
    current = undefined
    return Response.json({ access_token: "rotated", refresh_token: "next", expires_in: 900, token_type: "Bearer" })
  })
  await assert.rejects(access(), /account changed/)
  assert.equal(current, undefined)
})
