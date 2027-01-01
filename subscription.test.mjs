import assert from "node:assert/strict"
import { fork } from "node:child_process"
import { createHash } from "node:crypto"
import { once } from "node:events"
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"
import test from "node:test"
import { authorizeSubscription, isExpiredTokenResponse, refreshSubscription, subscriptionAccess, subscriptionFetch } from "./subscription.ts"

function accessToken(sub) {
  return `header.${Buffer.from(JSON.stringify({ sub })).toString("base64url")}.signature`
}

for (const app of ["opencode", "kilo"]) {
  test(`${app} sessions sharing an expired login redeem it only once`, { timeout: 30_000 }, async (t) => {
    const dir = await mkdtemp(join(tmpdir(), "subscription-refresh-"))
    t.after(() => rm(dir, { recursive: true, force: true }))
    const store = join(dir, "auth.json")
    const access = accessToken("user")
    await writeFile(store, JSON.stringify({ type: "oauth", access, refresh: "old", expires: 0 }))
    const sessions = [1, 2].map(() => {
      const child = fork(new URL("./test/refresh.mjs", import.meta.url), [app, store], {
        env: { ...process.env, XDG_DATA_HOME: dir },
      })
      t.after(() => { if (child.exitCode === null) child.kill() })
      return { child, ready: once(child, "message"), exited: once(child, "exit") }
    })
    await Promise.all(sessions.map(({ ready }) => ready))
    for (const { child } of sessions) child.send("rotate")
    for (const { exited } of sessions) assert.deepEqual(await exited, [0, null])
    assert.equal(await readFile(join(dir, "requests"), "utf8"), "old\n")
    const saved = JSON.parse(await readFile(store, "utf8"))
    assert.equal(saved.refresh, "next")
    assert.equal(saved.access, `${access}-renewed`)
  })
}

test("waiting for another session never switches the requesting account", async (t) => {
  const current = { type: "oauth", access: accessToken("original"), refresh: "old", expires: 0 }
  const other = { ...current, access: accessToken("other"), refresh: "next", expires: Date.now() + 900_000 }
  let first = true
  const access = subscriptionAccess("opencode", async () => {
    if (!first) return other
    first = false
    return current
  }, async () => assert.fail("overwrote the new account"))
  t.mock.method(globalThis, "fetch", async () => assert.fail("redeemed the old token"))
  await assert.rejects(access(), /account changed/)
})

test("loopback login rejects unrelated callbacks, proves PKCE and rotates the refresh token", async (t) => {
  const local = globalThis.fetch
  const login = await authorizeSubscription()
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
  assert.equal(token.methodID, "tinfoil")
  assert.equal(token.access, "access-1")
  assert.equal(forms[0].get("code"), "grant")
  assert.equal(forms[0].get("client_id"), "oauthc_tinfoil_opencode")
  assert.equal(forms[0].get("redirect_uri"), redirect.href)
  assert.equal(createHash("sha256").update(forms[0].get("code_verifier")).digest("base64url"), url.searchParams.get("code_challenge"))
  const rotated = await refreshSubscription(token)
  assert.equal(rotated.methodID, token.methodID)
  assert.equal(forms[1].get("refresh_token"), "refresh-1")
  assert.equal(rotated.refresh, "refresh-2")
})

for (const app of ["opencode", "kilo"]) {
  test(`${app} accepts a dedicated credit key only during login`, async (t) => {
    const local = globalThis.fetch
    const { Credential } = await import("@opencode/schema/credential")
    const login = await authorizeSubscription(app)
    const url = new URL(login.url)
    assert.equal(url.searchParams.get("billing"), "choose")
    const exchange = t.mock.method(globalThis, "fetch", async (_, init) => {
      const form = new URLSearchParams(init.body)
      assert.equal(form.get("billing"), "choose")
      assert.equal(form.get("client_id"), `oauthc_tinfoil_${app}`)
      return Response.json({ token_type: "Bearer", billing: "api_credits", access_token: "tk_test_credits" })
    })
    await local(`${url.searchParams.get("redirect_uri")}?state=${url.searchParams.get("state")}&code=grant`)
    const grant = Credential.OAuth.make(await login.callback)
    assert.equal(grant.access, "tk_test_credits")
    assert.equal(grant.refresh, "")
    assert.ok(grant.expires > Date.now())
    await assert.rejects(refreshSubscription(grant, app), /API key expired/)
    assert.equal(exchange.mock.callCount(), 1)
  })
}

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
    if (form.get("code") === "credits") {
      return Response.json({ token_type: "Bearer", billing: "api_credits", access_token: "tk_test_kilo" })
    }
    forms.push(form)
    return Response.json({
      access_token: `access-${forms.length}`, refresh_token: `refresh-${forms.length}`,
      token_type: "Bearer", expires_in: 900,
    })
  })
  await local(`${url.searchParams.get("redirect_uri")}?state=${url.searchParams.get("state")}&code=grant`)
  const grant = await login.callback()
  assert.equal(grant.type, "success")
  const creditLogin = await plugin.auth.methods.find((method) => method.type === "oauth").authorize()
  const creditUrl = new URL(creditLogin.url)
  await local(`${creditUrl.searchParams.get("redirect_uri")}?state=${creditUrl.searchParams.get("state")}&code=credits`)
  assert.deepEqual(await creditLogin.callback(), { type: "success", key: "tk_test_kilo" })
  let current = { ...grant, type: "oauth", expires: 0 }
  const read = async () => current
  const save = async (next) => { current = next }
  const access = subscriptionAccess("kilo", read, save)
  assert.deepEqual(await Promise.all([access(), access()]), ["access-2", "access-2"])
  assert.equal(current.refresh, "refresh-2")
  assert.equal(forms[1].get("refresh_token"), "refresh-1")
  assert.equal(await access(), "access-2")
  assert.equal(forms.length, 2)
})

test("a Kilo logout during renewal cannot repopulate credentials", async (t) => {
  let current = { type: "oauth", access: "old", refresh: "previous", expires: 0 }
  const access = subscriptionAccess("kilo", async () => current, async (next) => { current = next })
  t.mock.method(globalThis, "fetch", async () => {
    current = undefined
    return Response.json({ access_token: "rotated", refresh_token: "next", expires_in: 900, token_type: "Bearer" })
  })
  await assert.rejects(access(), /account changed/)
  assert.equal(current, undefined)
})

test("a renewal Tinfoil rejects asks for a new sign-in", async (t) => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ error: "invalid_grant" }, { status: 400 }))
  const grant = { type: "oauth", access: accessToken("user"), refresh: "revoked", expires: 0 }
  await assert.rejects(refreshSubscription(grant, "kilo"), /^Error: Tinfoil sign-in ended \(invalid_grant\)\. Sign in to Tinfoil again\.$/)
})

test("a 429 renewal includes the reset time from resets_at or Retry-After", async (t) => {
  const grant = { type: "oauth", access: accessToken("user"), refresh: "active", expires: 0 }
  t.mock.method(Date, "now", () => Date.parse("2026-12-25T15:30:00Z"))
  let nextResponse = () => Response.json(
    { error: "temporarily_unavailable", resets_at: "2026-12-25T17:45:00Z" },
    { status: 429, headers: { "Retry-After": "60" } },
  )
  t.mock.method(globalThis, "fetch", async () => nextResponse())

  await assert.rejects(
    refreshSubscription(grant),
    /^Error: Tinfoil subscription usage limit reached\. Resets in 2h 15m \(2026-12-25 17:45 UTC\)\. Check your allowance in Billing\.$/,
  )

  nextResponse = () => new Response("rate limited", {
    status: 429,
    headers: { "Retry-After": "1800" },
  })
  await assert.rejects(
    refreshSubscription(grant),
    /^Error: Tinfoil subscription usage limit reached\. Resets in 30m \(2026-12-25 16:00 UTC\)\. Check your allowance in Billing\.$/,
  )

  nextResponse = () => new Response("", { status: 429 })
  await assert.rejects(
    refreshSubscription(grant),
    /^Error: Tinfoil subscription usage limit reached\. Check your allowance in Billing\.$/,
  )
})

test("a 429 during browser authorization preserves the reset time", async (t) => {
  const local = globalThis.fetch
  t.mock.method(Date, "now", () => Date.parse("2026-12-25T15:30:00Z"))
  const login = await authorizeSubscription()
  const url = new URL(login.url)
  t.mock.method(globalThis, "fetch", async () => Response.json(
    { error: "temporarily_unavailable", resets_at: "2026-12-25T17:45:00Z" },
    { status: 429 },
  ))
  const expected = "Tinfoil subscription usage limit reached. Resets in 2h 15m (2026-12-25 17:45 UTC). Check your allowance in Billing."
  const [browser, rejection] = await Promise.all([
    local(`${url.searchParams.get("redirect_uri")}?state=${url.searchParams.get("state")}&code=grant`),
    login.callback.then(() => undefined, (error) => error),
  ])
  assert.equal(browser.status, 429)
  assert.equal(await browser.text(), expected)
  assert.equal(rejection?.message, expected)
})

test("OpenCode 2 setup uses the Kilo client when KILO_PID matches this process", async (t) => {
  const local = globalThis.fetch
  const { default: plugin } = await import("./tinfoil.ts")
  const previous = process.env.KILO_PID
  process.env.KILO_PID = String(process.pid)
  t.after(() => {
    if (previous === undefined) delete process.env.KILO_PID
    else process.env.KILO_PID = previous
  })
  let registered
  const dispose = await plugin.setup({
    integration: {
      async transform(fn) {
        fn({
          get: (id) => (id === "tinfoil" ? { id } : undefined),
          method: {
            update(config) {
              registered = config
            },
          },
        })
      },
    },
    aisdk: { async hook() {} },
    session: { async hook() {} },
    provider: { async transform() {} },
    model: { async transform() {} },
  })
  t.after(() => dispose())
  assert.ok(registered)
  assert.equal(registered.integrationID, "tinfoil")
  assert.deepEqual(registered.method, { type: "oauth", id: "tinfoil", label: "Sign in with Tinfoil" })
  const login = await registered.authorize()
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
  const beforeGrant = Date.now()
  await local(`${url.searchParams.get("redirect_uri")}?state=${url.searchParams.get("state")}&code=grant`)
  const grant = await login.callback
  const afterGrant = Date.now()
  const rotated = await registered.refresh(grant)
  assert.equal(grant.methodID, registered.method.id)
  assert.ok(grant.expires >= beforeGrant + 840_000 && grant.expires <= afterGrant + 840_000)
  assert.equal(rotated.methodID, registered.method.id)
  assert.equal(rotated.refresh, "refresh-2")
  assert.equal(forms.length, 2)
  const shared = await Promise.all([registered.refresh(rotated), registered.refresh(rotated)])
  assert.deepEqual(shared[0], shared[1])
  assert.equal(forms.length, 3)
})

test("guarded fetch refreshes an unexpired subscription token once on 401 token_expired and retries", async (t) => {
  assert.equal(await isExpiredTokenResponse(Response.json({ error: { code: "token_expired" } }, { status: 401 })), true)
  assert.equal(await isExpiredTokenResponse(Response.json({ error: { code: "invalid_api_key" } }, { status: 401 })), false)
  assert.equal(await isExpiredTokenResponse(Response.json({ error: { code: "token_expired" } }, { status: 429 })), false)

  const dir = await mkdtemp(join(tmpdir(), "subscription-force-"))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const previousXdg = process.env.XDG_DATA_HOME
  process.env.XDG_DATA_HOME = dir
  t.after(() => {
    if (previousXdg === undefined) delete process.env.XDG_DATA_HOME
    else process.env.XDG_DATA_HOME = previousXdg
  })
  const initialAccess = accessToken("user")
  const freshAccess = `${initialAccess}-fresh`
  let current = { type: "oauth", access: initialAccess, refresh: "refresh-1", expires: Date.now() + 600_000 }
  const tokenCalls = []
  t.mock.method(globalThis, "fetch", async (endpoint, init) => {
    assert.equal(String(endpoint), "https://api.tinfoil.sh/oauth/token")
    tokenCalls.push(new URLSearchParams(init.body).get("refresh_token"))
    return Response.json({
      access_token: tokenCalls.length === 1 ? freshAccess : `${freshAccess}-${tokenCalls.length}`,
      refresh_token: `refresh-${tokenCalls.length + 1}`,
      token_type: "Bearer",
      expires_in: 900,
    })
  })
  const access = subscriptionAccess("opencode", async () => current, async (next) => { current = next })
  const seenAuth = []
  let releaseSecond401
  const firstRetried = new Promise((resolve) => { releaseSecond401 = resolve })
  let callIndex = 0
  const send = async (_input, init) => {
    const index = ++callIndex
    const auth = new Headers(init?.headers).get("Authorization")
    seenAuth.push(auth)
    if (auth === `Bearer ${initialAccess}`) {
      if (index === 2) await firstRetried
      return Response.json({ error: { type: "authentication_error", code: "token_expired", message: "Access token expired." } }, { status: 401 })
    }
    releaseSecond401()
    return Response.json({ id: "ok" }, { status: 200 })
  }
  const guarded = subscriptionFetch(send, () => access, (error) => new Error(String(error)))
  const requestInit = {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ model: "gpt-oss-120b", messages: [] }),
  }
  const [first, second] = await Promise.all([
    guarded("https://inference.tinfoil.sh/v1/chat/completions", requestInit),
    guarded("https://inference.tinfoil.sh/v1/chat/completions", requestInit),
  ])
  assert.equal(first.status, 200)
  assert.equal(second.status, 200)
  assert.deepEqual(await first.json(), { id: "ok" })
  assert.deepEqual(await second.json(), { id: "ok" })
  assert.deepEqual(seenAuth.filter((auth) => auth === `Bearer ${initialAccess}`).length, 2)
  assert.deepEqual(seenAuth.filter((auth) => auth === `Bearer ${freshAccess}`).length, 2)
  assert.deepEqual(tokenCalls, ["refresh-1"])
  assert.equal(current.refresh, "refresh-2")
})
