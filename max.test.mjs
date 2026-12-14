import assert from "node:assert/strict"
import { createHash } from "node:crypto"
import test from "node:test"
import { authorizeMax, refreshMax } from "./max.ts"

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
