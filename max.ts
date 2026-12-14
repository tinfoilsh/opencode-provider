import { once } from "node:events"
import { createServer } from "node:http"
import type { Credential } from "@opencode/schema/credential"
import * as oauth from "oauth4webapi"

const CLIENT = { client_id: "oauthc_tinfoil_opencode" }
const SERVER = {
  issuer: "https://api.tinfoil.sh",
  authorization_endpoint: "https://dash.tinfoil.sh/oauth/authorize",
  token_endpoint: "https://api.tinfoil.sh/oauth/token",
}
const HOST = "127.0.0.1"
const CALLBACK = "/oauth/callback"
const LOGIN_TIMEOUT_MS = 5 * 60_000
const TOKEN_TIMEOUT_MS = 15_000
const MS_PER_SECOND = 1000
export const MAX_METHOD = "tinfoil-max" as Credential.OAuth["methodID"]

function credential(tokens: oauth.TokenEndpointResponse): Credential.OAuth {
  if (!tokens.refresh_token || !tokens.expires_in || tokens.token_type !== "bearer") {
    throw new Error("Tinfoil returned an incomplete sign-in. Please sign in again.")
  }
  return {
    type: "oauth",
    methodID: MAX_METHOD,
    access: tokens.access_token,
    refresh: tokens.refresh_token,
    expires: Date.now() + tokens.expires_in * MS_PER_SECOND,
  }
}

function checkAllowance(response: Response) {
  if (response.status === 429) throw new Error("Tinfoil Max usage limit reached. Check your allowance in Billing.")
  return response
}

export async function refreshMax(current: Credential.OAuth) {
  const response = await oauth.refreshTokenGrantRequest(SERVER, CLIENT, oauth.None(), current.refresh, {
    signal: AbortSignal.timeout(TOKEN_TIMEOUT_MS),
  })
  return credential(await oauth.processRefreshTokenResponse(SERVER, CLIENT, checkAllowance(response)))
}

export async function authorizeMax() {
  const verifier = oauth.generateRandomCodeVerifier()
  const challenge = await oauth.calculatePKCECodeChallenge(verifier)
  const state = oauth.generateRandomState()
  const server = createServer()
  server.listen(0, HOST)
  await once(server, "listening")
  const address = server.address()
  if (!address || typeof address === "string") {
    server.close()
    throw new Error("Unable to start Tinfoil sign-in.")
  }
  const redirect = new URL(CALLBACK, `http://${HOST}:${address.port}`)
  const url = new URL(SERVER.authorization_endpoint)
  url.search = new URLSearchParams({
    client_id: CLIENT.client_id,
    response_type: "code",
    scope: "inference:api offline_access",
    redirect_uri: redirect.href,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
  }).toString()
  const timeout = AbortSignal.timeout(LOGIN_TIMEOUT_MS)
  const callback = new Promise<Credential.OAuth>((resolve, reject) => {
    const expire = () => {
      server.close()
      reject(new Error("Tinfoil sign-in expired. Please try again."))
    }
    timeout.addEventListener("abort", expire, { once: true })
    let consumed = false
    server.on("request", async (req, res) => {
      res.setHeader("Cache-Control", "no-store")
      res.setHeader("Referrer-Policy", "no-referrer")
      res.setHeader("Content-Type", "text/plain; charset=utf-8")
      const incoming = URL.parse(req.url ?? "/", redirect.origin)
      if (!incoming || consumed || req.method !== "GET" || req.headers.host !== redirect.host || incoming.origin !== redirect.origin ||
          incoming.pathname !== CALLBACK || incoming.searchParams.get("state") !== state) {
        res.writeHead(400).end("Invalid sign-in callback.")
        return
      }
      consumed = true
      timeout.removeEventListener("abort", expire)
      server.close()
      try {
        const params = oauth.validateAuthResponse(SERVER, CLIENT, incoming, state)
        const response = await oauth.authorizationCodeGrantRequest(SERVER, CLIENT, oauth.None(), params, redirect.href, verifier, {
          signal: AbortSignal.timeout(TOKEN_TIMEOUT_MS),
        })
        const grant = credential(await oauth.processAuthorizationCodeResponse(SERVER, CLIENT, checkAllowance(response)))
        res.end("Signed in to Tinfoil Max. You can close this tab and return to OpenCode.")
        resolve(grant)
      } catch {
        const reason = "Tinfoil sign-in failed or was canceled. Return to OpenCode and try again."
        res.writeHead(400).end(reason)
        reject(new Error(reason))
      }
    })
  })
  return {
    url: url.href,
    instructions: "Authorize OpenCode in your browser with your personal Tinfoil Max account.",
    mode: "auto" as const,
    expiresAt: Date.now() + LOGIN_TIMEOUT_MS,
    callback,
  }
}
