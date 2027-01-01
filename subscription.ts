import { once } from "node:events"
import { mkdir } from "node:fs/promises"
import { createServer } from "node:http"
import { homedir } from "node:os"
import { join } from "node:path"
import type { Credential } from "@opencode/schema/credential"
import * as oauth from "oauth4webapi"
import { lock } from "proper-lockfile"

const CLIENTS = {
  opencode: { client_id: "oauthc_tinfoil_opencode", name: "OpenCode" },
  kilo: { client_id: "oauthc_tinfoil_kilo", name: "Kilo Code" },
}
type App = keyof typeof CLIENTS
type Grant = Pick<Credential.OAuth, "access" | "refresh" | "expires" | "type">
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
const HTTP_UNAUTHORIZED = 401
const HTTP_TOO_MANY_REQUESTS = 429
const TOKEN_EXPIRED_CODE = "token_expired"
const SECONDS_PER_MINUTE = 60
const MINUTES_PER_HOUR = 60
const MINUTES_PER_DAY = 24 * MINUTES_PER_HOUR
const ISO_UTC_MINUTES_LENGTH = 16
export const PROVIDER_ID = "tinfoil"
export const SUBSCRIPTION_METHOD = PROVIDER_ID as Credential.OAuth["methodID"]

const BILLING_CHOICE = "choose"
const CREDIT_BILLING = "api_credits"
const API_KEY_PREFIX = "tk_"
const NO_EXPIRATION = Date.parse("9999-12-31T23:59:59Z")
const EXPIRY_HEADROOM_MS = SECONDS_PER_MINUTE * MS_PER_SECOND
const refreshes = new Map<string, Promise<Credential.OAuth>>()

function subscriptionExpiry(expiresInSeconds: number): number {
  const lifetimeMs = expiresInSeconds * MS_PER_SECOND
  const headroomMs = Math.min(EXPIRY_HEADROOM_MS, Math.floor(lifetimeMs / 2))
  return Date.now() + lifetimeMs - headroomMs
}

function loginCredential(tokens: oauth.TokenEndpointResponse): Credential.OAuth {
  if (tokens.billing !== CREDIT_BILLING) return credential(tokens)
  if (tokens.token_type !== "bearer" || !tokens.access_token.startsWith(API_KEY_PREFIX) ||
    tokens.refresh_token !== undefined || (tokens.expires_in !== undefined && tokens.expires_in <= 0)) {
    throw new Error("Invalid Tinfoil API credit grant.")
  }
  return {
    type: "oauth", methodID: SUBSCRIPTION_METHOD, access: tokens.access_token, refresh: "",
    expires: tokens.expires_in === undefined ? NO_EXPIRATION : Date.now() + tokens.expires_in * MS_PER_SECOND,
  }
}

function credential(tokens: oauth.TokenEndpointResponse): Credential.OAuth {
  if (tokens.access_token.startsWith(API_KEY_PREFIX) || !tokens.refresh_token || !tokens.expires_in || tokens.token_type !== "bearer") {
    throw new Error("Tinfoil returned an incomplete sign-in. Please sign in again.")
  }
  return {
    type: "oauth",
    methodID: SUBSCRIPTION_METHOD,
    access: tokens.access_token,
    refresh: tokens.refresh_token,
    expires: subscriptionExpiry(tokens.expires_in),
  }
}

function formatDuration(remainingMs: number): string {
  const totalSeconds = Math.max(1, Math.ceil(remainingMs / MS_PER_SECOND))
  if (totalSeconds < SECONDS_PER_MINUTE) return `${totalSeconds}s`
  const totalMinutes = Math.ceil(totalSeconds / SECONDS_PER_MINUTE)
  const days = Math.floor(totalMinutes / MINUTES_PER_DAY)
  const hours = Math.floor((totalMinutes % MINUTES_PER_DAY) / MINUTES_PER_HOUR)
  const minutes = totalMinutes % MINUTES_PER_HOUR
  if (days > 0) return hours > 0 ? `${days}d ${hours}h` : `${days}d`
  if (hours > 0) return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`
  return `${minutes}m`
}

function formatResetUtc(date: Date): string {
  return `${date.toISOString().slice(0, ISO_UTC_MINUTES_LENGTH).replace("T", " ")} UTC`
}

async function parseResetTime(response: Response): Promise<Date | undefined> {
  try {
    const body = (await response.json()) as { resets_at?: unknown } | null
    if (body && typeof body.resets_at === "string") {
      const parsed = Date.parse(body.resets_at)
      if (Number.isFinite(parsed)) return new Date(parsed)
    }
  } catch {
    // Fall back to Retry-After header when the body is empty or not JSON.
  }
  const retryAfter = response.headers.get("retry-after")?.trim()
  if (!retryAfter) return undefined
  if (/^\d+$/.test(retryAfter)) {
    const seconds = Number(retryAfter)
    if (Number.isFinite(seconds)) return new Date(Date.now() + seconds * MS_PER_SECOND)
  }
  const parsed = Date.parse(retryAfter)
  return Number.isFinite(parsed) ? new Date(parsed) : undefined
}

class AllowanceError extends Error {}

async function checkAllowance(response: Response) {
  if (response.status !== HTTP_TOO_MANY_REQUESTS) return response
  const resetAt = await parseResetTime(response)
  if (!resetAt) {
    throw new AllowanceError("Tinfoil subscription usage limit reached. Check your allowance in Billing.")
  }
  const remainingMs = resetAt.getTime() - Date.now()
  const utc = formatResetUtc(resetAt)
  const when = remainingMs > 0 ? `in ${formatDuration(remainingMs)} (${utc})` : `at ${utc}`
  throw new AllowanceError(`Tinfoil subscription usage limit reached. Resets ${when}. Check your allowance in Billing.`)
}

export async function isExpiredTokenResponse(response: Response): Promise<boolean> {
  if (response.status !== HTTP_UNAUTHORIZED) return false
  try {
    const body = (await response.clone().json()) as { error?: { code?: unknown } } | null
    return body?.error?.code === TOKEN_EXPIRED_CODE
  } catch {
    return false
  }
}

export async function refreshSubscription(current: Grant, app: App = "opencode") {
  if (!current.refresh) throw new Error("Tinfoil API key expired. Sign in to Tinfoil again.")
  const key = `${app}:${current.refresh}`
  let pending = refreshes.get(key)
  if (!pending) {
    const client = CLIENTS[app]
    pending = (async () => {
      const response = await oauth.refreshTokenGrantRequest(SERVER, client, oauth.None(), current.refresh, {
        signal: AbortSignal.timeout(TOKEN_TIMEOUT_MS),
      })
      try {
        return credential(await oauth.processRefreshTokenResponse(SERVER, client, await checkAllowance(response)))
      } catch (error) {
        if (!(error instanceof oauth.ResponseBodyError)) throw error
        throw new Error(`Tinfoil sign-in ended (${error.error}). Sign in to Tinfoil again.`, { cause: error })
      }
    })().finally(() => refreshes.delete(key))
    refreshes.set(key, pending)
  }
  return pending
}

export async function authorizeSubscription(app: App = "opencode") {
  const client = CLIENTS[app]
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
    client_id: client.client_id,
    response_type: "code",
    billing: BILLING_CHOICE,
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
        const params = oauth.validateAuthResponse(SERVER, client, incoming, state)
        const response = await oauth.authorizationCodeGrantRequest(SERVER, client, oauth.None(), params, redirect.href, verifier, {
          additionalParameters: { billing: BILLING_CHOICE },
          signal: AbortSignal.timeout(TOKEN_TIMEOUT_MS),
        })
        const grant = loginCredential(await oauth.processAuthorizationCodeResponse(SERVER, client, await checkAllowance(response)))
        res.end(`Signed in to Tinfoil. You can close this tab and return to ${client.name}.`)
        resolve(grant)
      } catch (error) {
        if (error instanceof AllowanceError) {
          res.writeHead(HTTP_TOO_MANY_REQUESTS).end(error.message)
          reject(error)
          return
        }
        const reason = `Tinfoil sign-in failed or was canceled. Return to ${client.name} and try again.`
        res.writeHead(400).end(reason)
        reject(new Error(reason))
      }
    })
  })
  return {
    url: url.href,
    instructions: `Choose how to pay for ${client.name} in your browser and approve access.`,
    mode: "auto" as const,
    expiresAt: Date.now() + LOGIN_TIMEOUT_MS,
    callback,
  }
}

const RENEW_BEFORE_MS = 30_000
const LOCK_RETRIES = { retries: 40, minTimeout: 50, maxTimeout: 500 }
const LOCK_STALE_MS = TOKEN_TIMEOUT_MS * 2
const ACCOUNT_CHANGED = "Tinfoil account changed during renewal."
const rotations = new Map<string, Promise<Grant>>()

// Only compare identities across a peer's rotation. The router authenticates the token.
function subject(access: string): string | undefined {
  const payload = access.split(".")[1]
  if (!payload) return
  try {
    const { sub } = JSON.parse(Buffer.from(payload, "base64url").toString())
    if (typeof sub === "string") return sub
  } catch {
    return
  }
}

async function rotate(
  app: App,
  current: Grant,
  read: () => Promise<Grant | undefined>,
  save: (grant: Grant) => Promise<void>,
) {
  const data = process.env.XDG_DATA_HOME || join(homedir(), ".local", "share")
  await mkdir(data, { recursive: true, mode: 0o700 })
  const ownership = new AbortController()
  // All running plugin versions must use one lock for the single-use refresh token.
  const release = await lock(join(data, `tinfoil-${app}-max`), {
    realpath: false, retries: LOCK_RETRIES, stale: LOCK_STALE_MS,
    onCompromised: (error) => ownership.abort(error),
  })
  try {
    // A second process may have saved the next grant while we were waiting.
    // Replaying the old refresh token would revoke that grant too.
    const latest = await read()
    ownership.signal.throwIfAborted()
    if (!latest) throw new Error(ACCOUNT_CHANGED)
    if (latest.refresh !== current.refresh) {
      const user = subject(current.access)
      if (!user || user !== subject(latest.access) || latest.expires <= Date.now()) throw new Error(ACCOUNT_CHANGED)
      return latest
    }
    const { access, refresh, expires } = await refreshSubscription(latest, app)
    if ((await read())?.refresh !== current.refresh) throw new Error(ACCOUNT_CHANGED)
    ownership.signal.throwIfAborted()
    const next: Grant = { type: "oauth", access, refresh, expires }
    await save(next)
    return next
  } finally {
    if (!ownership.signal.aborted) await release()
  }
}

// The legacy plugin host stores credentials but delegates renewal to the
// provider. A refresh token can be exchanged only once across concurrent calls.
export function subscriptionAccess(
  app: App,
  read: () => Promise<Grant | undefined>,
  save: (grant: Grant) => Promise<void>,
) {
  return async (rejected?: string) => {
    const current = await read()
    if (!current) throw new Error("Tinfoil is no longer connected.")
    if ((!rejected || current.access !== rejected || !current.refresh) && current.expires > Date.now() + RENEW_BEFORE_MS) {
      return current.access
    }
    const key = current.refresh
    let rotation = rotations.get(key)
    if (!rotation) {
      rotation = rotate(app, current, read, save).finally(() => rotations.delete(key))
      rotations.set(key, rotation)
    }
    const renewed = await rotation
    if ((await read())?.refresh !== renewed.refresh) throw new Error(ACCOUNT_CHANGED)
    return renewed.access
  }
}

export function subscriptionFetch(
  send: typeof fetch,
  resolveAccess: () => ReturnType<typeof subscriptionAccess> | undefined,
  mapAccessError: (error: unknown) => Error,
): typeof fetch {
  return async (input, init) => {
    const access = resolveAccess()
    if (!access) return send(input, init)
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined))
    const resolveToken = async (rejected?: string) => {
      try {
        return await access(rejected)
      } catch (error) {
        throw mapAccessError(error)
      }
    }
    const token = await resolveToken()
    headers.set("Authorization", `Bearer ${token}`)
    const response = await send(input, { ...init, headers })
    if (!(input instanceof Request) && !(init?.body instanceof ReadableStream) && await isExpiredTokenResponse(response)) {
      headers.set("Authorization", `Bearer ${await resolveToken(token)}`)
      return send(input, { ...init, headers })
    }
    return response
  }
}
