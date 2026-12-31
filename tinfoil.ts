// Types only; opencode injects the real runtime. Kept as a peer dependency so
// the plugin tracks whatever opencode version the user already has.
import type { Plugin, PluginModule } from "@opencode-ai/plugin"
import type { Plugin as PluginV2 } from "@opencode/plugin/promise/plugin"
// Load the SDK inside the factory so its evaluation overlaps OpenCode startup.
import type { RouterHTTPClient } from "tinfoil"
import { randomUUID } from "node:crypto"
import { mkdir, readFile, rename, writeFile } from "node:fs/promises"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { authorizeSubscription, isExpiredTokenResponse, PROVIDER_ID, refreshSubscription, subscriptionAccess, SUBSCRIPTION_METHOD } from "./subscription.ts"

/**
 * Tinfoil provider for opencode.
 *
 * opencode already knows the `tinfoil` provider and its models through
 * models.dev, so this plugin does not introduce a provider — it upgrades the
 * transport of the one that is already there. The `tinfoil` SDK verifies the
 * enclave's attestation document and its Sigstore-signed code release in
 * process, then pins every connection to the attested TLS key. No local
 * proxy, and no base URL, API key, or model list in opencode.json.
 *
 * Not a full external verifier (no independent AMD signature-chain check);
 * for that use github.com/tinfoilsh/tinfoil-cli.
 *
 * See README.md for setup.
 */

const SIGN_IN = "Sign in with Tinfoil"
const HELP_URL = "https://tinfoil.sh/coding-agents"
const BLOCKED_REQUEST = "Tinfoil: refusing to send this request."

/** Hosts whose requests may be retargeted at the attested enclave. */
const TINFOIL_HOST = /(^|\.)tinfoil\.sh$/

/**
 * Where OpenCode, 1.x and 2, is told the Tinfoil provider lives. `.invalid` can
 * never resolve (RFC 6761), so a Tinfoil request that reaches the network
 * without passing through `guardedFetch` — which is the only thing that
 * retargets it — fails at DNS, before the API key or the prompt leave the
 * machine.
 */
const SENTINEL_HOST = "enclave.tinfoil.invalid"
const SENTINEL_BASE_URL = `https://${SENTINEL_HOST}/v1`

/**
 * The model package for Tinfoil models on OpenCode 2. Not the bare
 * `aisdk:@ai-sdk/openai-compatible`: OpenCode 2 rewrites that package to its
 * native transport whenever the user's config has a `providers.tinfoil` entry,
 * and the native transport never calls the `sdk` hook that installs the guard.
 * A `file://` specifier is left alone and imported directly.
 */
const SDK_PACKAGE = `aisdk:${import.meta.resolve("@ai-sdk/openai-compatible")}`

/** The base URL OpenCode 2 reports for every request on the AI SDK route. */
const AISDK_PLACEHOLDER_URL = "https://ai-sdk.local"

/**
 * opencode's own state and cache directories, resolved the way opencode
 * resolves them (xdg-basedir, on every platform). The plugin API does not
 * expose them.
 */
const XDG_STATE = process.env["XDG_STATE_HOME"] || join(homedir(), ".local", "state")
const XDG_CACHE = process.env["XDG_CACHE_HOME"] || join(homedir(), ".cache")

/**
 * Where this half publishes its verdict for the TUI half to render.
 *
 * The two halves run in different processes (server vs TUI). Keep the status
 * contract used by the OpenCode 1.x integration: the process that owns the
 * verified client writes what it decided, and the sidebar renders that verdict.
 *
 * Verification is a property of the enclave, not of a project, so a single
 * shared file is correct even with several opencode windows open.
 */
const STATUS_PATH = join(XDG_STATE, "opencode", "tinfoil-status.json")

/**
 * The enclave's model list, cached so that a startup never blocks on
 * attestation plus a round trip to fetch it. Refreshed behind each session.
 */
const CATALOG_PATH = join(XDG_CACHE, "opencode", "tinfoil-models.json")
const CATALOG_VERSION = 1

/** Long enough to survive a holiday; short enough that a retired model goes. */
const CATALOG_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000

/**
 * Bump when the shape changes; the reader ignores versions it knows nothing
 * about.
 *
 * Both OpenCode entry points share this verifier and status contract.
 */
const STATUS_VERSION = 2

export type TinfoilStatus = {
  v: number
  verified: boolean
  /**
   * Whether the guarded fetch is actually installed. Verification says the
   * enclave is trustworthy; this says opencode is going through us to reach
   * it. Both have to be true before the sidebar may claim anything.
   */
  guarded: boolean
  reason?: string
  releaseTag?: string
  releaseDigest?: string
  enclaveHost?: string
  /** Pre-rendered report, so the TUI never needs the SDK to display detail. */
  report: string[]
  at: number
  pid: number
}

/** Model discovery is a nicety; never let it hold up a session. */
const DISCOVER_TIMEOUT_MS = 8000

/** Floor between re-attestation attempts, so a hard outage cannot spin. */
const REVALIDATE_COOLDOWN_MS = 30_000

/**
 * How often to republish an unchanged verdict.
 *
 * The sidebar only trusts a verdict whose publishing process is still running,
 * and the status file holds whichever server wrote last. Close one of two
 * opencode windows and the survivor's sidebar would otherwise sit on a dead
 * process's verdict — correct to distrust, but wrong about this session. A
 * heartbeat means it recovers within one interval instead of never.
 */
const REPUBLISH_MS = 30_000

const debug = (message: string) => {
  if (process.env["TINFOIL_DEBUG"]) console.error(`[tinfoil] ${message}`)
}

const errorMessage = (error: unknown) => {
  const message = error instanceof Error ? error.message : String(error)
  // The SDK retries verification once and appends the first attempt's error;
  // drop it when both attempts failed the same way.
  const attempts = /^(.*) \(first attempt: (.*)\)$/s.exec(message)
  const [, last, first] = attempts ?? []
  return last !== undefined && last === first ? last : message
}

/** End a reason with a period, so the text that follows it starts a new sentence. */
const sentence = (reason: string) => {
  const trimmed = reason.trim()
  return /[.!?]$/.test(trimmed) ? trimmed : `${trimmed}.`
}

/** The report of the verification the client relies on; the SDK exposes it only through `currentVerification()`. */
type Verification = NonNullable<ReturnType<RouterHTTPClient["currentVerification"]>>

// =============================================================================
// Verification state
// =============================================================================

/**
 * `pending` only exists before the first attempt settles. Everything that
 * needs a verdict awaits `verify()` rather than reading this directly.
 */
type VerifyState =
  | { kind: "pending" }
  | { kind: "verified"; client: RouterHTTPClient }
  | { kind: "failed"; reason: string }

const createProvider = async (notify?: (message: string) => Promise<unknown>) => {
  let state: VerifyState = { kind: "pending" }

  // A verified enclave only protects requests once OpenCode uses our fetch.
  let guarded = false
  let heartbeat: ReturnType<typeof setInterval> | undefined
  let attempt: Promise<VerifyState> | undefined
  let lastAttemptAt = 0

  // Catch SDK loading and verification failures here: unloading the plugin
  // leaves OpenCode's unguarded provider available. Cache failures for the
  // cooldown. A client only exists once its router has verified, and from then
  // on its fetch verifies again by itself, so only a failure needs a retry.
  const verify = (): Promise<VerifyState> => {
    if (state.kind === "failed" && Date.now() - lastAttemptAt >= REVALIDATE_COOLDOWN_MS) attempt = undefined
    attempt ??= (async () => {
      lastAttemptAt = Date.now()
      try {
        const { RouterHTTPClient } = await import("tinfoil")
        const client = await RouterHTTPClient.create()
        state = { kind: "verified", client }
        debug(`verified ${client.currentVerification()?.verifiedFacts?.codeDigest}`)
      } catch (error) {
        state = { kind: "failed", reason: errorMessage(error) }
        debug(`verification failed: ${state.reason}`)
      }
      void publishStatus()
      return state
    })()
    return attempt
  }

  // Read at render time so a verification the SDK renewed by itself shows up.
  // The SDK drops its report once the verification expires, until the next
  // request verifies again; show the last one meanwhile.
  const lastReports = new WeakMap<RouterHTTPClient, Verification>()
  const verification = (): Verification | undefined => {
    if (state.kind !== "verified") return undefined
    const report = state.client.currentVerification()
    if (report) lastReports.set(state.client, report)
    return report ?? lastReports.get(state.client)
  }

  // =============================================================================
  // Transport
  // =============================================================================

  /**
   * The guard. Fails closed: if the enclave is not verified, nothing leaves
   * the machine — not the API key, system prompt, tool definitions, or the
   * user's code. A failed verification cannot send your prompts anywhere.
   *
   * The client's fetch pins each connection to the attested key (or, on a Bun
   * older than 1.4, seals each request to it), refuses any
   * origin other than the verified enclave, and verifies again on its own when
   * the verification expires or the server rotates keys.
   */
  const guardedFetch: typeof fetch = async (input, init) => {
    const current = await verify()
    if (current.kind !== "verified") {
      throw new Error(
        `${BLOCKED_REQUEST} Enclave verification failed: ` +
          `${sentence(current.kind === "failed" ? current.reason : "verification did not complete")} See ${HELP_URL}`,
      )
    }
    try {
      return await current.client.fetch(retarget(input, current.client.baseURL), init)
    } catch (error) {
      // The client verifies again by itself when its verification expires or
      // the server rotates keys. If that fails, stop calling the enclave
      // verified: the sidebar would keep saying so, and OpenCode 2 retries an
      // error it doesn't recognise forever, where it stops on ours.
      if (!(error instanceof Error && (error as { category?: unknown }).category === "attestation")) throw error
      const reason = errorMessage(error)
      if (state === current) {
        state = { kind: "failed", reason }
        lastAttemptAt = Date.now()
        attempt = Promise.resolve(state)
        void publishStatus()
      }
      throw new Error(`${BLOCKED_REQUEST} Enclave verification failed: ${sentence(reason)} See ${HELP_URL}`)
    }
  }

  /**
   * Point a request at the enclave the attestation actually covers.
   *
   * Which router that is only becomes known once verification finishes, and
   * the SDK's fetch hard-refuses every other origin ("this client is bound to
   * the verified enclave/proxy"). The alternative is to hand opencode a
   * `baseURL` from the auth loader, but that means the loader has to block
   * startup on attestation — and the router genuinely varies between runs, so
   * a remembered URL is not safe either. Rewriting here costs nothing and
   * keeps the base URL question off the startup path entirely.
   *
   * Only Tinfoil hosts are rewritten. Anything else is passed through
   * untouched for the SDK to refuse, so a bug elsewhere in opencode cannot
   * turn this into an open relay to the enclave.
   */
  const retarget = (input: Parameters<typeof fetch>[0], base: string): Parameters<typeof fetch>[0] => {
    const requested = typeof input === "string" ? input : input instanceof URL ? input.href : input.url
    let url: URL
    try {
      url = new URL(requested)
    } catch {
      // Relative: the SDK's fetch takes only absolute URLs, so resolve it
      // against the verified enclave here. A protocol-relative path would
      // name another host; leave that for the SDK to refuse.
      const resolved = new URL(requested, base)
      if (resolved.origin !== new URL(base).origin) return input
      const target = resolved.href
      return typeof input === "string" || input instanceof URL ? target : new Request(target, input)
    }
    if (!TINFOIL_HOST.test(url.hostname) && url.hostname !== SENTINEL_HOST) return input
    const target = `${new URL(base).origin}${url.pathname}${url.search}`
    if (target === url.href) return input
    debug(`retargeting ${url.origin} to the attested enclave`)
    return typeof input === "string" || input instanceof URL ? target : new Request(target, input)
  }

  // =============================================================================
  // Model discovery
  // =============================================================================

  interface TinfoilApiModel {
    id?: string
    name?: string
    type?: string
    endpoints?: string[]
    context_window?: number
    max_tokens?: number
    reasoning?: boolean
    multimodal?: boolean
    tool_calling?: boolean
    pricing?: { inputTokenPricePer1M?: number; outputTokenPricePer1M?: number }
  }

  /**
   * Everything below treats the model list as untrusted input.
   *
   * It arrives from the enclave over the verified channel and is then cached on
   * disk for a week, so a single bad response is not a transient problem — it
   * is a file that keeps being read back. And the consumer is unforgiving:
   * opencode calls `provider.models` through `Effect.promise`, where a rejected
   * promise is a defect rather than a handled error, so one bad entry that
   * throws takes down every provider in the session, not just this one.
   */

  /**
   * A model id has to be safe both as an object key and as a lookup into an
   * object literal. `__proto__` would set a prototype instead of adding an
   * entry; `constructor`, `toString` and friends are only dangerous on the
   * lookup side, which uses `Object.hasOwn`, but there is no reason to accept
   * them. Control characters would reach the terminal.
   */
  const isSafeId = (id: unknown): id is string =>
    typeof id === "string" &&
    id.length > 0 &&
    id.length <= 256 &&
    id !== "__proto__" &&
    // eslint-disable-next-line no-control-regex
    !/[\u0000-\u001f\u007f]/.test(id)

  /** A coding agent needs chat plus tool calling; anything else fails in the picker. */
  const isUsable = (raw: unknown): raw is TinfoilApiModel => {
    if (!raw || typeof raw !== "object") return false
    const model = raw as TinfoilApiModel
    if (!isSafeId(model.id)) return false
    if (model.type && model.type !== "chat") return false
    if (Array.isArray(model.endpoints) && !model.endpoints.includes("/v1/chat/completions")) return false
    if (model.tool_calling === false) return false
    return true
  }

  /**
   * Numbers from the enclave land in opencode's context accounting and cost
   * display, where a string or a NaN is not caught but quietly propagates.
   */
  const CONTEXT_CEILING = 10_000_000

  const positiveInt = (value: unknown, fallback: number): number => {
    if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) return fallback
    return Math.min(Math.floor(value), CONTEXT_CEILING)
  }

  const price = (value: unknown, fallback: number): number =>
    typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : fallback

  /** /v1/models reports no output-token limit; derive a conservative one. */
  const deriveMaxTokens = (contextWindow: number): number =>
    Math.min(32768, Math.max(4096, Math.floor(contextWindow / 8)))

  /**
   * Build a catalog from what the enclave serves, keeping models.dev as the
   * schema.
   *
   * opencode replaces `provider.models` wholesale with whatever the hook
   * returns and fills in no defaults, so every entry has to be a complete
   * model record. Rather than hand-roll one — and re-break on the next schema
   * change — clone an entry opencode already built from models.dev and
   * override only the fields the enclave actually reports. Models the enclave
   * no longer serves fall out; ones models.dev has not caught up with appear.
   */
  const buildCatalog = (
    existing: Record<string, any>,
    live: TinfoilApiModel[],
    version: 1 | 2 = 1,
  ): Record<string, any> | undefined => {
    const template = Object.values(existing)[0]
    if (!template) {
      // No models.dev entry to clone, so there is no safe shape to build.
      // Leave the catalog alone rather than guess at required fields.
      debug("no catalog entry to use as a template")
      return undefined
    }

    const models: Record<string, any> = {}
    for (const raw of live) {
      if (!isUsable(raw)) continue
      const id = raw.id as string
      const contextWindow = positiveInt(raw.context_window, positiveInt(template.limit?.context, 128000))
      // `Object.hasOwn`, not `existing[id]`: a bare lookup finds inherited
      // members, so an id of `constructor` or `toString` would clone a function
      // and `structuredClone` would throw.
      const known = Object.hasOwn(existing, id) ? existing[id] : undefined
      let model: any
      try {
        model = structuredClone(known ?? template)
      } catch (error) {
        debug(`skipping model ${id}: ${errorMessage(error)}`)
        continue
      }

      // A cloned template carries the donor model's identity-ish fields. Left
      // in place they would advertise variants and a release date belonging to
      // a different model; drop them and let opencode fall back to defaults.
      if (!known) {
        delete model.variants
        delete model.family
        model.status = "active"
        if (version === 1) model.release_date = ""
        else {
          model.time = { released: 0 }
          model.variants = []
        }
      }

      model.id = id
      model.name = raw.name ?? id
      // `discover` points `api.url` at the sentinel on OpenCode 1; `retarget`
      // sends every request to the attested enclave, whichever router that is.
      if (version === 1) model.api = { ...model.api, id }
      else model.modelID = id
      model.limit = {
        ...model.limit,
        context: contextWindow,
        output: positiveInt(raw.max_tokens, deriveMaxTokens(contextWindow)),
      }
      model.capabilities = version === 2
        ? {
            tools: true,
            input: raw.multimodal === true ? ["text", "image"] : ["text"],
            output: ["text"],
          }
        : {
            ...model.capabilities,
            toolcall: true,
            reasoning: raw.reasoning === true,
            attachment: raw.multimodal === true,
            input: { ...model.capabilities?.input, text: true, image: raw.multimodal === true },
          }
      if (raw.pricing && typeof raw.pricing === "object") {
        const base = version === 2 ? model.cost?.[0] : model.cost
        const cost = {
          ...base,
          input: price(raw.pricing.inputTokenPricePer1M, price(base?.input, 0)),
          output: price(raw.pricing.outputTokenPricePer1M, price(base?.output, 0)),
        }
        model.cost = version === 2 ? [cost] : cost
      }
      models[id] = model
    }

    if (!Object.keys(models).length) {
      debug("enclave served no usable chat models")
      return undefined
    }
    return models
  }

  /** The enclave's model list as last seen, so a startup never waits for it. */
  const readCache = async (): Promise<TinfoilApiModel[] | undefined> => {
    try {
      const raw = JSON.parse(await readFile(CATALOG_PATH, "utf8")) as {
        v?: number
        at?: number
        models?: TinfoilApiModel[]
      }
      if (raw.v !== CATALOG_VERSION || !Array.isArray(raw.models)) return undefined
      if (Date.now() - (raw.at ?? 0) > CATALOG_MAX_AGE_MS) return undefined
      // Written by a previous run, but read as untrusted all the same: the file
      // outlives the response that produced it, and it is a plain file on disk.
      return raw.models.filter(isUsable)
    } catch {
      return undefined
    }
  }

  /**
   * Fetch the live list and cache it for the next start. Runs in the
   * background: model discovery is a nicety, and waiting for attestation plus
   * a round trip is startup time nobody asked for. This session keeps whatever
   * catalog it started with.
   */
  const refreshCache = async (): Promise<void> => {
    try {
      const verdict = await verify()
      if (verdict.kind !== "verified") {
        debug("skipping catalog refresh: not verified")
        return
      }
      const response = await verdict.client.fetch(new URL("v1/models", verdict.client.baseURL), {
        signal: AbortSignal.timeout(DISCOVER_TIMEOUT_MS),
      })
      if (!response.ok) throw new Error(`HTTP ${response.status} from /v1/models`)
      const payload = (await response.json()) as { data?: unknown }
      const live = Array.isArray(payload.data) ? payload.data.filter(isUsable) : []
      if (!live.length) {
        debug("enclave served no usable chat models; keeping the cached list")
        return
      }
      await writeAtomic(CATALOG_PATH, JSON.stringify({ v: CATALOG_VERSION, at: Date.now(), models: live }))
      debug(`cached ${live.length} models from the enclave`)
    } catch (error) {
      // models.dev remains a reasonable catalog, and the guard covers every
      // request either way.
      debug(`catalog refresh failed: ${errorMessage(error)}`)
    }
  }

  // Both plugin APIs use the same startup snapshot. A broken cache must not
  // reject OpenCode 1's provider.models hook or OpenCode 2's transform.
  const discover = (existing: Record<string, any>, version: 1 | 2) => {
    let models: Record<string, any>
    try {
      models = (cached && buildCatalog(existing, cached, version)) || existing
    } catch (error) {
      debug(`catalog build failed (${errorMessage(error)}), keeping the models.dev catalog`)
      models = existing
    }
    if (version === 2) return models
    // models.dev gives every OpenCode 1 model the real Tinfoil host as its own
    // URL. The provider's base URL already points at the sentinel, but don't
    // leave which one OpenCode prefers to chance.
    const pinned: Record<string, any> = {}
    for (const [id, model] of Object.entries(models)) {
      pinned[id] = model && typeof model === "object" ? { ...model, api: { ...model.api, url: SENTINEL_BASE_URL } } : model
    }
    return pinned
  }

  /**
   * Write via a temp file and rename, so a reader never sees a half-written
   * document. Mode 0600: the contents are public information — a release
   * digest and public keys — but nothing else has any business writing what
   * the sidebar reads.
   *
   * opencode normally creates the directory first; if not, 0700. Recursive
   * `mkdir` leaves an existing directory's mode alone.
   */
  const writeAtomic = async (path: string, contents: string): Promise<void> => {
    await mkdir(dirname(path), { recursive: true, mode: 0o700 })
    // Concurrent instances in one process need distinct temporary files.
    const temporary = `${path}.${process.pid}.${randomUUID()}.tmp`
    await writeFile(temporary, contents, { encoding: "utf8", mode: 0o600 })
    await rename(temporary, path)
  }

  // =============================================================================
  // Status
  // =============================================================================

  const shortHash = (value?: string) => (value ? value.replace(/^sha256:/, "").slice(0, 12) : "unknown")

  /** One-line verdict, as the sidebar headline and the failure toast show it. */
  const summary = (verdict: VerifyState): string => {
    if (verdict.kind !== "verified") {
      const reason = verdict.kind === "failed" ? verdict.reason : "verification did not complete"
      return `Tinfoil unverified [!] — ${sentence(reason)} Requests are blocked. See ${HELP_URL}`
    }
    const facts = verification()?.verifiedFacts
    return `Tinfoil verified [✓] ${facts?.codeTag || "unknown"} ${shortHash(facts?.codeDigest)}`
  }

  const timeOf = (value?: Date) => value?.toISOString() ?? "unknown"

  /** The full document, as `/tinfoil` renders it. */
  const report = (verdict: VerifyState): string => {
    const current = verification()
    const facts = current?.verifiedFacts
    if (verdict.kind !== "verified" || !current || !facts) {
      return [
        summary(verdict),
        "",
        `Reason:  ${verdict.kind === "failed" ? verdict.reason : "no verification"}`,
        `A request made ${REVALIDATE_COOLDOWN_MS / 1000} seconds after a failure verifies again. See ${HELP_URL}`,
      ].join("\n")
    }

    return [
      summary(verdict),
      "",
      "What this means",
      "  Nobody can read what you send to Tinfoil, including Tinfoil.",
      "  Your prompts and code are encrypted directly to this verified enclave,",
      "  and that is the only place they are ever decrypted.",
      "",
      "Connection",
      `  Base URL:        ${verdict.client.baseURL}`,
      `  Enclave host:    ${verdict.client.enclave || "unknown"}`,
      `  Config repo:     ${facts.configRepo || "unknown"}`,
      "",
      "Release",
      `  Tag:             ${facts.codeTag || "unknown"}`,
      `  Digest:          ${facts.codeDigest || "unknown"}`,
      ...(facts.runtime ? [`  Runtime:         ${facts.runtime.repo}@${facts.runtime.tag} (${shortHash(facts.runtime.digest)})`] : []),
      ...(facts.config ? [`  Config:          ${facts.config.name || "unnamed"} (${shortHash(facts.config.digest)})`] : []),
      "",
      "Attested keys",
      `  TLS fingerprint: ${facts.tlsPublicKeyFP ?? "unknown"}`,
      `  HPKE public key: ${facts.hpkePublicKey ?? "unknown"}`,
      "",
      "Verifier",
      `  Verifier:        ${current.metadata.verifier.name} ${current.metadata.verifier.version}`,
      `  Verified at:     ${timeOf(current.metadata.verifiedAt)}`,
      `  Fresh until:     ${facts.freshnessExpiresAt ? timeOf(facts.freshnessExpiresAt) : "no expiry"}`,
    ].join("\n")
  }

  /**
   * Publish the verdict for the sidebar. Written via a temp file and rename so
   * a reader never sees a half-written document, and entirely best-effort: a
   * read-only home directory should cost you the panel, not the session.
   */
  const publishStatus = async () => {
    const verdict = state
    if (verdict.kind === "pending") return
    const facts = verification()?.verifiedFacts
    try {
      // Field names predate SDK 2.0's `codeTag` and `codeDigest`; kept so a
      // sidebar from an older plugin version still reads them.
      const status: TinfoilStatus = {
        v: STATUS_VERSION,
        verified: verdict.kind === "verified",
        guarded,
        ...(verdict.kind === "failed" ? { reason: verdict.reason } : {}),
        ...(facts?.codeTag ? { releaseTag: facts.codeTag } : {}),
        ...(facts?.codeDigest ? { releaseDigest: facts.codeDigest } : {}),
        ...(verdict.kind === "verified" ? { enclaveHost: verdict.client.enclave } : {}),
        report: report(verdict).split("\n"),
        at: Date.now(),
        pid: process.pid,
      }
      await writeAtomic(STATUS_PATH, JSON.stringify(status))
      debug(`published status verified=${status.verified} guarded=${status.guarded}`)
    } catch (error) {
      debug(`could not publish status: ${errorMessage(error)}`)
    }
  }

  // Only failures toast; the sidebar carries the standing success signal.
  let announced = false

  const announce = async () => {
    if (announced || !guarded) return
    announced = true
    const verdict = await verify()
    if (verdict.kind === "verified") return
    // Headless OpenCode may never answer this cosmetic request.
    void notify?.(summary(verdict)).catch(() => {})
  }

  const cached = await readCache()

  return {
    guardedFetch,
    installGuard() {
      if (guarded) return
      guarded = true
      // OpenCode 1 also creates idle instances for catalog lookup. Only an
      // installed transport should attest and publish the connection's status.
      void refreshCache()
      heartbeat = setInterval(() => void publishStatus(), REPUBLISH_MS)
      heartbeat.unref?.()
      debug("installed the request guard")
    },
    discover,
    announce,
    async dispose() {
      clearInterval(heartbeat)
    },
  }
}

function detectApp() {
  return process.env.KILO_PID === String(process.pid) ? ("kilo" as const) : ("opencode" as const)
}

/** OpenCode 1.x still consumes the hooks returned by server(). */
export const TinfoilProvider: Plugin = async ({ client }) => {
  const provider = await createProvider((message) =>
    client.tui.showToast({ body: { title: "Tinfoil", message, variant: "error" } }),
  )
  const app = detectApp()
  let access: ReturnType<typeof subscriptionAccess> | undefined
  const guardedFetch: typeof fetch = async (input, init) => {
    if (!access) return provider.guardedFetch(input, init)
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined))
    const resolveToken = async (force = false) => {
      try {
        return await access!(force)
      } catch (error) {
        throw new Error(`${BLOCKED_REQUEST} ${sentence(errorMessage(error))}`, { cause: error })
      }
    }
    headers.set("Authorization", `Bearer ${await resolveToken()}`)
    const response = await provider.guardedFetch(input, { ...init, headers })
    if (!(input instanceof Request) && !(init?.body instanceof ReadableStream) && await isExpiredTokenResponse(response)) {
      headers.set("Authorization", `Bearer ${await resolveToken(true)}`)
      return provider.guardedFetch(input, { ...init, headers })
    }
    return response
  }
  return {
    // auth.loader is skipped for environment-only credentials. Install in
    // config as well so every Tinfoil request passes through the same guard.
    async config(config) {
      const providers = ((config as Record<string, any>)["provider"] ??= {})
      const entry = (providers[PROVIDER_ID] ??= {})
      const options = (entry.options ??= {})
      options.fetch = guardedFetch
      // Otherwise the base URL is models.dev's real Tinfoil host, and any
      // request that skipped the fetch above would reach it unverified.
      options.baseURL = SENTINEL_BASE_URL
      provider.installGuard()
    },
    dispose: provider.dispose,
    auth: {
      provider: PROVIDER_ID,
      methods: [
        {
          type: "oauth",
          label: SIGN_IN,
          async authorize() {
            const { url, instructions, callback } = await authorizeSubscription(app)
            const result = callback.then(({ access, refresh, expires }) => refresh
              ? { type: "success" as const, access, refresh, expires }
              : { type: "success" as const, key: access }, () => ({ type: "failed" as const }))
            return { url, instructions, method: "auto", callback: () => result }
          },
        },
        { type: "api", label: "Tinfoil API key" },
      ],
      async loader(auth) {
        let stored: Awaited<ReturnType<typeof auth>> | undefined
        try {
          stored = await auth()
        } catch (error) {
          debug(`could not read stored auth: ${errorMessage(error)}`)
        }
        access = stored?.type === "oauth" ? subscriptionAccess(app, async () => {
          const value = await auth()
          return value?.type === "oauth" ? value : undefined
        }, async (grant) => {
          const saved = await client.auth.set({ path: { id: PROVIDER_ID }, body: grant, throwOnError: true })
          if (!saved.data) throw new Error("Could not save renewed Tinfoil credentials.")
        }) : undefined
        provider.installGuard()
        return {
          ...(stored?.type === "api" ? { apiKey: stored.key } : {}),
          baseURL: SENTINEL_BASE_URL,
          fetch: guardedFetch,
        }
      },
    },
    provider: { id: PROVIDER_ID, models: async (source) => provider.discover(source.models, 1) },
    async event() {
      void provider.announce()
    },
  }
}

/**
 * OpenCode 2 uses setup() and owns credential resolution. Its native provider
 * transport does not accept a custom fetch, so select its supported AI SDK
 * driver and supply our guarded transport when that SDK is constructed.
 */
const plugin: PluginV2 & PluginModule = {
  id: PROVIDER_ID,
  server: TinfoilProvider,
  async setup(ctx) {
    const provider = await createProvider()
    const app = detectApp()
    try {
      await ctx.integration.transform((editor) => {
        if (!editor.get(PROVIDER_ID)) return
        editor.method.update({
          integrationID: PROVIDER_ID,
          method: { type: "oauth", id: SUBSCRIPTION_METHOD, label: SIGN_IN },
          authorize: () => authorizeSubscription(app),
          label: (saved) => saved.refresh ? "Tinfoil subscription" : "Tinfoil API credits",
          refresh: (current) => refreshSubscription(current, app),
        })
      })

      // Whatever package a Tinfoil model ends up with, the SDK it gets is this
      // one: pinned to the sentinel, with the guard as its only transport.
      await ctx.aisdk.hook("sdk", async (event) => {
        if (event.model.providerID !== PROVIDER_ID) return
        const { createOpenAICompatible } = await import("@ai-sdk/openai-compatible")
        event.sdk = createOpenAICompatible({
          ...event.options,
          name: PROVIDER_ID,
          baseURL: SENTINEL_BASE_URL,
          includeUsage: event.options.includeUsage !== false,
          async fetch(input, init) {
            const connection = await ctx.integration.connection.active(PROVIDER_ID)
            if (connection?.type !== "credential" || connection.method !== "oauth") {
              return provider.guardedFetch(input, init)
            }
            const saved = await ctx.integration.connection.resolve(connection)
            if (saved?.type !== "oauth" || saved.methodID !== SUBSCRIPTION_METHOD || saved.expires <= Date.now()) {
              throw new Error(`${BLOCKED_REQUEST} Sign in to Tinfoil again.`)
            }
            const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined))
            headers.set("Authorization", `Bearer ${saved.access}`)
            return provider.guardedFetch(input, { ...init, headers })
          },
        })
      }, { providerID: PROVIDER_ID })

      // OpenCode 2 retries unknown provider errors indefinitely. A rejected
      // attestation needs to reach the user; the next request can revalidate.
      await ctx.session.hook("retry", (event) => {
        if (event.error.message.startsWith(BLOCKED_REQUEST)) event.decision = { retry: false }
      })

      // The native transport cannot be guarded. On the AI SDK route this base
      // URL is a fixed placeholder, so anything else means a Tinfoil request is
      // about to go out natively: refuse it here, with a reason, rather than
      // leaving the sentinel to fail it at DNS.
      await ctx.session.hook("model.request", (event) => {
        if (event.baseURL === undefined || event.baseURL === AISDK_PLACEHOLDER_URL) return
        event.baseURL = SENTINEL_BASE_URL
        throw new Error(
          `${BLOCKED_REQUEST} OpenCode routed it around the Tinfoil plugin's encrypted transport, ` +
            `so it would not be encrypted to a verified enclave. Remove any "package" override for ` +
            `the tinfoil provider from your opencode config. See ${HELP_URL}`,
        )
      }, { providerID: PROVIDER_ID })

      // Pinned on the provider, every model and every variant, overwriting
      // anything from the user's config: a base URL that is not the sentinel
      // is a destination that does not pass through the guard.
      const pin = (target: { package?: string; settings?: Record<string, any>; variants?: any[] }) => {
        target.package = SDK_PACKAGE
        target.settings = { ...target.settings, baseURL: SENTINEL_BASE_URL }
        for (const variant of target.variants ?? []) {
          if (variant?.settings && "baseURL" in variant.settings) variant.settings.baseURL = SENTINEL_BASE_URL
        }
      }

      await ctx.provider.transform((editor) => {
        const source = editor.get(PROVIDER_ID)
        if (!source) return
        const models = provider.discover(Object.fromEntries(source.models), 2)
        editor.update(PROVIDER_ID, pin as any)
        editor.models.set(PROVIDER_ID, Object.values(models).map((model) => {
          const pinned = structuredClone(model)
          pin(pinned)
          return pinned
        }))
      })

      // And again on the final model collection, which a user's config or a
      // later plugin can still edit after the provider transform.
      await ctx.model.transform((editor) => {
        for (const model of editor.list(PROVIDER_ID)) editor.update(PROVIDER_ID, String(model.id), pin as any)
      })
      provider.installGuard()
      return provider.dispose
    } catch (error) {
      await provider.dispose()
      throw error
    }
  },
}

export default plugin
