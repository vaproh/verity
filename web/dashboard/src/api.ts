// Typed fetch client for the Verity admin API (/api/v1/admin).
// CSRF token is kept in module memory only; never persisted.

import {
  asObj,
  normalizeAgentSimulation,
  normalizeAgentSummary,
  normalizeAnalytics,
  normalizeAssetList,
  normalizeCsrf,
  normalizeDecisions,
  normalizeIntegrityItem,
  normalizeIntegrityList,
  normalizeKeys,
  normalizeKeyPair,
  normalizeLoginConfig,
  normalizeMe,
  normalizeSecurity,
  normalizeSiteDetail,
  normalizeSiteItem,
  normalizeSiteList,
  normalizeTraffic,
  normalizeUploadResult,
  normalizePolicyEvaluation,
  normalizePolicyConfig,
  normalizeApiKeyList,
  normalizeApiKeyCreated,
  normalizeWebhookList,
  normalizeWebhookCreated,
  normalizeShareLinkList,
  normalizeShareLinkCreated,
  normalizeEdgeInfo,
  normalizeAccountList,
  normalizeAccountVerdict,
  normalizeLiveEvents,
  normalizeDeviceList,
  normalizeDeviceEnvelope,
  pickBool,
  pickStr,
  type AgentSimulation,
  type AgentSummary,
  type Analytics,
  type AssetList,
  type IntegrityItem,
  type IntegrityKind,
  type KeyItem,
  type KeyPair,
  type LoginConfig,
  type Me,
  type RiskDecision,
  type SecurityInfo,
  type SiteDetail,
  type SiteItem,
  type UploadResult,
  type SiteConfig,
  type TrafficMode,
  type TrafficState,
  type PolicyEvaluation,
  type PolicyConfig,
  type ApiKeyItem,
  type ApiKeyCreated,
  type ApiKeyScope,
  type WebhookItem,
  type WebhookCreated,
  type ShareLinkItem,
  type EdgeInfo,
  type AccountList,
  type AccountVerdict,
  type LiveEvent,
  type DeviceItem,
  type DeviceMode,
} from "./data";

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(message: string, status = 0, code = "error") {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error && err.message) return err.message;
  return "Something went wrong. Try again.";
}

export function isAbort(err: unknown): boolean {
  return err instanceof DOMException && err.name === "AbortError";
}

const BASE = "/api/v1/admin";

let csrfToken = "";
let unauthorizedHandler: (() => void) | null = null;

export function setCsrfToken(token: string): void {
  csrfToken = token;
}
export function getCsrfToken(): string {
  return csrfToken;
}
export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn;
}

export type Query = Record<string, string | number | boolean | null | undefined>;

function buildUrl(path: string, query?: Query): string {
  let url = BASE + path;
  if (query) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null || v === "") continue;
      params.set(k, String(v));
    }
    const qs = params.toString();
    if (qs) url += `?${qs}`;
  }
  return url;
}

function defaultMessage(status: number): string {
  switch (status) {
    case 400:
      return "The request was rejected. Check the values and try again.";
    case 401:
      return "Your session has ended. Sign in again.";
    case 403:
      return "You do not have permission to do that.";
    case 404:
      return "That item no longer exists.";
    case 409:
      return "That change conflicts with the current state.";
    case 413:
      return "That upload is too large.";
    case 415:
      return "That file type is not supported.";
    case 422:
      return "The server rejected these values.";
    case 429:
      return "Too many requests. Slow down and try again in a moment.";
    default:
      return status >= 500 ? "The server ran into a problem. Try again in a moment." : "The request failed.";
  }
}

interface RequestOpts {
  body?: unknown;
  form?: FormData;
  query?: Query;
  authRedirect?: boolean;
  signal?: AbortSignal;
}

async function request<T>(method: string, path: string, opts: RequestOpts = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const mutating = method !== "GET" && method !== "HEAD";
  if (mutating && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  let body: BodyInit | undefined;
  if (opts.form) {
    body = opts.form;
  } else if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }

  let res: Response;
  try {
    res = await fetch(buildUrl(path, opts.query), {
      method,
      headers,
      body,
      credentials: "same-origin",
      cache: "no-store",
      signal: opts.signal,
    });
  } catch (err) {
    if (isAbort(err)) throw err;
    throw new ApiError("Can’t reach the Verity server. Check that it is running and try again.", 0, "network");
  }

  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }

  if (!res.ok) {
    const root = asObj(payload);
    const errObj = asObj(root.error);
    const code = pickStr(errObj, "code") || pickStr(root, "code") || `http_${res.status}`;
    let message = pickStr(errObj, "message") || pickStr(root, "message") || pickStr(root, "error");
    if (res.status === 429) {
      message = message ? `Too many requests: ${message}` : defaultMessage(429);
    } else if (!message) {
      message = defaultMessage(res.status);
    }
    if (res.status === 401 && opts.authRedirect !== false) unauthorizedHandler?.();
    throw new ApiError(message, res.status, code);
  }

  return (payload ?? undefined) as T;
}

export interface CreateSiteResult extends KeyPair {
  site: SiteItem;
}

export interface AssetQuery {
  site_id?: string;
  scope?: string;
  category?: string;
  q?: string;
  limit?: number;
  offset?: number;
}

export const api = {
  async me(): Promise<Me> {
    const me = normalizeMe(await request<unknown>("GET", "/me", { authRedirect: false }));
    csrfToken = me.csrf_token;
    return me;
  },

  async loginConfig(): Promise<LoginConfig> {
    return normalizeLoginConfig(await request<unknown>("GET", "/login/config", { authRedirect: false }));
  },

  async login(username: string, password: string, verityToken?: string): Promise<{ username: string; csrf_token: string }> {
    const body: Record<string, string> = { username, password };
    if (verityToken) body.verity_token = verityToken;
    const res = normalizeCsrf(await request<unknown>("POST", "/login", { body, authRedirect: false }));
    csrfToken = res.csrf_token;
    return res;
  },

  async logout(): Promise<void> {
    try {
      await request<void>("POST", "/logout", { authRedirect: false });
    } finally {
      csrfToken = "";
    }
  },

  async changePassword(current_password: string, new_password: string): Promise<void> {
    // authRedirect: false so a wrong current password (401 invalid_credentials)
    // shows an inline error instead of being treated as an expired session.
    await request<unknown>("POST", "/password", { body: { current_password, new_password }, authRedirect: false });
  },

  async listSites(signal?: AbortSignal): Promise<SiteItem[]> {
    return normalizeSiteList(await request<unknown>("GET", "/sites", { signal }));
  },

  async createSite(name: string): Promise<CreateSiteResult> {
    const raw = await request<unknown>("POST", "/sites", { body: { name } });
    const site = normalizeSiteItem(raw);
    const pair = normalizeKeyPair(raw);
    return {
      site: { ...site, public_key: site.public_key || pair.public_key },
      public_key: pair.public_key || site.public_key,
      secret_key: pair.secret_key,
    };
  },

  async getSite(id: string, signal?: AbortSignal): Promise<SiteDetail> {
    return normalizeSiteDetail(await request<unknown>("GET", `/sites/${encodeURIComponent(id)}`, { signal }));
  },

  async patchSite(id: string, patch: { name?: string; config?: Partial<SiteConfig> | Record<string, unknown> }): Promise<void> {
    await request<unknown>("PATCH", `/sites/${encodeURIComponent(id)}`, { body: patch });
  },

  async deleteSite(id: string): Promise<void> {
    await request<void>("DELETE", `/sites/${encodeURIComponent(id)}`);
  },

  async listKeys(id: string, signal?: AbortSignal): Promise<KeyItem[]> {
    return normalizeKeys(await request<unknown>("GET", `/sites/${encodeURIComponent(id)}/keys`, { signal }));
  },

  async rotateKeys(id: string): Promise<KeyPair> {
    return normalizeKeyPair(await request<unknown>("POST", `/sites/${encodeURIComponent(id)}/keys/rotate`, { body: {} }));
  },

  async analytics(siteId: string | null, range: string, signal?: AbortSignal): Promise<Analytics> {
    return normalizeAnalytics(await request<unknown>("GET", "/analytics", { query: { site_id: siteId ?? undefined, range }, signal }));
  },

  async decisions(siteId: string | null, limit: number, signal?: AbortSignal): Promise<RiskDecision[]> {
    return normalizeDecisions(await request<unknown>("GET", "/risk/decisions", { query: { site_id: siteId ?? undefined, limit }, signal }));
  },

  async security(signal?: AbortSignal): Promise<SecurityInfo> {
    return normalizeSecurity(await request<unknown>("GET", "/security", { signal }));
  },

  async setLoginChallenge(enabled: boolean): Promise<{ login_challenge_enabled: boolean; sitekey: string }> {
    const raw = await request<unknown>("POST", "/security/login-challenge", { body: { enabled } });
    const root = asObj(raw);
    return {
      login_challenge_enabled: pickBool(root, "login_challenge_enabled", enabled),
      sitekey: pickStr(root, "sitekey"),
    };
  },

  async listAssets(q: AssetQuery, signal?: AbortSignal): Promise<AssetList> {
    return normalizeAssetList(
      await request<unknown>("GET", "/assets", {
        query: { site_id: q.site_id, scope: q.scope, category: q.category, q: q.q, limit: q.limit, offset: q.offset },
        signal,
      }),
    );
  },

  async uploadAsset(form: FormData): Promise<UploadResult> {
    return normalizeUploadResult(await request<unknown>("POST", "/assets", { form }));
  },

  async deleteAsset(id: string, siteId: string): Promise<void> {
    await request<void>("DELETE", `/assets/${encodeURIComponent(id)}`, { query: { site_id: siteId } });
  },

  async putTraffic(siteId: string, mode: TrafficMode | ""): Promise<TrafficState> {
    const raw = await request<unknown>("PUT", `/sites/${encodeURIComponent(siteId)}/traffic`, { body: { mode } });
    return normalizeTraffic(asObj(raw).traffic ?? raw);
  },

  async agentSummary(siteId: string, signal?: AbortSignal): Promise<AgentSummary> {
    return normalizeAgentSummary(await request<unknown>("GET", `/sites/${encodeURIComponent(siteId)}/agents/summary`, { signal }));
  },

  async simulateAgent(siteId: string, userAgent: string, ip: string): Promise<AgentSimulation> {
    return normalizeAgentSimulation(await request<unknown>("POST", "/agents/simulate", { body: { site_id: siteId, user_agent: userAgent, ip } }));
  },

  async listIntegrity(siteId: string, signal?: AbortSignal): Promise<IntegrityItem[]> {
    return normalizeIntegrityList(await request<unknown>("GET", `/sites/${encodeURIComponent(siteId)}/integrity`, { signal }));
  },

  async createIntegrity(siteId: string, label: string, kind: IntegrityKind): Promise<IntegrityItem> {
    const raw = await request<unknown>("POST", `/sites/${encodeURIComponent(siteId)}/integrity`, { body: { label, kind } });
    return normalizeIntegrityItem(asObj(raw).item ?? raw);
  },

  async deleteIntegrity(siteId: string, itemId: string): Promise<void> {
    await request<void>("DELETE", `/sites/${encodeURIComponent(siteId)}/integrity/${encodeURIComponent(itemId)}`);
  },

  async evaluatePolicy(siteId: string, context: Record<string, unknown>, policy?: PolicyConfig, signal?: AbortSignal): Promise<PolicyEvaluation> {
    const body: Record<string, unknown> = { request: context };
    if (policy !== undefined) body.policy = policy;
    return normalizePolicyEvaluation(await request<unknown>("POST", `/sites/${encodeURIComponent(siteId)}/policies/evaluate`, { body, signal }));
  },

  async listPolicyPresets(signal?: AbortSignal): Promise<Record<string, PolicyConfig>> {
    const raw = asObj(await request<unknown>("GET", "/policies/presets", { signal }));
    const presets = asObj(raw.presets);
    const out: Record<string, PolicyConfig> = {};
    for (const [id, preset] of Object.entries(presets)) {
      if (preset && typeof preset === "object") out[id] = normalizePolicyConfig(preset);
    }
    return out;
  },

  async liveEvents(siteId: string | null, limit = 20, signal?: AbortSignal): Promise<LiveEvent[]> {
    return normalizeLiveEvents(await request<unknown>("GET", "/events/live", { query: { site_id: siteId ?? undefined, limit }, signal }));
  },

  async listAccounts(siteId: string | null, signal?: AbortSignal): Promise<AccountList> {
    return normalizeAccountList(await request<unknown>("GET", "/accounts", { query: { site_id: siteId ?? undefined }, signal }));
  },

  async reportAccount(input: Record<string, unknown>): Promise<AccountVerdict> {
    return normalizeAccountVerdict(await request<unknown>("POST", "/accounts/report", { body: input }));
  },

  async listApiKeys(signal?: AbortSignal): Promise<ApiKeyItem[]> {
    return normalizeApiKeyList(await request<unknown>("GET", "/api-keys", { signal }));
  },

  async createApiKey(name: string, scope: ApiKeyScope): Promise<ApiKeyCreated> {
    return normalizeApiKeyCreated(await request<unknown>("POST", "/api-keys", { body: { name, scope } }));
  },

  async revokeApiKey(id: string): Promise<void> {
    await request<void>("DELETE", `/api-keys/${encodeURIComponent(id)}`);
  },

  async listWebhooks(signal?: AbortSignal): Promise<WebhookItem[]> {
    return normalizeWebhookList(await request<unknown>("GET", "/webhooks", { signal }));
  },

  async createWebhook(input: { url: string; description: string; events: string[] }): Promise<WebhookCreated> {
    return normalizeWebhookCreated(await request<unknown>("POST", "/webhooks", { body: input }));
  },

  async updateWebhook(id: string, patch: { enabled?: boolean; events?: string[] }): Promise<WebhookItem> {
    const raw = asObj(await request<unknown>("PATCH", `/webhooks/${encodeURIComponent(id)}`, { body: patch }));
    return normalizeWebhookList({ webhooks: [asObj(raw.webhook ?? raw)] })[0]!;
  },

  async deleteWebhook(id: string): Promise<void> {
    await request<void>("DELETE", `/webhooks/${encodeURIComponent(id)}`);
  },

  async listShareLinks(siteId: string, signal?: AbortSignal): Promise<ShareLinkItem[]> {
    return normalizeShareLinkList(await request<unknown>("GET", `/sites/${encodeURIComponent(siteId)}/share-links`, { signal }));
  },

  async createShareLink(siteId: string, label: string, expiresInDays: number | null): Promise<ShareLinkItem> {
    return normalizeShareLinkCreated(await request<unknown>("POST", `/sites/${encodeURIComponent(siteId)}/share-links`, { body: { label, expires_in_days: expiresInDays } }));
  },

  async revokeShareLink(siteId: string, id: string): Promise<void> {
    await request<void>("DELETE", `/sites/${encodeURIComponent(siteId)}/share-links/${encodeURIComponent(id)}`);
  },

  async edgeInfo(siteId: string, signal?: AbortSignal): Promise<EdgeInfo | null> {
    return normalizeEdgeInfo(await request<unknown>("GET", `/sites/${encodeURIComponent(siteId)}/edge`, { signal }));
  },

  async setSecurityRetention(auditRetentionDays: number, ipAnonymization: boolean): Promise<SecurityInfo> {
    return normalizeSecurity(await request<unknown>("POST", "/security/retention", { body: { audit_retention_days: auditRetentionDays, ip_anonymization: ipAnonymization } }));
  },

  async listDevices(signal?: AbortSignal): Promise<DeviceItem[]> {
    return normalizeDeviceList(await request<unknown>("GET", "/devices", { signal }));
  },

  async createDevice(input: { label: string; host: string; mode: DeviceMode; expires_days: number }): Promise<DeviceItem> {
    return normalizeDeviceEnvelope(await request<unknown>("POST", "/devices", { body: input }));
  },

  async revokeDevice(id: string): Promise<DeviceItem> {
    return normalizeDeviceEnvelope(await request<unknown>("DELETE", `/devices/${encodeURIComponent(id)}`));
  },
};
