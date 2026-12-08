// catalog.ts — keys, tokens and audit in D1. Values go in sealed and come out only through resolve().
import { open, randomToken, seal, sha256hex } from "./crypto.ts";
import { staticCheck } from "./verify.ts";
import { checkIssuer, looksLikeJwt, type OidcVerifier } from "./oidc.ts";
import { alarming, crossed, READ_WINDOW_MS, type Alert } from "./alerts.ts";

export const GLOBAL = "global";
const NAME = /^[A-Z_][A-Z0-9_]{0,127}$/;
// A project, or one of its environments: `huddles`, `huddles/prod`. Environments are a fixed set (as
// in Infisical), so access to one is granted by name, never by matching a naming habit.
export const ENVIRONMENTS = ["dev", "staging", "prod"];
const PART = "[a-z0-9][a-z0-9._-]{0,63}", ENV = `(${ENVIRONMENTS.join("|")})`;
const PROJECT = new RegExp(`^${PART}(/${ENV})?$`);
// Any project/deployment name a broker may hold from before environments were fixed: still a valid
// scope to move keys out of, so a `huddles/qa` can become `huddles/staging` without re-entering values.
const LEGACY = new RegExp(`^${PART}(/${PART})?$`);
// A pin entry: a project or one environment of it, where `*` stands for every project, present and
// future. `huddles/prod` reads huddles' prod; `*/dev` reads every project's dev.
const PIN = new RegExp(`^(${PART}|\\*)(/${ENV})?$`);

export class Refused extends Error {
  status: number;
  constructor(status: number, message: string) { super(message); this.status = status; }
}

export const isKeyName = (name: string) => NAME.test(name);
export function checkName(name: string) { if (!NAME.test(name)) throw new Refused(400, `invalid key name: ${name}`); }
// Names that steer the process a key is injected into rather than hold a secret: the loader, an
// interpreter's startup, git's and ssh's helpers, the proxy and CA settings, and tumbler's own. A
// caller token never creates or sets one (app.ts; it may still delete one), since its value would run in, or reroute, the
// commands of every other token that reads the scope; the CLI drops them too (cli/tumbler RESERVED,
// kept the same as this by cli.test.ts). An admin may still save one, for a reader of /v1/env other
// than `tumbler run`, which drops it whoever saved it.
// A list of known names, so not every one that exists: a runtime with a startup variable missing here
// still takes it (add the name to both copies). Left writable on purpose: a service's own endpoint
// (`AWS_ENDPOINT_URL_S3`, `OPENAI_BASE_URL`, `DATABASE_HOST`), which is ordinary config a project
// stores, though it also decides where a command sends its credential.
export const RESERVED = /^(PATH|HOME|SHELL|IFS|ENV|BASH_ENV|ZDOTDIR|PS4|PROMPT_COMMAND|TMPDIR|XDG_.*|LD_.*|DYLD_.*|NODE_OPTIONS|NODE_PATH|NODE_EXTRA_CA_CERTS|NODE_REPL_EXTERNAL_MODULE|NPM_CONFIG_.*|PYTHON(PATH|HOME|STARTUP|WARNINGS|BREAKPOINT|INSPECT|USERBASE|EXECUTABLE|PYCACHEPREFIX)|PERL5(LIB|OPT|DB)|PERLLIB|RUBY(OPT|LIB)|GEM_(HOME|PATH)|BUNDLE_GEMFILE|JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS|_JAVA_OPTIONS|JAVA_OPTS|MAVEN_OPTS|GRADLE_OPTS|DOTNET_(STARTUP_HOOKS|ADDITIONAL_DEPS|SHARED_STORE|ROOT.*)|(CORECLR|COR)_(ENABLE_PROFILING|PROFILER.*)|GOFLAGS|RUSTC|RUSTC_WRAPPER|RUSTFLAGS|GIT_(SSH|SSH_COMMAND|ASKPASS|EXEC_PATH|CONFIG.*|PROXY_COMMAND|EXTERNAL_DIFF|PAGER|EDITOR|TEMPLATE_DIR|DIR|WORK_TREE)|SSH_ASKPASS|EDITOR|VISUAL|PAGER|(HTTPS?|ALL|NO)_PROXY|SSL_CERT_(FILE|DIR)|CURL_CA_BUNDLE|CURL_HOME|REQUESTS_CA_BUNDLE|GLIBC_TUNABLES|GCONV_PATH|LESSOPEN|LESSCLOSE|BROWSER|MANPAGER|SHELLOPTS|BASHOPTS|OPENSSL_(CONF|MODULES)|SSLKEYLOGFILE|WGETRC|GIT_SEQUENCE_EDITOR|GIT_SSL_.*|NODE_TLS_REJECT_UNAUTHORIZED|PIP_(INDEX_URL|EXTRA_INDEX_URL|CONFIG_FILE|CERT|PROXY)|CLASSPATH|MAKEFLAGS|PHPRC|PHP_INI_SCAN_DIR|LUA_INIT|R_PROFILE(_USER)?|AWS_(CONFIG_FILE|SHARED_CREDENTIALS_FILE|CA_BUNDLE)|GH_(HOST|CONFIG_DIR|EDITOR|PAGER|BROWSER)|(CLOUDFLARE|CF)_API_BASE_URL|WRANGLER_.*|AWS_PAGER|GNUMAKEFLAGS|TAR_OPTIONS|FTP_PROXY|SSH_AUTH_SOCK|KUBECONFIG|DOCKER_HOST|TUMBLER_.*)$/;
export function checkWritableName(name: string) {
  checkName(name);
  if (RESERVED.test(name)) throw new Refused(400, `${name} is an environment variable that steers programs, not a secret; a caller token can't save it. Pick another name`);
}
export function checkScope(scope: string) {
  if (scope !== GLOBAL && !PROJECT.test(scope)) throw new Refused(400, `invalid scope: ${scope}`);
}

function checkPin(projects: string[] | null) {
  for (const p of projects ?? []) {
    if (p === GLOBAL) throw new Refused(400, "pin projects, not global");
    if (!PIN.test(p)) throw new Refused(400, `invalid pin: ${p}; pin a project, project/env or */env (env: ${ENVIRONMENTS.join(", ")})`);
  }
}

// What a token may write: pin entries, plus `global` (named, never implied: a global key reaches every
// token). Trimmed, sorted, deduped; empty is null (writes nothing).
function checkWrites(writes: string[] | null): string[] | null {
  const list = [...new Set((writes ?? []).map((w) => String(w).trim()).filter(Boolean))].sort();
  for (const w of list) {
    if (w !== GLOBAL && !PIN.test(w)) throw new Refused(400, `invalid write scope: ${w}; name global, a project, project/env, * or */env (env: ${ENVIRONMENTS.join(", ")})`);
  }
  return list.length ? list : null;
}

// The scopes a read as `project` draws on, least specific first. A deployment reads its own keys,
// then its project's, then global ones: huddles/prod over huddles over global.
export function chain(project: string | null): string[] {
  if (!project) return [GLOBAL];
  const slash = project.indexOf("/");
  return slash < 0 ? [GLOBAL, project] : [GLOBAL, project.slice(0, slash), project];
}

// One row per name, the most specific scope in `scopes` winning (rows from other scopes are ignored).
function winners<T extends { scope: string; name: string }>(rows: T[], scopes: string[], names: string[] = []) {
  const want = new Set(names), win = new Map<string, T>(), rank = (r: T) => scopes.indexOf(r.scope);
  for (const r of rows) {
    if ((want.size && !want.has(r.name)) || rank(r) < 0) continue;
    const prev = win.get(r.name);
    if (!prev || rank(r) > rank(prev)) win.set(r.name, r);
  }
  return win;
}

// Whether a pin reaches a scope: the project (or all of them), or that environment of the project (or
// of all of them). A grant on a scope it no longer reaches is ended.
// A token's scopes: names as a mint key's config gives them (`workers:write`), or `*` for any.
// Reads need no listing. Empty means reads only, stored as null.
// A scope name a mint key may define and a token may be given: no whitespace, at most 128 chars.
// Grants.validate() holds key configs to it, so every scope a key has can be granted exactly.
export const scopeName = (s: string) => s.length > 0 && s.length <= 128 && !/[\s\x00-\x1f]/.test(s);

function checkCeiling(scopes: string[] | null): string[] | null {
  const list = [...new Set((scopes ?? []).map((s) => String(s).trim()).filter(Boolean))].sort();
  // Any name a mint key's config may give a scope (`deploy`, `release/candidate`), so a refused scope
  // can always be added exactly; `*` alone is the wildcard.
  for (const s of list) if (!scopeName(s)) throw new Refused(400, `invalid scope: ${s}`);
  return list.length ? list : null;
}
// The refusal for a token insert that failed on its name, or on its parent changing underneath it.
function insertRefusal(e: Error, name: string, kin: Kin, into?: { scope: string; name: string }) {
  if (/UNIQUE/.test(e.message)) return new Refused(409, kin.ended ? `token ${name} changed while this ran; run it again`
    : kin.parent || into ? `token ${name} exists` : `token ${name} is live; revoke it first (tumbler admin token revoke ${name}) or pick another name`);
  if (!/NOT NULL/.test(e.message) || !(kin.parent || into || kin.ended)) return null;
  const changed = [kin.parent?.name, into && `${into.scope}/${into.name}`, kin.ended && `the grants of the old token ${name}`].filter(Boolean).join(" or ");
  return new Refused(409, `${changed} changed while token ${name} was being made, so nothing was created; run it again`);
}

// A token's pin, ceiling and writes as they are stored: checked, trimmed, empty as null. Bounds are
// compared on this form, so a request can't slip past one with spacing it gets stored without.
export function tokenShape(projects: string[] | null, scopes: string[] | null, writes: string[] | null) {
  const pin = (projects ?? []).map((p) => String(p).trim()).filter(Boolean);
  checkPin(pin);
  return { projects: pin.length ? pin : null, scopes: checkCeiling(scopes), writes: checkWrites(writes) };
}
const asJson = (v: string[] | null) => v === null ? null : JSON.stringify(v);

export function pinReaches(projects: string[] | null, scope: string | null) {
  if (scope === null) return true;
  const env = scope.split("/")[1];
  return !!projects && (projects.includes(scope) || projects.includes(env ? `*/${env}` : "*"));
}

// The admin command that widens a token's list field by `add`: `token edit` replaces the list, so the
// command carries the current entries too. Refusals name it, so nobody has to find the field in /admin.
// The list is shell-quoted unless plainly safe: a scope name is any non-space text an operator may
// have chosen, so a pasted command must never run part of it.
export function widenCommand(token: string, flag: "--scopes" | "--writes" | "--pin", current: string[] | null | undefined, add: string[]) {
  return `tumbler admin token edit ${shellWord(token)} ${flag} ${shellWord([...new Set([...(current ?? []), ...add])].join(","))}`;
}
export const shellWord = (s: string) => /^[A-Za-z0-9_.,:\/@%+=-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`;

// Whether a token may write `scope`: global only when named, otherwise as a pin reaches it.
export function writeReaches(writes: string[] | null | undefined, scope: string) {
  if (!writes) return false;
  return scope === GLOBAL ? writes.includes(GLOBAL) : pinReaches(writes, scope);
}

// `scopes`: the minted scopes the token may hold beyond reads (`*`: any), its ceiling. Inside it a
// child is minted at once; outside it the request is refused. null: reads only.
// `writes`: the scopes `tumbler put` may save static keys in (checkWrites). null: writes nothing.
// `operator`: may add or remove permission groups on the minted keys it reads (`tumbler scope`).
// `delegate`: may create tokens no wider than itself (`tumbler token create`); `parent`: the delegate
// that created this one, if any. `hash`: which credential authenticated, so a mint that lands after
// the name was reused by a new token is refused (the name alone would pass).
// `subject`: the OIDC subject this request proved (oidc.ts), for a token row bound to an issuer;
// `until`: when that JWT expires (epoch seconds), so nothing served to it is cached past it.
export interface Caller { subject?: string; until?: number; name: string; projects: string[] | null; scopes?: string[] | null; writes?: string[] | null; operator?: boolean; delegate?: boolean; parent?: string | null; expires_at?: string | null; hash?: string }

// What a delegate's new token would hold beyond the delegate itself, as reasons; empty: within it.
// A pin or write entry is within when the delegate reaches that exact scope (`*` and `*/env` only
// cover themselves, as they do in pinReaches); a scope when the delegate's scopes allow it.
export function beyond(parent: Caller, child: { projects: string[] | null; scopes: string[] | null; writes: string[] | null; expires_at: string | null }): string[] {
  const within = (list: string[] | null, p: string) => p.startsWith("*") ? !!list?.includes(p) : pinReaches(list ?? null, p);
  const out = [];
  const pin = (child.projects ?? []).filter((p) => !within(parent.projects, p));
  if (pin.length) out.push(`pin ${pin.join(", ")} (${parent.name} reads ${parent.projects?.join(", ") ?? "global only"})`);
  const scopes = (child.scopes ?? []).filter((s) => s === "*" ? !parent.scopes?.includes("*") : !(s.endsWith(":read") || parent.scopes?.includes(s) || parent.scopes?.includes("*")));
  if (scopes.length) out.push(`scopes ${scopes.join(", ")} (${parent.name} holds ${parent.scopes?.join(", ") ?? "reads only"})`);
  const writes = (child.writes ?? []).filter((w) => w === GLOBAL ? !parent.writes?.includes(GLOBAL) : !within(parent.writes ?? null, w));
  if (writes.length) out.push(`writes ${writes.join(", ")} (${parent.name} writes ${parent.writes?.join(", ") ?? "nothing"})`);
  if (parent.expires_at && (!child.expires_at || child.expires_at > parent.expires_at)) out.push(`an expiry after ${parent.name}'s (${parent.expires_at})`);
  return out;
}
export interface KeyRow {
  scope: string; name: string; kind: string; config: string; description: string; owner: string;
  created_at: string; rotated_at: string; expires_at: string | null; checked: number;
}
export interface MintRow { scope: string; name: string; kind: string; config: string; rev: string; iv: ArrayBuffer; ciphertext: ArrayBuffer }
export interface TokenRow { oidc_issuer?: string | null; oidc_subject?: string | null; name: string; projects: string[] | null; scopes: string[] | null; writes: string[] | null; operator: boolean; delegate: boolean; parent: string | null; created_at: string; revoked_at: string | null; expires_at: string | null }

const now = () => new Date().toISOString();
// Children live at most 24h (MAX_TTL_MIN in grants.ts); a retired parent is kept a little longer.
export const RETIRE_MS = 25 * 60 * 60 * 1000;
const bytes = (v: unknown) => v instanceof Uint8Array ? v : new Uint8Array(v as ArrayBuffer);

// delegate: the token may make tokens. parent: the delegate making this one, as it was when it asked.
// ended: the hash of the ended token whose name this one reuses (endedToken()).
type Kin = { delegate?: boolean; parent?: Pick<Caller, "name" | "projects" | "scopes" | "writes" | "expires_at" | "hash"> | null; ended?: string | null };
type PutMeta = { description?: string; owner?: string; expires_at?: string | null; kind?: string; config?: Record<string, unknown>; checked?: boolean };

type CallerRow = { name: string; hash: string; projects: string | null; scopes: string | null; writes: string | null; operator: number; delegate: number; parent: string | null; expires_at: string | null };
// A token row that may act now (binds: now, now): not revoked or expired, and a delegate's child only
// while its parent is live too.
const LIVE_TOKEN = `revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
  AND (parent IS NULL OR EXISTS (SELECT 1 FROM tokens p WHERE p.name = tokens.parent AND p.revoked_at IS NULL AND (p.expires_at IS NULL OR p.expires_at > ?)))`;
// What an admin may bind a token row to: an issuer (oidc.ts checkIssuer) and a subject, exact or a
// `prefix*`. A bare `*` would take every token the issuer signs (every GitHub Actions job anywhere).
export function checkSubject(sub: string) {
  if (!/^[\x21-\x7e]{1,255}$/.test(sub) || sub.indexOf("*") !== -1 && sub.indexOf("*") !== sub.length - 1) throw new Refused(400, `invalid OIDC subject: ${sub}; printable, no spaces, * only at the end`);
  if (sub.length < 4 && sub.endsWith("*")) throw new Refused(400, "an OIDC subject prefix needs at least 3 characters before *, or it trusts most of what the issuer signs");
}

export class Catalog {
  db: D1Database; key: CryptoKey;
  clock: () => Date = () => new Date(); // what token expiry is checked against; tests move it
  alert?: (a: Alert) => void; // where alarming() rows go (alerts.ts); none set, none sent
  oidc?: OidcVerifier; // checks OIDC caller tokens (oidc.ts); none set, a JWT is never a caller
  constructor(db: D1Database, key: CryptoKey) { this.db = db; this.key = key; }

  // `via`: the OIDC subject a federated caller proved, kept beside its token's name.
  // What a caller did: always with the OIDC subject it proved, so no path can drop it. Use this for
  // any action a request's caller takes; audit() is for admins and the system.
  auditBy(caller: Caller, action: string, project: string | null, names: string[] = []) {
    return this.audit(caller.name, action, project, names, caller.subject);
  }
  async audit(actor: string, action: string, project: string | null, names: string[] = [], via?: string) {
    await this.auditRow(actor, action, project, names, via).run();
    this.raise(actor, action, project, names);
  }
  raise(actor: string, action: string, project: string | null, names: string[]) {
    const a = this.alert && alarming(actor, action, project, names, now());
    if (a) this.alert!(a);
  }
  // The bulk-read count across calls: each key a token read in the window is one read_reach row,
  // named by scope and name (a project's key and a global of the same name are different secrets;
  // a global read through two projects is one). One transaction per read, so of reads racing each
  // other the last to commit sees every key, and the work is bounded by the keys a token reaches.
  // Rows past the window for every token: one that stopped reading (expired, revoked, replaced)
  // never clears its own. Run by the scheduled sweep.
  async sweepReach() {
    await this.db.prepare("DELETE FROM read_reach WHERE last_at < ?").bind(new Date(Date.now() - READ_WINDOW_MS).toISOString()).run();
  }
  async trackReach(caller: Caller, project: string | null, keys: string[]) {
    const actor = caller.name, token = caller.hash ?? caller.name;
    if (!this.alert || actor.includes("@") || keys.length === 0) return;
    const at = now(), since = new Date(Date.now() - READ_WINDOW_MS).toISOString();
    // D1 binds at most 100 values a statement: 30 keys (90 values) per insert.
    const chunks = Array.from({ length: Math.ceil(keys.length / 30) }, (_, i) => keys.slice(i * 30, i * 30 + 30));
    const count = () => this.db.prepare("SELECT COUNT(*) AS n FROM read_reach WHERE token = ?").bind(token);
    // A reread refreshes its key's time, so a key stays counted for an hour after its latest read.
    const out = await this.db.batch([
      this.db.prepare("DELETE FROM read_reach WHERE token = ? AND last_at < ?").bind(token, since),
      count(),
      ...chunks.map((c) => this.db.prepare(`INSERT INTO read_reach (token, key, last_at) VALUES ${c.map(() => "(?, ?, ?)").join(", ")} ON CONFLICT DO UPDATE SET last_at = excluded.last_at`)
        .bind(...c.flatMap((k) => [token, k, at]))),
      count(),
      this.db.prepare("SELECT key FROM read_reach WHERE token = ? ORDER BY key LIMIT 50").bind(token),
    ]);
    const n = (i: number) => (out.at(i)!.results[0] as { n: number }).n;
    const total = n(-2), added = total - n(1);
    const names = (out.at(-1)!.results as { key: string }[]).map((r) => r.key);
    if (crossed(total, added, keys.length)) this.alert({ kind: "bulk-read", actor, project, names, at });
  }
  auditRow(actor: string, action: string, project: string | null, names: string[] = [], via?: string) {
    return this.db.prepare("INSERT INTO audit (at, actor, action, project, names, via) VALUES (?, ?, ?, ?, ?, ?)").bind(now(), actor, action, project, names.join(","), via ?? null);
  }

  // --- caller tokens ---

  async caller(token: string): Promise<Caller | null> {
    if (looksLikeJwt(token)) return this.federated(token);
    // Why here and not only in the sweep: an expired token must stop at its expiry, not up to one
    // sweep later. The sweep then ends the grants it still holds.
    // A delegate's token stops with its parent: checked here too, so a revoke whose cascade was cut
    // short (or a parent that expired) never leaves a child working.
    // A row bound to an OIDC issuer takes only that issuer's tokens: its own secret stops working.
    const t = this.clock().toISOString(), hash = await sha256hex(token);
    const row = await this.db.prepare(`SELECT name, hash, projects, scopes, writes, operator, delegate, parent, expires_at FROM tokens WHERE hash = ? AND oidc_issuer IS NULL AND ${LIVE_TOKEN}`)
      .bind(hash, t, t).first<CallerRow>();
    return row ? this.asCaller(row) : null;
  }

  // An OIDC caller token: verified by this.oidc against the issuer a live row trusts, then that row,
  // matched by subject: an exact subject first, else the longest `prefix*`.
  private async federated(jwt: string): Promise<Caller | null> {
    if (!this.oidc) return null;
    const t = this.clock().toISOString();
    const v = await this.oidc.verify(jwt, async (iss) => !!(await this.db.prepare(`SELECT 1 FROM tokens WHERE oidc_issuer = ? AND ${LIVE_TOKEN}`).bind(iss, t, t).first()));
    if (!v) return null;
    // Every row bound to the issuer, live or not, so the most specific binding is chosen before its
    // liveness is checked: revoking an exact binding (or its parent) never hands the same JWT a
    // broader prefix row instead. Among rows with that same subject (a revoked one and the one that
    // replaced it), a live one acts.
    const { results } = await this.db.prepare(`SELECT name, hash, projects, scopes, writes, operator, delegate, parent, expires_at, oidc_subject,
      CASE WHEN ${LIVE_TOKEN} THEN 1 ELSE 0 END AS live FROM tokens WHERE oidc_issuer = ?`).bind(t, t, v.iss).all<CallerRow & { oidc_subject: string; live: number }>();
    const rank = (sub: string) => sub === v.sub ? Infinity : sub.endsWith("*") && v.sub.startsWith(sub.slice(0, -1)) ? sub.length : -1;
    const best = Math.max(-1, ...results.map((r) => rank(r.oidc_subject)));
    if (best < 0) return null;
    const row = results.find((r) => rank(r.oidc_subject) === best && r.live);
    if (!row) return null;
    const me = await this.asCaller(row);
    return me && { ...me, subject: v.sub, until: v.exp };
  }

  private async asCaller(row: CallerRow): Promise<Caller | null> {
    const me: Caller = { name: row.name, projects: row.projects === null ? null : JSON.parse(row.projects),
      scopes: row.scopes === null ? null : JSON.parse(row.scopes), writes: row.writes === null ? null : JSON.parse(row.writes), operator: !!row.operator, delegate: !!row.delegate, parent: row.parent, expires_at: row.expires_at, hash: row.hash };
    // A delegate's token never works beyond its parent as the parent is now: a narrowing whose
    // cleanup was cut short, or a create that raced it, is refused here (the sweep then revokes it).
    if (me.parent) {
      const p = await this.tokenRow(me.parent);
      if (!p || beyond(p, { projects: me.projects, scopes: me.scopes ?? null, writes: me.writes ?? null, expires_at: me.expires_at ?? null }).length) return null;
    }
    return me;
  }

  // Returns the token once; only its hash is stored. expiresAt (ISO time) is optional: without it the
  // token lives until revoked, as every token made before expiry existed does.
  // The hash of `name`'s token when it has ended (revoked or expired), so its name may be reused.
  async endedToken(name: string): Promise<string | null> {
    return (await this.db.prepare("SELECT hash FROM tokens WHERE name = ? AND (revoked_at IS NOT NULL OR expires_at <= ?)").bind(name, this.clock().toISOString()).first<{ hash: string }>())?.hash ?? null;
  }

  // `kin.ended`: the hash of the ended token whose name this reuses, after its grants were closed. That
  // token (and the parent its children name) moves to an archived name in the insert's own
  // transaction, and the insert lands only while no grant under the name is live, so the new token
  // starts with nothing of the old one. If the name isn't that ended token's any more (a concurrent
  // create), the insert fails on the name and the archive rolls back with it.
  async createToken(name: string, projects: string[] | null, expiresAt: string | null = null, scopes: string[] | null = null, writes: string[] | null = null, operator = false,
    kin: Kin = {}): Promise<string> {
    const { token, insert } = await this.tokenInsert(name, projects, expiresAt, scopes, writes, operator, kin);
    await this.db.batch([...this.reuse(name, kin.ended), insert]).catch((e: Error) => { throw insertRefusal(e, name, kin) ?? e; });
    return token;
  }

  // A new token stored straight into a static key, in one transaction with both audit rows: it either
  // all lands or none of it does, so a failure never leaves a working token nobody holds, nor a key
  // overwritten for a token that doesn't exist. `kin` as for createToken().
  async createTokenInto(who: string, into: { scope: string; name: string; description?: string }, created: string[], name: string, projects: string[] | null, expiresAt: string | null = null,
    scopes: string[] | null = null, writes: string[] | null = null, operator = false, kin: Kin = {}, via?: string) {
    // The target is checked again inside the transaction: a key that became minted, or gained a
    // check, while this ran holds another service's credential and is never overwritten.
    const { token, insert } = await this.tokenInsert(name, projects, expiresAt, scopes, writes, operator, kin, {
      sql: "NOT EXISTS (SELECT 1 FROM keys WHERE scope = ? AND name = ? AND (kind != 'static' OR json_extract(COALESCE(NULLIF(config, ''), '{}'), '$.check') IS NOT NULL))",
      binds: [into.scope, into.name] });
    await this.db.batch([...this.reuse(name, kin.ended), insert, ...await this.putRows(into.scope, into.name, token, { kind: "static", ...(into.description !== undefined ? { description: into.description } : {}) }),
      this.auditRow(who, "token-create", null, created, via), this.auditRow(who, "put", into.scope === GLOBAL ? null : into.scope, [into.name], via)])
      .catch((e: Error) => {
        const refused = insertRefusal(e, name, kin, into);
        if (refused) throw refused;
        console.error("tumbler: token create --store failed", e.name); // never the message: it may quote a bound value
        throw new Refused(500, `token ${name} could not be stored, so nothing was created and ${into.name} is unchanged`);
      });
    this.raise(who, "token-create", null, created);
  }

  // Reusing an ended token's name moves that token (matched by its hash), and the parent its
  // children name, to an archived name, so the new token inherits neither.
  private reuse(name: string, ended: string | null | undefined) {
    if (!ended) return [];
    const archived = `${name}~${ended.slice(0, 8)}`;
    return [this.db.prepare("UPDATE tokens SET name = ? WHERE name = ? AND hash = ? AND (revoked_at IS NOT NULL OR expires_at <= ?)").bind(archived, name, ended, this.clock().toISOString()),
      this.db.prepare("UPDATE tokens SET parent = ? WHERE parent = ? AND EXISTS (SELECT 1 FROM tokens WHERE name = ?)").bind(archived, name, archived)];
  }

  // `ok`: a further condition the insert lands under, like the parent's (the hash is NULL otherwise,
  // which fails the insert and any batch it is in).
  private async tokenInsert(name: string, projects: string[] | null, expiresAt: string | null, scopes: string[] | null, writes: string[] | null, operator: boolean,
    { delegate = false, parent = null, ended = null }: Kin, ok?: { sql: string; binds: unknown[] }) {
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(name)) throw new Refused(400, `invalid token name: ${name}`);
    checkPin(projects);
    scopes = checkCeiling(scopes);
    writes = checkWrites(writes);
    let expires: string | null = null;
    if (expiresAt !== null) {
      const t = Date.parse(expiresAt);
      if (Number.isNaN(t)) throw new Refused(400, `invalid expiry: ${expiresAt}`);
      if (t <= this.clock().getTime()) throw new Refused(400, "expiry must be in the future");
      expires = new Date(t).toISOString(); // one format, so the SQL string comparison is a time comparison
    }
    const token = randomToken(), hash = await sha256hex(token), t = now();
    const row = [projects === null ? null : JSON.stringify(projects), asJson(scopes), asJson(writes), operator ? 1 : 0, delegate ? 1 : 0, parent?.name ?? null, t, expires];
    // A child is inserted only while its parent is still exactly as it was when it asked: a narrowing
    // or revoke that lands first always wins.
    const conds = [...(parent ? [{ sql: `EXISTS (SELECT 1 FROM tokens p WHERE p.name = ? AND p.hash = ? AND p.delegate = 1 AND p.revoked_at IS NULL AND (p.expires_at IS NULL OR p.expires_at > ?)
        AND p.projects IS ? AND p.scopes IS ? AND p.writes IS ? AND p.expires_at IS ?)`,
      binds: [parent.name, parent.hash ?? null, this.clock().toISOString(), asJson(parent.projects), asJson(parent.scopes ?? null), asJson(parent.writes ?? null), parent.expires_at ?? null] }] : []), ...(ok ? [ok] : []),
      ...(ended ? [{ sql: "NOT EXISTS (SELECT 1 FROM grants WHERE token_hash = ? AND state IN ('pending', 'active'))", binds: [ended] }] : [])];
    const hashSql = conds.length ? `CASE WHEN ${conds.map((c) => c.sql).join(" AND ")} THEN ? END` : "?";
    return { token, insert: this.db.prepare(`INSERT INTO tokens (name, hash, projects, scopes, writes, operator, delegate, parent, created_at, expires_at) VALUES (?, ${hashSql}, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(name, ...conds.flatMap((c) => c.binds), hash, ...row) };
  }

  // Changes which projects a live token reads, so widening one never means minting a new token and
  // re-entering the network secret that carries it. null = global keys only.
  async setPin(name: string, projects: string[] | null) {
    await this.updateToken(name, { projects });
  }

  // Changes which minted scopes a live token may hold. Narrowing ends the children it holds beyond
  // the new scopes (Grants.closeOutsideCeiling, or the sweep if that is cut short); widening takes
  // effect on its next request. Returns the ceiling as stored (trimmed, sorted, deduped; empty is null).
  async setScopes(name: string, scopes: string[] | null) {
    return (await this.updateToken(name, { scopes })).scopes ?? null;
  }

  // A live token's pin, ceiling, writes and/or operator flag in one write, all checked first, so a
  // refused part never lands the others. Returns the fields as stored.
  async updateToken(name: string, edit: { projects?: string[] | null; scopes?: string[] | null; writes?: string[] | null; operator?: boolean; delegate?: boolean; oidc?: { issuer: string; subject: string } | null }) {
    // `hash`: the token edited, for a cleanup that must touch only its grants.
    const done: { projects?: string[] | null; scopes?: string[] | null; writes?: string[] | null; operator?: boolean; delegate?: boolean; oidc?: { issuer: string; subject: string } | null; hash?: string } = {}, sets: string[] = [], binds: (string | number | null)[] = [];
    if ("projects" in edit) { checkPin(done.projects = edit.projects ?? null); sets.push("projects = ?"); binds.push(asJson(done.projects)); }
    if ("scopes" in edit) { done.scopes = checkCeiling(edit.scopes ?? null); sets.push("scopes = ?"); binds.push(asJson(done.scopes)); }
    if ("writes" in edit) { done.writes = checkWrites(edit.writes ?? null); sets.push("writes = ?"); binds.push(asJson(done.writes)); }
    if ("operator" in edit) { done.operator = edit.operator === true; sets.push("operator = ?"); binds.push(done.operator ? 1 : 0); }
    if ("delegate" in edit) { done.delegate = edit.delegate === true; sets.push("delegate = ?"); binds.push(done.delegate ? 1 : 0); }
    if ("oidc" in edit) {
      if (edit.oidc) {
        let issuer: string;
        try { issuer = checkIssuer(String(edit.oidc.issuer ?? "")); } catch (e) { throw new Refused(400, (e as Error).message); }
        const subject = String(edit.oidc.subject ?? "");
        checkSubject(subject);
        done.oidc = { issuer, subject };
      } else done.oidc = null;
      sets.push("oidc_issuer = ?", "oidc_subject = ?"); binds.push(done.oidc?.issuer ?? null, done.oidc?.subject ?? null);
    }
    if (!sets.length) return done;
    // A token a delegate made is never itself a delegate or an operator: delegation stays one level
    // deep, so its parent's revoke and bounds (checked one level up) always reach it.
    const raise = done.delegate === true || done.operator === true ? 1 : 0;
    // Why in the UPDATE itself: two live rows on one issuer and subject would leave which one a token
    // gets to row order, and a separate lookup lets two concurrent binds both pass. One statement is
    // one write, so the second bind finds the first. An ended row's binding never blocks a new one.
    const twin = done.oidc ? `AND NOT EXISTS (SELECT 1 FROM tokens o WHERE o.oidc_issuer = ? AND o.oidc_subject = ? AND o.name != tokens.name AND o.revoked_at IS NULL AND (o.expires_at IS NULL OR o.expires_at > ?))` : "";
    const twinBinds = done.oidc ? [done.oidc.issuer, done.oidc.subject, this.clock().toISOString()] : [];
    // A binding, once set, never changes or comes off: dropping a row's subject would hand that
    // subject's next JWT to a broader prefix row, the fallback federated() refuses for a revoked row.
    // A new binding is a new token, and the revoked one stays to deny its subject. Same binding again: no change.
    const fixed = "oidc" in edit ? (done.oidc ? "AND (oidc_issuer IS NULL OR (oidc_issuer = ? AND oidc_subject = ?))" : "AND oidc_issuer IS NULL") : "";
    const fixedBinds = done.oidc ? [done.oidc.issuer, done.oidc.subject] : [];
    const r = await this.db.prepare(`UPDATE tokens SET ${sets.join(", ")} WHERE name = ? AND revoked_at IS NULL AND (? = 0 OR parent IS NULL) ${fixed} ${twin} RETURNING hash`).bind(...binds, name, raise, ...fixedBinds, ...twinBinds).first<{ hash: string }>();
    if (!r) {
      if ("oidc" in edit) {
        const b = await this.db.prepare("SELECT oidc_issuer, oidc_subject FROM tokens WHERE name = ? AND revoked_at IS NULL AND oidc_issuer IS NOT NULL").bind(name).first<{ oidc_issuer: string; oidc_subject: string }>();
        if (b && (b.oidc_issuer !== done.oidc?.issuer || b.oidc_subject !== done.oidc?.subject))
          throw new Refused(409, `token ${name} is bound to ${b.oidc_issuer} ${b.oidc_subject}, and a binding never changes; revoke ${name} (it keeps denying that subject) and create another token`);
      }
      if (done.oidc) {
        const o = await this.db.prepare("SELECT name FROM tokens WHERE oidc_issuer = ? AND oidc_subject = ? AND name != ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)")
          .bind(done.oidc.issuer, done.oidc.subject, name, this.clock().toISOString()).first<{ name: string }>();
        if (o) throw new Refused(409, `token ${o.name} is already bound to ${done.oidc.issuer} ${done.oidc.subject}`);
      }
      const t = await this.db.prepare("SELECT parent FROM tokens WHERE name = ? AND revoked_at IS NULL").bind(name).first<{ parent: string | null }>();
      if (t?.parent) throw new Refused(409, `token ${name} was made by ${t.parent}, so it can't be a delegate or an operator; create it as an admin token instead`);
      throw new Refused(404, `no live token ${name}`);
    }
    return { ...done, hash: r.hash };
  }

  // True when this call revoked it; false when it was already revoked, so a retry still reaches the
  // grant cleanup that an interrupted first attempt left undone.
  async revokeToken(name: string): Promise<boolean> {
    return (await this.revokeTokenGen(name)).fresh;
  }

  // Revokes `name`'s token, and the tokens it created as a delegate (caller() refuses them anyway once
  // it is gone); `hash` is the one revoked, for a cleanup that must touch only its grants.
  async revokeTokenGen(name: string): Promise<{ fresh: boolean; hash: string }> {
    // One transaction: the hash returned is always the token this call revoked or found revoked,
    // never a new token that took the name in between.
    const [r, , had] = await this.db.batch([
      this.db.prepare("UPDATE tokens SET revoked_at = ? WHERE name = ? AND revoked_at IS NULL RETURNING hash").bind(now(), name),
      this.db.prepare("UPDATE tokens SET revoked_at = ? WHERE parent = ? AND revoked_at IS NULL").bind(now(), name),
      this.db.prepare("SELECT hash, revoked_at FROM tokens WHERE name = ?").bind(name)]);
    const row = (had.results as { hash: string }[])[0];
    if (r.results?.length) return { fresh: true, hash: (r.results as { hash: string }[])[0].hash };
    if (row) return { fresh: false, hash: row.hash };
    throw new Refused(404, `no token ${name}`);
  }

  // A delegate revoking a token it made: one transaction checks that the delegate (by its hash) is
  // still live and made this exact token, so a name reused meanwhile is never touched. Null when it
  // made no such token; `hash` is the one revoked, for its grant cleanup.
  async revokeChildOf(parent: { name: string; hash?: string }, name: string): Promise<{ fresh: boolean; hash: string } | null> {
    const owned = "parent = ? AND EXISTS (SELECT 1 FROM tokens p WHERE p.name = ? AND p.hash = ? AND p.revoked_at IS NULL)";
    const [r, had] = await this.db.batch([
      this.db.prepare(`UPDATE tokens SET revoked_at = ? WHERE name = ? AND revoked_at IS NULL AND ${owned} RETURNING hash`).bind(now(), name, parent.name, parent.name, parent.hash ?? null),
      this.db.prepare(`SELECT hash FROM tokens WHERE name = ? AND ${owned}`).bind(name, parent.name, parent.name, parent.hash ?? null)]);
    if (r.results?.length) return { fresh: true, hash: (r.results as { hash: string }[])[0].hash };
    const row = (had.results as { hash: string }[])[0];
    return row ? { fresh: false, hash: row.hash } : null;
  }

  // The tokens `parent` made, with the hash of each, for a cleanup that must touch only their grants.
  async childGens(parent: string) {
    return (await this.db.prepare("SELECT name, hash FROM tokens WHERE parent = ?").bind(parent).all<{ name: string; hash: string }>()).results;
  }

  async tokens(parent?: string): Promise<TokenRow[]> {
    return (await this.tokenGens(parent)).map(({ hash: _, ...t }) => t);
  }

  // tokens() with each row's hash, for a cleanup that must touch only the token it read (never one
  // that took the name since). The hash never leaves the worker.
  async tokenGens(parent?: string): Promise<(TokenRow & { hash: string })[]> {
    const { results } = await this.db.prepare(`SELECT name, hash, projects, scopes, writes, operator, delegate, parent, created_at, revoked_at, expires_at, oidc_issuer, oidc_subject FROM tokens${parent === undefined ? "" : " WHERE parent = ?"} ORDER BY name`)
      .bind(...(parent === undefined ? [] : [parent])).all<any>();
    const parse = (v: string | null) => v === null ? null : JSON.parse(v);
    return results.map((r) => ({ ...r, projects: parse(r.projects), scopes: parse(r.scopes), writes: parse(r.writes), operator: !!r.operator, delegate: !!r.delegate }));
  }

  // Live tokens a delegate made that reach beyond it as it is now: revoked here, so the grant sweep
  // ends what they hold. Returns their names.
  async revokeOutgrown(): Promise<string[]> {
    const all = await this.tokenGens(), byName = new Map(all.map((t) => [t.name, t])), out = [];
    for (const t of all) {
      const p = t.parent ? byName.get(t.parent) : undefined;
      if (!t.parent || t.revoked_at || !p || !beyond(p, t).length) continue;
      if (await this.revokeGen(t)) { await this.audit("system", "token-revoke", null, [t.name, `beyond:${t.parent}`]); out.push(t.name); }
    }
    return out;
  }

  // Revokes exactly the child read (same name, hash and parent); false when it is already revoked or
  // the name now belongs to another token.
  async revokeGen(t: { name: string; hash: string; parent: string | null }): Promise<boolean> {
    const r = await this.db.prepare("UPDATE tokens SET revoked_at = ? WHERE name = ? AND hash = ? AND parent = ? AND revoked_at IS NULL RETURNING hash")
      .bind(now(), t.name, t.hash, t.parent).all();
    return r.results.length > 0;
  }

  async tokenRow(name: string): Promise<TokenRow | null> {
    return (await this.tokens()).find((t) => t.name === name) ?? null;
  }

  // --- keys ---

  // kind is 'static' (the value is handed out as is) or 'mint:<provider>' (the value is a parent
  // credential that never leaves the broker; config says what children it may mint).
  async put(scope: string, name: string, value: string, meta: PutMeta = {}) {
    await this.db.batch(await this.putRows(scope, name, value, meta));
  }

  // The statements a put runs, checked and sealed, for a caller to batch with its own.
  async putRows(scope: string, name: string, value: string, meta: PutMeta = {}) {
    checkScope(scope); checkName(name);
    if (!value) throw new Refused(400, "empty value");
    // Why: rotating a value without naming a kind keeps the old kind and config. Defaulting to
    // static there would turn a parent credential into a value handed to every caller.
    const prev = await this.keyRow(scope, name);
    const kind = meta.kind ?? prev?.kind ?? "static", config = meta.config ? JSON.stringify(meta.config) : prev?.config ?? "{}";
    if (kind !== "static" && !/^mint:[a-z0-9-]+$/.test(kind)) throw new Refused(400, `invalid kind: ${kind}`);
    if (prev && prev.kind !== "static" && kind === "static") {
      throw new Refused(409, `${scope}/${name} is ${prev.kind}; its value is a parent credential, so delete the key to make it static`);
    }
    // Why: a parent goes into an Authorization header, and a runtime that rejects a bad header value
    // may quote it in the error, which then reaches a log line.
    if (kind === "static") staticCheck(JSON.parse(config)); // a static key's config holds only its check
    if (kind !== "static" && !/^[\x21-\x7e]+$/.test(value)) throw new Refused(400, "a parent credential must be printable ASCII with no spaces");
    const { iv, ciphertext } = await seal(this.key, scope, name, value), t = now();
    // Why one batch: the old revision is retired in the same transaction that replaces it, so even
    // concurrent writes each keep the parent they displaced.
    return [this.retire(scope, name), this.db.prepare(
      `INSERT INTO keys (scope, name, kind, config, rev, checked, description, owner, iv, ciphertext, created_at, rotated_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (scope, name) DO UPDATE SET iv = excluded.iv, ciphertext = excluded.ciphertext,
         kind = excluded.kind, config = excluded.config, rev = excluded.rev, checked = excluded.checked,
         rotated_at = excluded.rotated_at, expires_at = excluded.expires_at,
         description = CASE WHEN excluded.description = '' THEN keys.description ELSE excluded.description END,
         owner = CASE WHEN excluded.owner = '' THEN keys.owner ELSE excluded.owner END`,
    ).bind(scope, name, kind, config, crypto.randomUUID(), meta.checked ? 1 : 0, meta.description ?? "", meta.owner ?? "", iv, ciphertext, t, t, meta.expires_at ?? null)];
  }

  // A mint key's new config under a new revision, only if it is still at `rev`: the old revision is
  // retired in the same batch (its parent revokes the children it minted), as a rotation does.
  async setConfig(scope: string, name: string, rev: string, config: Record<string, unknown>, caller?: Caller,
    project: string | null = null, requested: string | null = null, mintScope: string | null = null): Promise<boolean> {
    // An operator change may wait on a provider lookup. Its token must still be this generation,
    // live, an operator, allowed to hold `mintScope` (the scope it changes) and resolving this exact
    // row when the config lands. The last parts make a narrowed ceiling, a pin/default change or a
    // newly shadowing row win the race too.
    const env = project?.split("/")[1], scopes = chain(project), more = scopes.slice(scopes.indexOf(scope) + 1);
    let selection: string, selectionBinds: (string | null)[];
    if (requested !== null) {
      selection = " AND EXISTS (SELECT 1 FROM json_each(t.projects) p WHERE p.value IN (?, ?))";
      selectionBinds = [project, env ? `*/${env}` : "*"];
    } else if (project === null) {
      selection = " AND (t.projects IS NULL OR json_array_length(t.projects) != 1 OR substr(json_extract(t.projects, '$[0]'), 1, 1) = '*')";
      selectionBinds = [];
    } else {
      selection = " AND json_array_length(t.projects) = 1 AND json_extract(t.projects, '$[0]') = ?";
      selectionBinds = [project];
    }
    const winner = more.length ? ` AND NOT EXISTS (SELECT 1 FROM keys visible WHERE visible.name = ? AND visible.scope IN (${more.map(() => "?").join(", ")}))` : "";
    const winnerBinds = more.length ? [name, ...more] : [];
    const auth = caller ? ` AND EXISTS (SELECT 1 FROM tokens t WHERE t.name = ? AND t.hash = ? AND t.operator = 1
      AND t.parent IS NULL AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?)
      AND (? IS NULL OR ? > ?)${selection}
      AND (substr(?, -5) = ':read' OR EXISTS (SELECT 1 FROM json_each(t.scopes) c WHERE c.value IN (?, '*'))))${winner}` : "";
    const until = caller?.until ?? null;
    if (caller && mintScope === null) throw new Error("setConfig: an operator change names the scope it changes");
    const authBinds = caller ? [caller.name, caller.hash ?? null, this.clock().toISOString(), until, until, this.clock().getTime() / 1000,
      ...selectionBinds, mintScope, mintScope, ...winnerBinds] : [];
    // Why retire by rev: a change that lost a race must not retire the winner's revision early.
    const [, r] = await this.db.batch([this.db.prepare(
      `INSERT OR IGNORE INTO retired_keys (scope, name, rev, kind, config, iv, ciphertext, retire_until)
       SELECT scope, name, rev, kind, config, iv, ciphertext, ? FROM keys WHERE scope = ? AND name = ? AND rev = ? AND kind != 'static'${auth}`,
    ).bind(new Date(Date.now() + RETIRE_MS).toISOString(), scope, name, rev, ...authBinds), this.db.prepare(
      `UPDATE keys SET config = ?, rev = ?, rotated_at = ? WHERE scope = ? AND name = ? AND rev = ? AND kind != 'static'${auth}`,
    ).bind(JSON.stringify(config), crypto.randomUUID(), now(), scope, name, rev, ...authBinds)]);
    return !!r.meta.changes;
  }

  retire(scope: string, name: string) {
    return this.db.prepare(
      `INSERT OR IGNORE INTO retired_keys (scope, name, rev, kind, config, iv, ciphertext, retire_until)
       SELECT scope, name, rev, kind, config, iv, ciphertext, ? FROM keys WHERE scope = ? AND name = ? AND kind != 'static'`,
    ).bind(new Date(Date.now() + RETIRE_MS).toISOString(), scope, name);
  }

  // A mint key at a given revision, current or retired: what minted a grant's child, so it can be revoked.
  async revision(scope: string, name: string, rev: string) {
    return await this.db.prepare("SELECT scope, name, kind, config, rev, iv, ciphertext FROM keys WHERE scope = ? AND name = ? AND rev = ?")
      .bind(scope, name, rev).first<MintRow>()
      ?? await this.db.prepare("SELECT scope, name, kind, config, rev, iv, ciphertext FROM retired_keys WHERE scope = ? AND name = ? AND rev = ?")
        .bind(scope, name, rev).first<MintRow>();
  }

  // The sealed row for one key, as the grants module needs it to mint. Never leaves the broker.
  async keyRow(scope: string, name: string) {
    return this.db.prepare("SELECT scope, name, kind, config, rev, iv, ciphertext FROM keys WHERE scope = ? AND name = ?")
      .bind(scope, name).first<MintRow>();
  }

  // The row `caller` reads for `name`: the most specific of deployment, project and global.
  async rowFor(caller: Caller, requested: string | null, name: string) {
    const { project, rows } = await this.rowsFor(caller, requested, [name]);
    return { project, row: rows.get(name)! };
  }

  // The row `caller` reads for each of `names`, the most specific scope winning; a 404 naming every
  // unknown one. One query for the whole set, never one per key or scope: D1's primary sits in one
  // region, so each query from a caller far from it costs a cross-region round trip.
  async rowsFor(caller: Caller, requested: string | null, names: string[]) {
    const project = this.scopeFor(caller, requested), scopes = chain(project);
    names.forEach(checkName);
    const rows = names.length ? winners(await this.chainRows(scopes, names), scopes, names) : new Map<string, MintRow>();
    const missing = names.filter((n) => !rows.has(n));
    if (missing.length) throw new Refused(404, `unknown keys: ${missing.join(", ")}`);
    return { project, rows };
  }

  async nearest(project: string | null, name: string) {
    const scopes = chain(project);
    return winners(await this.chainRows(scopes, [name]), scopes, [name]).get(name) ?? null;
  }

  // Every row in `scopes` for `names` (all of them when more than a statement can bind; winners()
  // drops the rest). D1 binds at most 100 values a statement.
  private async chainRows(scopes: string[], names: string[]) {
    const byName = scopes.length + names.length <= 100;
    const { results } = await this.db.prepare(
      `SELECT scope, name, kind, config, rev, iv, ciphertext FROM keys WHERE scope IN (${scopes.map(() => "?").join(",")})${byName ? ` AND name IN (${names.map(() => "?").join(",")})` : ""}`,
    ).bind(...scopes, ...(byName ? names : [])).all<MintRow>();
    return results;
  }

  // Deletes only while the row is still static, in the same statement: a caller token never deletes a
  // parent credential, even one an admin made of this name a moment ago. False when nothing was deleted.
  async removeStatic(scope: string, name: string) {
    const r = await this.db.prepare("DELETE FROM keys WHERE scope = ? AND name = ? AND kind = 'static'").bind(scope, name).run();
    return r.meta.changes > 0;
  }

  async remove(scope: string, name: string) {
    const [, r] = await this.db.batch([this.retire(scope, name), this.db.prepare("DELETE FROM keys WHERE scope = ? AND name = ?").bind(scope, name)]);
    if (!r.meta.changes) throw new Refused(404, `no key ${scope}/${name}`);
  }

  // Moves every key in `from` to `to` (huddles-dev to huddles/dev), resealed under the new scope, and
  // repoints the live pins that name `from`. Values are write-only, so this is the only way to move a
  // scope without pasting each value again. Each key moves in one batch, so a move cut short is
  // finished by running it again. The caller ends the grants on what moved (app.ts).
  async moveScope(from: string, to: string) {
    if (!LEGACY.test(from)) throw new Refused(400, `invalid scope: ${from}`);
    checkScope(to);
    if (from === GLOBAL || to === GLOBAL) throw new Refused(400, "move a project or deployment, not global");
    if (from === to) throw new Refused(400, "from and to are the same scope");
    const { results } = await this.db.prepare("SELECT * FROM keys WHERE scope = ? ORDER BY name").bind(from).all<any>();
    const clash = [];
    for (const r of results) if (await this.keyRow(to, r.name)) clash.push(r.name);
    // Why refuse rather than overwrite: the row in `to` may be a different value someone relies on.
    if (clash.length) throw new Refused(409, `${to} already has ${clash.join(", ")}; nothing was moved`);
    for (const r of results) {
      const { iv, ciphertext } = await seal(this.key, to, r.name, await this.value(r));
      await this.db.batch([this.retire(from, r.name), this.db.prepare(
        `INSERT INTO keys (scope, name, kind, config, rev, checked, description, owner, iv, ciphertext, created_at, rotated_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(to, r.name, r.kind, r.config, crypto.randomUUID(), r.checked, r.description, r.owner, iv, ciphertext, r.created_at, r.rotated_at, r.expires_at),
      this.db.prepare("DELETE FROM keys WHERE scope = ? AND name = ?").bind(from, r.name)]);
    }
    const repinned: { name: string; projects: string[] }[] = [];
    // A list that reached `from` reaches `to` instead: `from` leaves it (so a later scope of that name
    // isn't reached by accident), and `to` is added unless the list already reaches it. null: unchanged.
    const repoint = (list: string[] | null) => {
      if (!pinReaches(list, from)) return null;
      const next = list!.filter((p) => p !== from);
      if (!pinReaches(next, to)) next.push(to);
      return next.length === list!.length && next.every((p, i) => p === list![i]) ? null : next;
    };
    for (const t of await this.tokens()) {
      if (t.revoked_at) continue;
      // A token that wrote `from` writes `to`, as it reads it.
      const projects = repoint(t.projects), writes = repoint(t.writes);
      if (writes) await this.db.prepare("UPDATE tokens SET writes = ? WHERE name = ? AND revoked_at IS NULL").bind(JSON.stringify(writes), t.name).run();
      if (!projects) continue;
      // Not setPin(): `to` is already checked, and other pre-environment entries a token still holds
      // must not block moving this one (they're moved by their own runs).
      await this.db.prepare("UPDATE tokens SET projects = ? WHERE name = ? AND revoked_at IS NULL").bind(JSON.stringify(projects), t.name).run();
      repinned.push({ name: t.name, projects });
    }
    return { moved: results.map((r) => ({ name: r.name as string, kind: r.kind as string })), repinned };
  }

  async list(): Promise<KeyRow[]> {
    const { results } = await this.db.prepare(
      "SELECT scope, name, kind, config, description, owner, created_at, rotated_at, expires_at, checked FROM keys ORDER BY name, scope",
    ).all<KeyRow>();
    return results;
  }

  // The project the caller reads as. Identity comes from the token, never the request: a pinned
  // token may pick any scope its pin reaches (or defaults to its only entry, when that names one
  // project; otherwise to globals only). Any other scope is refused.
  scopeFor(caller: Caller, requested: string | null): string | null {
    if (caller.projects === null) {
      if (requested) throw new Refused(403, "this token reads global keys only");
      return null;
    }
    if (requested) {
      checkScope(requested);
      if (requested === GLOBAL || !pinReaches(caller.projects, requested)) throw new Refused(403, `project ${requested} is outside this token's pin`);
      return requested;
    }
    if (caller.projects.length === 1 && !caller.projects[0].startsWith("*")) return caller.projects[0];
    // Why not refuse: one agent token serves many repos, and a repo with no `.tumbler` project
    // still needs its global keys. Globals are what every token reads anyway.
    return null;
  }

  // Values for `names` (or every visible key when empty), project rows over global rows. A minted
  // key's value is whatever `mint` returns for it (a child credential); its parent is never output.
  async resolve(caller: Caller, requested: string | null, names: string[],
    mint?: (caller: Caller, project: string | null, row: MintRow) => Promise<string>): Promise<Record<string, string>> {
    const project = this.scopeFor(caller, requested);
    names.forEach(checkName);
    const scopes = chain(project);
    const { results } = await this.db.prepare(
      `SELECT scope, name, kind, config, rev, iv, ciphertext FROM keys WHERE scope IN (${scopes.map(() => "?").join(",")})`,
    ).bind(...scopes).all<MintRow>();
    const win = winners(results, scopes, names);
    const out: Record<string, string> = {};
    // Why: refuse before minting anything when there is no minter to hand a parent to.
    for (const r of win.values()) if (r.kind !== "static" && !mint) throw new Refused(501, `${r.name} is a minted key and minting is off`);
    for (const r of win.values()) {
      out[r.name] = r.kind === "static" ? await open(this.key, r.scope, r.name, bytes(r.iv), bytes(r.ciphertext)) : await mint!(caller, project, r);
    }
    const missing = names.filter((n) => !(n in out));
    if (missing.length) throw new Refused(404, `unknown keys: ${missing.join(", ")}`);
    await this.auditBy(caller, "read", project, Object.keys(out).sort());
    await this.trackReach(caller, project, [...win.values()].map((r) => `${r.scope}/${r.name}`));
    return out;
  }

  // A key's stored value. Only for a check run here; it is never returned (a mint key's is its parent).
  value(row: MintRow) { return open(this.key, row.scope, row.name, bytes(row.iv), bytes(row.ciphertext)); }

  // Each key's revision and whether that revision passed its check, the most specific row winning.
  // Never values and never a mint, so `tumbler run --watch` can poll it.
  async revisions(caller: Caller, requested: string | null, names: string[]) {
    const project = this.scopeFor(caller, requested), scopes = chain(project);
    names.forEach(checkName);
    const { results } = await this.db.prepare(
      `SELECT scope, name, rev, checked FROM keys WHERE scope IN (${scopes.map(() => "?").join(",")})`,
    ).bind(...scopes).all<{ scope: string; name: string; rev: string; checked: number }>();
    const out: Record<string, { rev: string; checked: boolean }> = {};
    for (const r of winners(results, scopes, names).values()) out[r.name] = { rev: r.rev, checked: !!r.checked };
    return { project, keys: out };
  }

  // Names and descriptions the caller could read, the most specific row winning; an empty description
  // falls back to a less specific row's. No values.
  async visible(caller: Caller, requested: string | null): Promise<{ project: string | null; keys: { name: string; description: string }[] }> {
    const project = this.scopeFor(caller, requested), scopes = chain(project);
    const { results } = await this.db.prepare(
      `SELECT scope, name, description FROM keys WHERE scope IN (${scopes.map(() => "?").join(",")}) ORDER BY name`,
    ).bind(...scopes).all<{ scope: string; name: string; description: string }>();
    const byName = new Map<string, string>();
    results.sort((a, b) => scopes.indexOf(a.scope) - scopes.indexOf(b.scope));
    for (const r of results) byName.set(r.name, r.description || byName.get(r.name) || "");
    return { project, keys: [...byName].sort(([a], [b]) => a < b ? -1 : 1).map(([name, description]) => ({ name, description })) };
  }

  async recentAudit(limit = 100) {
    const { results } = await this.db.prepare("SELECT at, actor, action, project, names, via FROM audit ORDER BY id DESC LIMIT ?").bind(limit).all<Record<string, unknown>>();
    return results.map(({ via, ...r }) => via == null ? r : { ...r, via }); // `via` only on a federated caller's rows
  }
}
