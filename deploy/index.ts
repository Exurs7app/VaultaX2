// VaultaX2 API — mimics the Apps Script {action,...} protocol on Supabase.
// VaultaX2 ONLY. Old production (Sheets/Apps Script) is never touched here.
// Secrets required: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY (auto in Edge),
// ADMIN_MASTER_PASSWORD_SHA256 (hex sha256 of admin master password).
// Auth contract:
//  - Public: appConfig, sendRegisterCode, completeRegistration, login,
//    googleLogin, requestPasswordReset, verifyResetCode,
//    completePasswordReset, verifyTwoFactorLogin (challenge + email code),
//    redeemLoginCode (one-time code), refreshSession, resolveRef (minimal).
//  - Every other user operation REQUIRES a verified Supabase Auth JWT
//    (Authorization: Bearer <jwt>, or accessToken field). Identity comes
//    from GET /auth/v1/user (sub/email) — username/email/uid fields sent by
//    the client are NEVER trusted as identity. Banned/deleted accounts are
//    rejected on every user operation and on login.
//  - Admin operations require the admin master password (hash in Secrets).
// Passwords are never stored or returned in plaintext; adminPassword is
// never persisted in settings/audit/history and is stripped from responses.
const URL_ = Deno.env.get("SUPABASE_URL")!;
const SRK = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const H = { apikey: SRK, Authorization: `Bearer ${SRK}`, "Content-Type": "application/json" };
const cors = { "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization,apikey,content-type,x-client-info",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS" };
const json = (o: unknown, s = 200) => new Response(JSON.stringify(sanitize(o)),
  { status: s, headers: { ...cors, "Content-Type": "application/json" } });
const ok = (o: Record<string, unknown> = {}) => json({ ok: true, ...o });
// Clean errors only: a stable code, never raw DB/auth/constraint text.
const err = (code: string, extra: Record<string, unknown> = {}) =>
  json({ ok: false, error: code, message: code, ...extra });
function fail(code: string, extra: Record<string, unknown> = {}): never {
  throw Object.assign(new Error(code), { code, extra });
}
const SECRET_KEYS = /^(admin_?password|fund_password_hash|password_hash|service_?role_?key)$/i;
function sanitize(v: any): any {
  if (Array.isArray(v)) return v.map(sanitize);
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v)) if (!SECRET_KEYS.test(k)) out[k] = sanitize(val);
    return out;
  }
  return v;
}
// Input guards: NaN/<=0 amounts must never reach the RPCs.
const posNum = (v: unknown) => {
  if (typeof v === "boolean" || v == null || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) && n > 0 && n <= 1e12 ? n : null;
};
const nonNegNum = (v: unknown) => {
  if (typeof v === "boolean" || v == null || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 && n <= 1e12 ? n : null;
};
const reqAmount = (v: unknown) => { const n = posNum(v); if (!n) fail("invalid_amount"); return n; };
const isUuid = (v: unknown) => /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(v || ""));
const str = (v: unknown, max = 500) => String(v ?? "").trim().slice(0, max);
const esc = (v: unknown) => encodeURIComponent(String(v ?? ""));
const isEmail = (v: unknown) => /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(str(v, 254));

async function rest(path: string, init: RequestInit = {}) {
  const r = await fetch(`${URL_}/rest/v1/${path}`, { ...init, headers: { ...H, ...(init.headers || {}) } });
  const t = await r.text(); let d: any = null; try { d = t ? JSON.parse(t) : null; } catch { d = null; }
  if (!r.ok) throw Object.assign(new Error(d?.message || "db_error"),
    { code: d?.code || "db_error", status: r.status });
  return d;
}
const rpc = (fn: string, args: Record<string, unknown>) =>
  rest(`rpc/${fn}`, { method: "POST", body: JSON.stringify(args) });
async function patch(table: string, filter: string, body: unknown) {
  return rest(`${table}?${filter}`, { method: "PATCH",
    headers: { Prefer: "return=representation" }, body: JSON.stringify(sanitize(body)) });
}
async function insert(table: string, body: unknown) {
  const r = await rest(table, { method: "POST",
    headers: { Prefer: "return=representation" }, body: JSON.stringify(sanitize(body)) });
  return Array.isArray(r) ? r[0] : r;
}
// Supabase Auth admin/public calls with clean error mapping (no raw text out).
async function auth(path: string, body: unknown, headers: Record<string, string> = {}) {
  const r = await fetch(`${URL_}/auth/v1/${path}`,
    { method: "POST", headers: { ...H, ...headers }, body: JSON.stringify(body) });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    const m = String(d.msg || d.message || d.error_description || d.error || "").toLowerCase();
    const code = /invalid login credentials|invalid.*password|email not confirmed/.test(m) ? "invalid_credentials"
      : /already registered|already exists|user already/.test(m) ? "email_taken"
      : /weak|password should|password.*at least/.test(m) ? "weak_password"
      : /rate limit|too many/.test(m) ? "too_many_attempts"
      : /expired|invalid.*token|otp|code/.test(m) ? "invalid_code" : "auth_error";
    throw Object.assign(new Error(code), { code });
  }
  return d;
}
async function sha256(s: string) {
  const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
function timingSafeEq(a: string, b: string) {
  if (a.length !== b.length) return false;
  let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function randomDigits(n: number) {
  const buf = new Uint32Array(n); crypto.getRandomValues(buf);
  return [...buf].map((x) => String(x % 10)).join("");
}

// ---------- identity: verified JWT only ----------
function extractToken(req: Request, b: any): string {
  const h = req.headers.get("Authorization") || "";
  const bearer = /^Bearer\s+(.+)$/i.exec(h)?.[1]?.trim() || "";
  const cand = [b?.accessToken, b?.authToken, b?.sessionToken, b?.jwt, bearer, b?.token]
    .map((x) => str(x, 4096)).find((x) => x.split(".").length === 3 && x !== SRK);
  return cand || "";
}
async function verifyJwt(req: Request, b: any) {
  const token = extractToken(req, b);
  if (!token) fail("UNAUTHORIZED");
  const r = await fetch(`${URL_}/auth/v1/user`,
    { headers: { apikey: SRK, Authorization: `Bearer ${token}` } });
  const u = await r.json().catch(() => ({}));
  if (!r.ok || !u?.id) fail("UNAUTHORIZED");
  return { id: String(u.id), email: str(u.email, 254).toLowerCase(), token, raw: u };
}
function gateAccount(p: any) {
  if (!p) fail("UNAUTHORIZED");
  if (p.deleted_at || p.status === "deleted") fail("account_deleted");
  if (p.banned) fail("banned", { banned: true });
  return p;
}
async function profileById(id: string) {
  const rows = await rest(`profiles?id=eq.${esc(id)}&select=*`);
  return rows?.[0] || null;
}
async function requireUser(req: Request, b: any) {
  const authUser = await verifyJwt(req, b);
  let p = await profileById(authUser.id);
  if (!p && authUser.email) { // verified email fallback (profile id drift)
    const rows = await rest(`profiles?email=eq.${esc(authUser.email)}&select=*`);
    p = rows?.[0] || null;
  }
  gateAccount(p);
  p._auth = authUser;
  return p;
}
// Admin/target lookup by identifier|username|email|uid|id (never identity).
async function profileBy(b: any) {
  const ident = str(b?.identifier || b?.username || b?.email || b?.uid || b?.id || "", 254);
  if (!ident) return null;
  const q = isUuid(ident) ? `id=eq.${esc(ident)}`
    : isEmail(ident) ? `email=eq.${esc(ident.toLowerCase())}`
    : `or=(username.eq.${esc(ident)},uid.eq.${esc(ident)},referral_code.eq.${esc(ident.toUpperCase())})`;
  const rows = await rest(`profiles?${q}&select=*&limit=1`);
  return rows?.[0] || null;
}
async function recordSession(p: any, b: any) {
  await rest("device_sessions", { method: "POST", headers: { Prefer: "return=minimal" },
    body: JSON.stringify({ user_id: p.id, device_id: str(b.deviceId, 200) || null,
      platform: str(b.platform, 100) || null,
      device_name: str(b.deviceLabel || b.deviceName, 200) || null,
      last_seen_at: new Date().toISOString() }) }).catch(() => {});
}
function identityOf(p: any): Record<string, unknown> {
  try { const v = JSON.parse(p?.verification_note || ""); return v && typeof v === "object" ? v : {}; }
  catch { return p?.verification_note ? { note: p.verification_note } : {}; }
}
function pubProfile(p: any, extra: Record<string, unknown> = {}) {
  const idn = identityOf(p);
  const avatarUrl = p.avatar_url || (/^https:\/\//.test(p.avatar_path || "") ? p.avatar_path : null);
  return { username: p.username, email: p.email, uid: p.uid,
    displayName: p.display_name || "", name: p.display_name || p.username,
    balance: Number(p.balance), referralCode: p.referral_code, code: p.referral_code,
    inviteCode: p.referral_code,
    referralLink: `https://exurs7app.github.io/VaultaX2/?ref=${p.referral_code}`,
    inviteLink: `https://exurs7app.github.io/VaultaX2/?ref=${p.referral_code}`,
    verificationStatus: p.verification_status,
    verificationRejectReason: p.verification_reject_reason || "",
    verificationNote: str(idn.note || "", 500),
    verificationSubmittedAt: p.verification_submitted_at || null,
    verifiedAt: p.verified_at || null,
    country: idn.country || idn.residence || "", residence: idn.residence || idn.country || "",
    nationality: idn.nationality || "",
    accountStatus: p.banned ? "banned" : p.status, banned: !!p.banned,
    fundPasswordEnabled: !!p.fund_password_hash,
    twoFactorEnabled: !!p.two_factor_enabled, twoFactor: !!p.two_factor_enabled,
    avatar: avatarUrl || p.avatar_path || "", avatarUrl: avatarUrl || "",
    avatarPath: p.avatar_path || "", avatarStoredUrl: p.avatar_path || "",
    language: p.language || "ar",
    teamEarnings: Number(p.team_earnings || 0), createdAt: p.created_at, ...extra };
}
async function signedObject(bucket: string, path: string | null) {
  if (!path) return null;
  if (/^https?:\/\//.test(path)) return path;
  const r = await fetch(`${URL_}/storage/v1/object/sign/${bucket}/${path}`,
    { method: "POST", headers: H, body: JSON.stringify({ expiresIn: 3600 }) });
  const d = await r.json().catch(() => ({}));
  return d.signedURL ? `${URL_}/storage/v1${d.signedURL}` : null;
}
async function profileOut(p: any, extra: Record<string, unknown> = {}) {
  const out = pubProfile(p, extra);
  if (!out.avatarUrl && p.avatar_path) {
    const signed = await signedObject("avatars", p.avatar_path).catch(() => null);
    if (signed) { out.avatarUrl = signed; out.avatar = signed; }
  }
  if (p.invited_by) {
    const inv = await profileById(p.invited_by).catch(() => null);
    if (inv) { out.invitedBy = inv.username; out.invitedByName = inv.display_name || inv.username;
      out.invitedByUid = inv.uid; }
  }
  return out;
}
function sessionOut(v: any, profile: Record<string, unknown>, extra: Record<string, unknown> = {}) {
  return ok({ ...profile, accessToken: v.access_token || "",
    refreshToken: v.refresh_token || "", tokenType: v.token_type || "bearer",
    expiresIn: v.expires_in ?? null,
    expiresAt: v.expires_at ?? (v.expires_in ? Math.floor(Date.now() / 1000) + v.expires_in : null),
    ...extra });
}

// ---------- clientReference: scoped per user ----------
// DB unique index is global, so the stored value is namespaced with the
// owner id; another user reusing the same reference can neither collide
// with nor replay this user's operation. Responses strip the namespace.
function clientRef(p: any, b: any) {
  const raw = str(b.clientReference || b.reference || b.client_reference || "", 128);
  const ref = /^[A-Za-z0-9._:-]{1,128}$/.test(raw) ? raw : crypto.randomUUID();
  return { ref, stored: `${p.id}:${ref}` };
}
const stripRef = (v: unknown) => String(v ?? "").replace(
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}:/i, "");
async function existingOp(table: string, p: any, stored: string, ref: string) {
  const col = table === "transfers" ? `or=(from_user.eq.${p.id},to_user.eq.${p.id})` : `user_id=eq.${p.id}`;
  const rows = await rest(`${table}?client_reference=in.(${esc(stored)},${esc(ref)})&${col}&limit=1`)
    .catch(() => []);
  return rows?.[0] || null;
}

// ---------- row shaping: one contract, aliases both ways ----------
async function usersMap(ids: string[]) {
  const uniq = [...new Set(ids.filter(Boolean))];
  const map = new Map<string, any>();
  for (let i = 0; i < uniq.length; i += 100) {
    const rows = await rest(`profiles?id=in.(${uniq.slice(i, i + 100).map(esc).join(",")})` +
      `&select=id,username,email,uid,display_name,referral_code`).catch(() => []);
    for (const u of rows) map.set(u.id, u);
  }
  return map;
}
function rowOut(kind: string, r: any, users: Map<string, any>, selfId?: string) {
  if (!r || typeof r !== "object") return r;
  const out: any = { ...r };
  delete out.fund_password_hash;
  if (r.client_reference != null) {
    out.client_reference = stripRef(r.client_reference);
    out.clientReference = out.client_reference; out.reference = out.client_reference;
  }
  if (r.created_at) { out.createdAt = r.created_at; out.timestamp = r.created_at; }
  if (r.updated_at) out.updatedAt = r.updated_at;
  if (r.status) out.statusCode = r.status;
  const owner = users.get(r.user_id);
  if (owner) { out.username = owner.username; out.email = owner.email; out.uid = owner.uid; }
  if (kind === "withdrawals") {
    out.wallet = r.wallet_address; out.address = r.wallet_address;
    out.walletAddress = r.wallet_address; out.destination = r.wallet_address;
    out.networkLabel = r.network_label; out.processedAt = r.processed_at;
    out.approvedAmount = r.approved_amount != null ? Number(r.approved_amount) : null;
    out.amount = Number(r.amount);
  } else if (kind === "deposits") {
    out.networkLabel = r.network_label; out.depositAddress = r.deposit_address;
    out.address = r.deposit_address;
    out.approvedAmount = r.approved_amount != null ? Number(r.approved_amount) : null;
    out.amount = Number(r.amount);
  } else if (kind === "transfers") {
    const from = users.get(r.from_user), to = users.get(r.to_user);
    out.direction = selfId ? (r.to_user === selfId ? "in" : "out") : undefined;
    out.fromUid = from?.uid || ""; out.senderUid = from?.uid || "";
    out.fromUsername = from?.username || ""; out.sender = from?.username || "";
    out.toUid = to?.uid || ""; out.recipientUid = to?.uid || "";
    out.toUsername = to?.username || ""; out.recipient = to?.username || "";
    out.username = selfId === r.to_user ? (from?.username || "") : (to?.username || "");
    out.amount = Number(r.amount);
  } else if (kind === "swaps") {
    out.fromAsset = r.from_asset; out.from = r.from_asset;
    out.toAsset = r.to_asset; out.to = r.to_asset;
    out.fromAmount = Number(r.from_amount); out.amount = Number(r.from_amount);
    out.toAmount = Number(r.to_amount); out.rate = Number(r.rate);
  } else if (kind === "sync_codes") {
    out.rewardAmount = Number(r.reward_amount || 0);
    out.balanceSnapshot = r.balance_snapshot != null ? Number(r.balance_snapshot) : null;
    out.minimumBalanceRequired = r.minimum_balance_required != null
      ? Number(r.minimum_balance_required) : null;
    out.profitRuleRate = r.profit_rule_rate != null ? Number(r.profit_rule_rate) : null;
    out.coinName = r.coin_name;
  } else if (kind === "plans") {
    out.planCode = r.plan_code; out.planName = r.plan_name || r.plan_code;
    out.amount = Number(r.amount); out.dailyProfit = Number(r.daily_profit);
    out.dailyRate = Number(r.daily_rate); out.durationDays = r.duration_days;
    out.minAmount = Number(r.min_amount); out.startAt = r.start_at; out.endAt = r.end_at;
    out.nextPayoutAt = r.next_payout_at; out.paidDays = r.paid_days;
    out.paidProfit = Number(r.paid_profit || 0);
  } else if (kind === "support_tickets") {
    out.ticketId = r.id;
  } else if (kind === "support_messages") {
    out.ticketId = r.ticket_id; out.message = r.body;
  } else if (kind === "price_alerts") {
    out.condition = r.direction; out.target = Number(r.target_price);
    out.targetPrice = Number(r.target_price); out.price = Number(r.target_price);
  } else if (kind === "device_sessions") {
    out.sessionId = r.id; out.deviceId = r.device_id;
    out.deviceName = r.device_name; out.deviceLabel = r.device_name;
    out.lastSeenAt = r.last_seen_at;
  } else if (kind === "referral_rewards") {
    const ref = users.get(r.referrer_id), mem = users.get(r.member_id);
    out.referrerUsername = ref?.username || ""; out.referrerUid = ref?.uid || "";
    out.memberUsername = mem?.username || ""; out.memberUid = mem?.uid || "";
    out.username = mem?.username || "";
    out.referrer = ref?.username || ""; out.inviter = ref?.username || "";
    out.member = mem?.username || ""; out.invited = mem?.username || "";
    out.referralCode = ref?.referral_code || "";
    out.rewardAmount = Number(r.reward_amount || 0);
    out.amount = out.rewardAmount; out.rewards = out.rewardAmount;
    out.earnings = out.rewardAmount; out.level = r.level;
    out.rejectionReason = r.rejection_reason || "";
    out.baseAmount = r.base_amount != null ? Number(r.base_amount) : null;
    out.sourceKind = r.source_kind;
  } else if (kind === "notification_inbox") {
    out.type = r.kind; out.read = !!r.read_at; out.readAt = r.read_at;
  }
  if (r.transaction_number) out.transactionNumber = r.transaction_number;
  return sanitize(out);
}
async function enrich(kind: string, rows: any[], selfId?: string) {
  const ids: string[] = [];
  for (const r of rows || []) ids.push(r.user_id, r.from_user, r.to_user, r.referrer_id, r.member_id);
  const users = await usersMap(ids);
  return (rows || []).map((r) => rowOut(kind, r, users, selfId));
}
const damascusDay = (d: Date) => new Intl.DateTimeFormat("en-CA",
  { timeZone: "Asia/Damascus", year: "numeric", month: "2-digit", day: "2-digit" }).format(d);
async function todayProfit(p: any) {
  const since = new Date(Date.now() - 3 * 86400000).toISOString();
  const rows = await rest(`ledger_entries?user_id=eq.${p.id}` +
    `&kind=in.(plan_profit,sync_profit)&created_at=gte.${since}&select=amount,created_at`)
    .catch(() => []);
  const today = damascusDay(new Date());
  return rows.filter((r: any) => damascusDay(new Date(r.created_at)) === today)
    .reduce((a: number, r: any) => a + Number(r.amount || 0), 0);
}
async function summary(p: any) {
  const [deposits, withdrawals, transfers, swaps, codes, inbox, assets, addrs,
    plans, members, daily] = await Promise.all([
    rest(`deposits?user_id=eq.${p.id}&order=created_at.desc&limit=100`),
    rest(`withdrawals?user_id=eq.${p.id}&order=created_at.desc&limit=100`),
    rest(`transfers?or=(from_user.eq.${p.id},to_user.eq.${p.id})&order=created_at.desc&limit=100`),
    rest(`swaps?user_id=eq.${p.id}&order=created_at.desc&limit=100`),
    rest(`sync_codes?user_id=eq.${p.id}&order=created_at.desc&limit=100`),
    rest(`notification_inbox?user_id=eq.${p.id}&order=created_at.desc&limit=100`),
    rest(`asset_balances?user_id=eq.${p.id}`),
    rest(`withdrawal_addresses?user_id=eq.${p.id}`),
    rest(`plans?user_id=eq.${p.id}&order=created_at.desc&limit=100`),
    rest(`profiles?invited_by=eq.${p.id}&select=username,uid,display_name,created_at,balance`),
    todayProfit(p),
  ]);
  const assetBalances: Record<string, number> = {};
  for (const a of assets) if (a.asset !== "USDT") assetBalances[a.asset] = Number(a.amount);
  const withdrawalAddresses: Record<string, string> = {};
  for (const a of addrs) withdrawalAddresses[a.network] = a.address;
  const planRows = await enrich("plans", plans, p.id);
  const activeDaily = plans.filter((x: any) => x.status === "active")
    .reduce((a: number, x: any) => a + Number(x.daily_profit || 0), 0);
  const profile = await profileOut(p, { assetBalances, withdrawalAddresses,
    dailyProfit: daily, todayProfit: daily, teamCount: members.length });
  const inboxItems = await enrich("notification_inbox", inbox, p.id);
  return ok({ profile, dailyProfit: daily, todayProfit: daily,
    activePlansDailyProfit: activeDaily,
    deposits: await enrich("deposits", deposits, p.id),
    withdrawals: await enrich("withdrawals", withdrawals, p.id),
    transfers: await enrich("transfers", transfers, p.id),
    swaps: await enrich("swaps", swaps, p.id),
    codes: await enrich("sync_codes", codes, p.id),
    plans: planRows,
    inbox: { items: inboxItems }, notifications: inboxItems,
    referral: { code: p.referral_code, referralCode: p.referral_code,
      inviteCode: p.referral_code, link: profile.referralLink,
      referralLink: profile.referralLink, inviteLink: profile.referralLink,
      username: p.username, uid: p.uid, teamCount: members.length,
      teamEarnings: Number(p.team_earnings || 0),
      totals: { members: members.length, earnings: Number(p.team_earnings || 0) },
      members: members.map((m: any) => ({ username: m.username, uid: m.uid,
        displayName: m.display_name || "", createdAt: m.created_at, joinedAt: m.created_at })) },
    verification: { status: p.verification_status, verificationStatus: p.verification_status,
      note: profile.verificationNote, rejectReason: p.verification_reject_reason || "",
      verificationRejectReason: p.verification_reject_reason || "",
      submittedAt: p.verification_submitted_at || null, verifiedAt: p.verified_at || null,
      country: profile.country, residence: profile.residence,
      username: p.username, email: p.email, uid: p.uid },
    security: { fundPasswordEnabled: !!p.fund_password_hash,
      twoFactor: !!p.two_factor_enabled, twoFactorEnabled: !!p.two_factor_enabled,
      withdrawalAddresses } });
}

// ---------- settings: ONE object contract ----------
async function getSetting(key: string, fallback: unknown = null) {
  const r = await rest(`app_settings?key=eq.${esc(key)}&select=value`);
  return sanitize(r?.[0]?.value ?? fallback);
}
async function audit(action: string, target: unknown, details: unknown = null) {
  await rest("admin_audit", { method: "POST", headers: { Prefer: "return=minimal" },
    body: JSON.stringify({ admin: "admin", action, target: str(target, 500),
      details: sanitize(details) }) }).catch(() => {});
}
async function setSetting(key: string, value: unknown) {
  if (SECRET_KEYS.test(key)) fail("invalid_setting");
  const clean = sanitize(value);
  const old = await getSetting(key);
  await rest("app_settings?on_conflict=key", { method: "POST",
    headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
    body: JSON.stringify({ key, value: clean, updated_at: new Date().toISOString() }) });
  await rest("admin_settings_history", { method: "POST", headers: { Prefer: "return=minimal" },
    body: JSON.stringify({ key, old_value: sanitize(old), new_value: clean, admin: "admin" }) })
    .catch(() => {});
  await audit("set_setting", key, { value: clean });
}
function catalogOut(rows: any[]) {
  return (rows || []).map((d: any) => ({ ...sanitize(d), networkLabel: d.network_label,
    minimumAmount: Number(d.minimum_amount || 0), rolloutPercent: d.rollout_percent,
    rollout: d.rollout_percent, enabled: d.active !== false,
    current: d.address }));
}
function channelsOut(rows: any[]) {
  return (rows || []).map((c: any) => ({ ...sanitize(c), type: c.kind,
    display: c.display || c.value,
    sortOrder: c.sort_order, enabled: c.active !== false }));
}
async function settingsObject() {
  const [rows, flags, catalog, channels] = await Promise.all([
    rest("app_settings?select=key,value"),
    rest("feature_flags?select=key,enabled,rollout_percent"),
    rest("deposit_catalog?select=*&order=asset,network"),
    rest("support_channels?select=*&order=sort_order"),
  ]);
  const obj: Record<string, any> = {};
  for (const r of rows) if (!SECRET_KEYS.test(r.key)) obj[r.key] = sanitize(r.value);
  const stored = (obj.admin_settings && typeof obj.admin_settings === "object")
    ? obj.admin_settings : {};
  const audiences = stored.featureFlagAudiences || {};
  const featureFlags: Record<string, unknown> = {};
  for (const f of flags) featureFlags[f.key] = { enabled: f.enabled,
    audience: audiences[f.key] || "all", rolloutPercent: f.rollout_percent };
  const upd = obj.app_update || {};
  const settings: Record<string, any> = { ...stored, ...obj,
    featureFlags, depositCatalog: catalogOut(catalog),
    supportChannels: channelsOut(channels),
    latestVersion: upd.latest_version ?? 115, minVersion: upd.min_version ?? 115,
    apkUrl: upd.apk_url || "https://github.com/Exurs7app/VaultaX2/raw/refs/heads/main/VaultaX2.apk" };
  delete settings.admin_settings;
  return sanitize(settings);
}

// ---------- notifications: bell + real FCM via fcm-send ----------
async function notify(userId: string, kind: string, title: string, body: string,
  data: unknown = {}) {
  // fcm-send writes the bell inbox itself and sends outside-app push;
  // calling it here (instead of only logging) is what makes push real.
  try {
    const r = await fetch(`${URL_}/functions/v1/fcm-send`, { method: "POST",
      headers: H, body: JSON.stringify({ user_id: userId, kind, title, body, data: sanitize(data) }) });
    const d = await r.json().catch(() => ({}));
    if (r.ok && d.ok) return { bell: d.bell !== false, tokens: Number(d.tokens || 0),
      pushSent: Number(d.sent || 0), fcmConfigured: d.fcmConfigured === true, pushError: null };
    throw new Error("fcm_send_failed");
  } catch {
    // Honest fallback: bell still written, push logged as not sent.
    let bell = false;
    try {
      await rest("notification_inbox", { method: "POST", headers: { Prefer: "return=minimal" },
        body: JSON.stringify({ user_id: userId, kind, title, body, data: sanitize(data) }) });
      bell = true;
    } catch { /* reported below */ }
    const tokens = await rest(`push_tokens?user_id=eq.${userId}&select=token`).catch(() => []);
    for (const t of tokens) await rest("push_log", { method: "POST",
      headers: { Prefer: "return=minimal" },
      body: JSON.stringify({ user_id: userId, token: t.token, kind, title, body,
        success: false, error: "fcm_send_failed" }) }).catch(() => {});
    return { bell, tokens: tokens.length, pushSent: 0,
      fcmConfigured: !!Deno.env.get("FCM_SERVICE_ACCOUNT_JSON"), pushError: "fcm_send_failed" };
  }
}
async function segmentUsers(seg: any) {
  let q = "profiles?select=id,username,email,uid,balance,banned,verification_status,created_at" +
    "&deleted_at=is.null&limit=1000";
  const s = typeof seg === "string" ? seg : seg?.segment || seg?.target || "all";
  if (s === "verified") q += "&verification_status=eq.verified";
  else if (s === "unverified") q += "&verification_status=neq.verified";
  else if (s === "banned") q += "&banned=eq.true";
  else if (s === "active") q += "&banned=eq.false";
  else if (s === "withBalance" || s === "balance") q += "&balance=gt.0";
  else if (s === "noBalance") q += "&balance=eq.0";
  const users = await rest(q);
  if (Array.isArray(seg?.usernames)) return users.filter((u: any) => seg.usernames.includes(u.username));
  if (Array.isArray(seg?.uids)) return users.filter((u: any) => seg.uids.includes(u.uid));
  if (Array.isArray(seg?.emails)) return users.filter((u: any) =>
    seg.emails.map((e: string) => String(e).toLowerCase()).includes(String(u.email).toLowerCase()));
  return users;
}

// ---------- fund password / feature flags / swap prices ----------
const fundPwOf = (b: any) => String(b.fundPassword ?? b.fund_password ??
  b.transactionPassword ?? b.moneyPassword ?? "");
function requireFundPwPresent(p: any, b: any) {
  const pw = fundPwOf(b);
  if (!p.fund_password_hash) fail("fund_password_not_set");
  if (!pw) fail("fund_password_required");
  return pw;
}
// Transfer/swap RPCs do not check the fund password and there is no verify
// RPC; the withdrawal RPC checks it FIRST, before minimum/platform/balance.
// Probing it with a platform deposit address (or a below-minimum amount)
// therefore verifies the password with zero state change: correct password
// stops at 'Error'/'below_minimum', wrong stops at 'fund_password_invalid'.
async function verifyFundPassword(p: any, pw: string) {
  const [catalog, limits] = await Promise.all([
    rest("deposit_catalog?active=eq.true&select=address&limit=1").catch(() => []),
    getSetting("limits", {}).catch(() => ({})),
  ]);
  const min = Number((limits as any)?.min_withdrawal ?? 10);
  const platform = catalog?.[0]?.address;
  const amount = platform ? Math.max(min, 1) : (min > 0 ? min / 2 : 0);
  if (!amount) fail("fund_password_unverifiable");
  try {
    const id = await rpc("svc_create_withdrawal", { p_user: p.id, p_amount: amount,
      p_address: platform || "fund-password-probe", p_network: null,
      p_fund_password: pw, p_client_reference: `probe:${crypto.randomUUID()}` });
    // Must never happen; undo immediately and fail closed.
    await rpc("svc_cancel_withdrawal", { p_user: p.id, p_id: id }).catch(() => {});
    fail("server_error");
  } catch (e: any) {
    const m = String(e.message || "");
    if (m.includes("fund_password_invalid")) fail("fund_password_invalid");
    if (m === "Error" || m.includes("below_minimum")) return true;
    throw e;
  }
}
let flagCache: { at: number; flags: any[]; audiences: any } | null = null;
async function assertFeature(key: string, p: any) {
  if (!flagCache || Date.now() - flagCache.at > 5000) {
    const [flags, stored] = await Promise.all([
      rest("feature_flags?select=key,enabled").catch(() => []),
      getSetting("admin_settings", {}).catch(() => ({})),
    ]);
    flagCache = { at: Date.now(), flags,
      audiences: (stored as any)?.featureFlagAudiences || {} };
  }
  const f = flagCache.flags.find((x: any) => x.key === key);
  if (!f || f.enabled) return;
  const aud = flagCache.audiences[key] || "all";
  const verified = p.verification_status === "verified";
  if (aud === "all" || (aud === "verified" && verified) || (aud === "unverified" && !verified))
    fail("feature_disabled");
}
const SWAP_ASSETS = ["USDT", "BTC", "ETH", "SOL", "BNB", "XRP"];
const priceCache = new Map<string, { at: number; price: number }>();
async function assetPriceUsd(asset: string): Promise<number> {
  if (asset === "USDT") return 1;
  const hit = priceCache.get(asset);
  if (hit && Date.now() - hit.at < 10000) return hit.price;
  const sources: Array<() => Promise<number>> = [
    async () => { const r = await fetch(
      `https://api.binance.com/api/v3/ticker/price?symbol=${asset}USDT`,
      { signal: AbortSignal.timeout(4000) });
      const d = await r.json(); return Number(d.price); },
    async () => { const r = await fetch(
      `https://api.coinbase.com/v2/prices/${asset}-USD/spot`,
      { signal: AbortSignal.timeout(4000) });
      const d = await r.json(); return Number(d?.data?.amount); },
    async () => { const ids: Record<string, string> = { BTC: "bitcoin", ETH: "ethereum",
        SOL: "solana", BNB: "binancecoin", XRP: "ripple" };
      const r = await fetch(`https://api.coingecko.com/api/v3/simple/price?ids=${ids[asset]}&vs_currencies=usd`,
        { signal: AbortSignal.timeout(4000) });
      const d = await r.json(); return Number(d?.[ids[asset]]?.usd); },
  ];
  for (const src of sources) {
    try { const price = await src();
      if (Number.isFinite(price) && price > 0) {
        priceCache.set(asset, { at: Date.now(), price }); return price; } }
    catch { /* next source */ }
  }
  fail("price_unavailable");
}

// ---------- images: magic bytes, never client paths ----------
function decodeImage(f: any, maxChars = 12000000) {
  const raw = typeof f === "string" ? f : String(f?.base64 || f?.dataUrl || f?.data_url || "");
  const b64 = raw.replace(/^data:[^;]+;base64,/, "").replace(/\s/g, "");
  if (!b64) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64) || b64.length % 4 === 1 || b64.length > maxChars)
    fail("invalid_image");
  let bin: string;
  try { bin = atob(b64); } catch { fail("invalid_image"); }
  const bytes = new Uint8Array(bin!.length);
  for (let i = 0; i < bin!.length; i++) bytes[i] = bin!.charCodeAt(i);
  const isJpeg = bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  const isPng = bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47 &&
    bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a;
  const isWebp = bytes.length > 12 &&
    String.fromCharCode(...bytes.slice(0, 4)) === "RIFF" &&
    String.fromCharCode(...bytes.slice(8, 12)) === "WEBP";
  const mime = isJpeg ? "image/jpeg" : isPng ? "image/png" : isWebp ? "image/webp" : null;
  if (!mime) fail("invalid_image");
  const claimed = str(f?.mimeType || f?.mime_type || "", 50).toLowerCase();
  if (claimed && claimed !== mime) fail("invalid_image");
  return { bytes, mime, ext: mime === "image/jpeg" ? "jpg" : mime.split("/")[1] };
}
async function uploadImage(bucket: string, userId: string, key: string, f: any,
  maxChars = 12000000) {
  const img = decodeImage(f, maxChars);
  if (!img) return null;
  const path = `${userId}/${key}-${Date.now()}.${img.ext}`;
  const r = await fetch(`${URL_}/storage/v1/object/${bucket}/${path}`, { method: "POST",
    headers: { apikey: SRK, Authorization: `Bearer ${SRK}`,
      "Content-Type": img.mime, "x-upsert": "true" }, body: img.bytes });
  if (!r.ok) fail(bucket === "kyc" ? "kyc_upload_failed" : "upload_failed");
  return path;
}
const uploadKyc = async (userId: string, key: string, f: any) => {
  try { return await uploadImage("kyc", userId, key, f); }
  catch (e: any) { if (e.code === "invalid_image") fail("invalid_kyc_image"); throw e; }
};
async function isAdmin(b: any) {
  const want = Deno.env.get("ADMIN_MASTER_PASSWORD_SHA256") || "";
  const pw = String(b.adminPassword || b.password || b.pw || "");
  if (!want || !pw) return false;
  // Secret may hold the hex hash OR the password itself (user entered it
  // directly). Hash form: compare hashes only. Plain form: compare text.
  if (/^[0-9a-f]{64}$/i.test(want.trim()))
    return timingSafeEq(await sha256(pw), want.trim().toLowerCase());
  return timingSafeEq(await sha256(pw), await sha256(want));
}
const adminAttempts = new Map<string, { n: number; at: number }>();
async function requireAdmin(req: Request, b: any) {
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";
  const rec = adminAttempts.get(ip);
  if (rec && Date.now() - rec.at < 600000 && rec.n >= 30) fail("too_many_attempts");
  if (!(await isAdmin(b))) {
    adminAttempts.set(ip, { n: (rec && Date.now() - rec.at < 600000 ? rec.n : 0) + 1, at: Date.now() });
    fail("invalid_admin_password");
  }
  adminAttempts.delete(ip);
}
const decisionOf = (b: any) => b.approve === true || b.decision === "approve" ||
    b.decision === "approved" ? true
  : b.approve === false || b.decision === "reject" || b.decision === "rejected" ? false : null;

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  let b: any = {};
  if (req.method === "POST") {
    const text = await req.text();
    if (text.length > 20000000) return err("payload_too_large");
    try { b = text ? JSON.parse(text) : {}; } catch { return err("invalid_json"); }
    if (!b || typeof b !== "object" || Array.isArray(b)) return err("invalid_json");
  } else if (req.method === "GET") b = Object.fromEntries(new URL(req.url).searchParams);
  else return err("method_not_allowed");
  const action = str(b.action, 100);
  try {
    switch (action) {
      case "appConfig": {
        const all = await settingsObject();
        const settings = { ...all,
          depositCatalog: all.depositCatalog.filter((d: any) => d.active !== false),
          supportChannels: all.supportChannels.filter((c: any) => c.active !== false) };
        delete settings.adminAlerts; delete settings.featureFlagAudiences;
        return ok({ latestVersion: settings.latestVersion, minVersion: settings.minVersion,
          apkUrl: settings.apkUrl, uiVersion: 0, uiUrl: "", uiHash: "",
          uiMinNativeVersion: 999999, featureFlags: settings.featureFlags,
          depositCatalog: settings.depositCatalog,
          supportChannels: settings.supportChannels,
          opsConfig: settings, settings });
      }
      // ---------- public auth ----------
      case "sendRegisterCode": {
        const email = str(b.email, 254).toLowerCase(), username = str(b.username, 50);
        if (!isEmail(email)) return err("invalid_email");
        if (!/^[\p{L}\p{N}_.-]{3,24}$/u.test(username)) return err("invalid_username");
        const byName = await profileBy({ username });
        if (byName && byName.email !== email) return err("username_taken");
        const byEmail = await profileBy({ email });
        // Existing account: do not send a registration code that could be
        // used to take it over; answer generically (login/reset instead).
        if (!byEmail) await auth("otp", { email, create_user: true,
          data: { username, invited_by: str(b.ref || b.invitationCode, 100) } });
        return ok({ cooldownSeconds: 60 });
      }
      case "completeRegistration": {
        const email = str(b.email, 254).toLowerCase();
        const password = String(b.password || "");
        if (!isEmail(email)) return err("invalid_email");
        if (password.length < 8) return err("weak_password");
        if (b.confirmPassword != null && String(b.confirmPassword) !== password)
          return err("password_mismatch");
        const v = await auth("verify", { type: "email", email, token: str(b.code, 20) });
        if (!v.user?.id || str(v.user.email, 254).toLowerCase() !== email)
          return err("invalid_code");
        let p = await profileById(v.user.id);
        for (let i = 0; !p && i < 5; i++) {
          await new Promise((r) => setTimeout(r, 400)); p = await profileById(v.user.id);
        }
        if (!p) return err("user_not_found");
        // A code for a long-existing account must not reset its password.
        const ageMs = Date.now() - new Date(v.user.created_at || p.created_at).getTime();
        if (ageMs > 60 * 60000) return err("account_exists");
        gateAccount(p);
        const r = await fetch(`${URL_}/auth/v1/admin/users/${v.user.id}`,
          { method: "PUT", headers: H, body: JSON.stringify({ password, email_confirm: true }) });
        if (!r.ok) return err("weak_password");
        const ref = str(b.ref || b.invitationCode, 100);
        const updates: Record<string, unknown> = { email_verified: true };
        if (b.acceptTerms) updates.terms_accepted_at = new Date().toISOString();
        if (ref && !p.invited_by) {
          const inv = await profileBy({ identifier: ref }).catch(() => null);
          if (inv && inv.id !== p.id) updates.invited_by = inv.id;
        }
        p = (await patch("profiles", `id=eq.${p.id}`, updates))[0] || p;
        await recordSession(p, b);
        return sessionOut(v, await profileOut(p), { isNewUser: true });
      }
      case "login": {
        const ident = str(b.identifier || b.username || b.email, 254);
        const p0 = ident ? await profileBy({ identifier: ident }) : null;
        if (!p0 || !b.password) return err("invalid_credentials");
        let v: any;
        try { v = await auth("token?grant_type=password",
          { email: p0.email, password: String(b.password) }); }
        catch { return err("invalid_credentials"); }
        const p = await profileById(v.user?.id || p0.id) || p0;
        gateAccount(p);
        if (p.two_factor_enabled) {
          const challenge = await insert("login_codes", { user_id: p.id,
            code_hash: await sha256(`2fa:${p.id}:${crypto.randomUUID()}`),
            expires_at: new Date(Date.now() + 10 * 60000).toISOString() });
          await auth("otp", { email: p.email, create_user: false });
          return ok({ requiresTwoFactor: true, challengeId: challenge.id,
            username: p.username, email: p.email, uid: p.uid });
        }
        await patch("profiles", `id=eq.${p.id}`,
          { last_login_at: new Date().toISOString() }).catch(() => {});
        await recordSession(p, b);
        return sessionOut(v, await profileOut(p));
      }

// ---------- Google ID token: direct JWKS verification (root fix) ----------
// No dependence on Supabase Auth provider Authorized Client IDs, which
// rejected the app token audience. Accept both known web audiences (+ env).
const GOOGLE_AUDIENCES = new Set([
  "893468995210-m4rm6gj0vj1f4gjf97m6aar8e83ggoje.apps.googleusercontent.com",
  "893468995210-q792o91l1tofg8fe5imjonhdkvmkttpi.apps.googleusercontent.com",
  "893468995210-3ihraaudjhb9dhkjkdnoqbt07n24tmig.apps.googleusercontent.com",
  ...(Deno.env.get("GOOGLE_AUDIENCES") || "").split(",").map((x) => x.trim()).filter(Boolean),
]);
const b64url = (x: string) => Uint8Array.from(
  atob(x.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - x.length % 4) % 4)),
  (c) => c.charCodeAt(0));
let googleJwks: { at: number; keys: any[] } | null = null;
async function verifyGoogleToken(token: string, nonce?: string) {
  const parts = token.split(".");
  if (parts.length !== 3) fail("google_token_invalid");
  let head: any, claims: any;
  try {
    head = JSON.parse(new TextDecoder().decode(b64url(parts[0])));
    claims = JSON.parse(new TextDecoder().decode(b64url(parts[1])));
  } catch { fail("google_token_invalid"); }
  if (head.alg !== "RS256" || !head.kid) fail("google_token_invalid");
  if (!["accounts.google.com", "https://accounts.google.com"].includes(claims.iss))
    fail("google_token_invalid");
  if (!GOOGLE_AUDIENCES.has(String(claims.aud || ""))) fail("google_audience_rejected");
  const now = Math.floor(Date.now() / 1000);
  if (!claims.exp || claims.exp < now - 60 || (claims.iat && claims.iat > now + 300))
    fail("google_token_expired");
  if (nonce && claims.nonce !== nonce) fail("google_token_invalid");
  const email = str(claims.email, 254).toLowerCase();
  if (!isEmail(email) || !(claims.email_verified === true || claims.email_verified === "true")) fail("google_email_unverified");
  if (!googleJwks || Date.now() - googleJwks.at > 3600000) {
    const r = await fetch("https://www.googleapis.com/oauth2/v3/certs");
    if (!r.ok) fail("google_keys_unavailable");
    googleJwks = { at: Date.now(), keys: (await r.json()).keys || [] };
  }
  const jwk = googleJwks.keys.find((k) => k.kid === head.kid);
  if (!jwk) { googleJwks = null; fail("google_token_invalid"); }
  const key = await crypto.subtle.importKey("jwk", jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key,
    b64url(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  if (!valid) fail("google_token_invalid");
  return { email, name: str(claims.name, 120), sub: str(claims.sub, 100),
    picture: str(claims.picture, 500) };
}
async function ensureGoogleUser(g: any, ref: string) {
  const existing = await profileBy({ email: g.email }).catch(() => null);
  if (existing) return { id: existing.id, profile: existing, isNew: false };
  // Find Auth user by email (profile may be missing), else create confirmed.
  let userId = "";
  const list = await fetch(`${URL_}/auth/v1/admin/users?per_page=1000`, { headers: H })
    .then((r) => r.json()).catch(() => ({}));
  userId = (list.users || []).find((u: any) =>
    str(u.email, 254).toLowerCase() === g.email)?.id || "";
  let isNew = false;
  if (!userId) {
    const base = (g.email.split("@")[0].replace(/[^A-Za-z0-9_.-]/g, "") || "user").slice(0, 20);
    const r = await fetch(`${URL_}/auth/v1/admin/users`, { method: "POST", headers: H,
      body: JSON.stringify({ email: g.email, email_confirm: true,
        user_metadata: { username: base, display_name: g.name || base,
          invited_by: ref || undefined, google_sub: g.sub } }) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !d.id) fail("google_user_create_failed");
    userId = d.id; isNew = true;
  }
  // Explicit profile creation (trigger may have raced/failed/conflicted).
  let p = await profileById(userId);
  for (let i = 0; !p && i < 8; i++) {
    const base = (g.email.split("@")[0].replace(/[^A-Za-z0-9_.-]/g, "") || "user").slice(0, 18);
    try {
      p = await insert("profiles", { id: userId,
        username: i ? `${base}${randomDigits(4)}` : base,
        email: g.email, display_name: g.name || base,
        uid: String(100000000 + Number(randomDigits(9)) % 900000000),
        referral_code: [...crypto.getRandomValues(new Uint8Array(4))]
          .map((x) => x.toString(16).padStart(2, "0")).join("").toUpperCase(),
        email_verified: true });
      await insert("asset_balances", { user_id: userId, asset: "USDT" }).catch(() => {});
    } catch { p = await profileById(userId); }
    if (!p) await new Promise((r) => setTimeout(r, 300));
  }
  if (!p) fail("google_profile_create_failed");
  return { id: userId, profile: p, isNew };
}
async function mintSession(email: string, userId: string) {
  const gen = await auth("admin/generate_link", { type: "magiclink", email });
  const hashed = gen.hashed_token || gen.properties?.hashed_token;
  if (!hashed) fail("google_session_failed");
  const v = await auth("verify", { type: "magiclink", token_hash: hashed });
  if (v.user?.id !== userId || !v.access_token) fail("google_session_failed");
  return v;
}
      case "googleLogin": {
        const credential = str(b.credential || b.idToken || b.id_token, 8192);
        if (!credential) return err("google_credential_missing");
        const ref = str(b.ref || b.invitationCode || b.referralCode, 100);
        let g: any, ensured: any;
        try {
          g = await verifyGoogleToken(credential, b.nonce ? str(b.nonce, 500) : undefined);
          ensured = await ensureGoogleUser(g, ref);
        } catch (e: any) {
          const code = /^google_[a-z_]+$/.test(e?.code || "") ? e.code : "google_login_failed";
          return err(code, { errorCode: code });
        }
        let p = ensured.profile;
        gateAccount(p);
        const isNewUser = ensured.isNew ||
          Date.now() - new Date(p.created_at).getTime() < 5 * 60000;
        if (isNewUser && ref && !p.invited_by) {
          const inv = await profileBy({ identifier: ref }).catch(() => null);
          if (inv && inv.id !== p.id)
            p = (await patch("profiles", `id=eq.${p.id}`, { invited_by: inv.id }))[0] || p;
        }
        if (p.two_factor_enabled) {
          const challenge = await insert("login_codes", { user_id: p.id,
            code_hash: await sha256(`2fa:${p.id}:${crypto.randomUUID()}`),
            expires_at: new Date(Date.now() + 10 * 60000).toISOString() });
          await auth("otp", { email: p.email, create_user: false });
          return ok({ requiresTwoFactor: true, challengeId: challenge.id,
            username: p.username, email: p.email, uid: p.uid });
        }
        let v: any;
        try { v = await mintSession(p.email, p.id); }
        catch { return err("google_session_failed", { errorCode: "google_session_failed" }); }
        await patch("profiles", `id=eq.${p.id}`,
          { last_login_at: new Date().toISOString(), email_verified: true }).catch(() => {});
        await recordSession(p, b);
        return sessionOut(v, await profileOut(p), { isNewUser });
      }
      case "verifyTwoFactorLogin": {
        // Requires the challenge issued after password/Google login PLUS
        // the emailed code. Username + code alone is not a login.
        const challengeId = str(b.challengeId || b.challenge_id, 100);
        if (!isUuid(challengeId)) return err("two_factor_challenge_required");
        const rows = await rest(`login_codes?id=eq.${esc(challengeId)}&used_at=is.null&limit=1`);
        const ch = rows?.[0];
        if (!ch || new Date(ch.expires_at) < new Date()) return err("invalid_code");
        const p0 = await profileById(ch.user_id);
        if (!p0) return err("invalid_code");
        const v = await auth("verify", { type: "email", email: p0.email, token: str(b.code, 20) });
        if (v.user?.id !== ch.user_id) return err("invalid_code");
        const claimed = await patch("login_codes",
          `id=eq.${ch.id}&used_at=is.null`, { used_at: new Date().toISOString() });
        if (!claimed.length) return err("invalid_code");
        const p = await profileById(ch.user_id);
        gateAccount(p);
        await recordSession(p, b);
        return sessionOut(v, await profileOut(p));
      }
      case "requestPasswordReset": {
        const email = str(b.email || b.identifier, 254).toLowerCase();
        if (isEmail(email)) {
          const p = await profileBy({ email }).catch(() => null);
          if (p && !p.deleted_at)
            await auth("recover", { email }).catch(() => {});
        }
        return ok({ cooldownSeconds: 60 }); // always: no account enumeration
      }
      case "verifyResetCode": {
        const email = str(b.email, 254).toLowerCase();
        if (!isEmail(email)) return err("invalid_code");
        const v = await auth("verify", { type: "recovery", email, token: str(b.code, 20) });
        return ok({ accessToken: v.access_token, refreshToken: v.refresh_token || "",
          expiresIn: v.expires_in ?? null });
      }
      case "completePasswordReset": {
        const password = String(b.newPassword || b.password || "");
        if (password.length < 8) return err("weak_password");
        if (b.confirmPassword != null && String(b.confirmPassword) !== password)
          return err("password_mismatch");
        let userId = "";
        const token = extractToken(req, b);
        if (token) { // preferred: token from verifyResetCode (code is consumed)
          const u = await verifyJwt(req, b);
          // Only a recovery/OTP session may reset without the code; a
          // normal password session must use changePassword instead.
          let amr: any[] = [];
          try { amr = JSON.parse(atob(token.split(".")[1].replace(/-/g, "+")
            .replace(/_/g, "/"))).amr || []; } catch { /* handled below */ }
          if (!amr.some((x: any) => ["otp", "recovery", "magiclink"]
              .includes(String(x?.method || x)))) return err("invalid_code");
          userId = u.id;
        } else {
          const email = str(b.email, 254).toLowerCase();
          if (!isEmail(email)) return err("invalid_code");
          const v = await auth("verify", { type: "recovery", email, token: str(b.code, 20) });
          userId = v.user?.id || "";
        }
        if (!userId) return err("invalid_code");
        const p = await profileById(userId);
        if (p?.deleted_at || p?.status === "deleted") return err("account_deleted");
        const r = await fetch(`${URL_}/auth/v1/admin/users/${userId}`,
          { method: "PUT", headers: H, body: JSON.stringify({ password }) });
        if (!r.ok) return err("weak_password");
        if (token) await fetch(`${URL_}/auth/v1/logout?scope=global`, { method: "POST",
          headers: { apikey: SRK, Authorization: `Bearer ${token}` } }).catch(() => {});
        await audit("password_reset", p?.username || userId);
        return ok({ reset: true });
      }
      case "refreshSession": {
        const refresh = str(b.refreshToken || b.refresh_token, 4096);
        if (!refresh) return err("UNAUTHORIZED");
        let v: any;
        try { v = await auth("token?grant_type=refresh_token", { refresh_token: refresh }); }
        catch { return err("UNAUTHORIZED"); }
        const p = await profileById(v.user?.id || "");
        gateAccount(p);
        return sessionOut(v, await profileOut(p));
      }
      case "logout": {
        const p = await requireUser(req, b);
        if (b.deviceId) await patch("device_sessions",
          `user_id=eq.${p.id}&device_id=eq.${esc(str(b.deviceId, 200))}`,
          { revoked_at: new Date().toISOString() }).catch(() => {});
        await fetch(`${URL_}/auth/v1/logout?scope=local`, { method: "POST",
          headers: { apikey: SRK, Authorization: `Bearer ${p._auth.token}` } }).catch(() => {});
        return ok({});
      }
      case "createLoginCode": {
        // Authenticated only: a username alone must never mint a login code.
        const p = await requireUser(req, b);
        await patch("login_codes", `user_id=eq.${p.id}&used_at=is.null`,
          { used_at: new Date().toISOString() }).catch(() => {});
        const code = randomDigits(8);
        await insert("login_codes", { user_id: p.id,
          code_hash: await sha256(`login:${SRK}:${code}`),
          expires_at: new Date(Date.now() + 5 * 60000).toISOString() });
        return ok({ code, expiresInSeconds: 300 });
      }
      case "redeemLoginCode": {
        const code = str(b.code, 20);
        if (!/^\d{8}$/.test(code)) return err("invalid_code");
        const hash = await sha256(`login:${SRK}:${code}`);
        const rows = await rest(
          `login_codes?code_hash=eq.${hash}&used_at=is.null&order=created_at.desc&limit=1`);
        const row = rows?.[0];
        if (!row || new Date(row.expires_at) < new Date()) return err("invalid_code");
        const claimed = await patch("login_codes", `id=eq.${row.id}&used_at=is.null`,
          { used_at: new Date().toISOString() });
        if (!claimed.length) return err("invalid_code");
        const p = await profileById(row.user_id);
        try {
          gateAccount(p);
          // Mint a real Supabase session (magic-link hash -> verify).
          const gen = await auth("admin/generate_link", { type: "magiclink", email: p.email });
          const hashed = gen.hashed_token || gen.properties?.hashed_token;
          if (!hashed) fail("login_code_session_failed");
          const v = await auth("verify", { type: "magiclink", token_hash: hashed });
          if (v.user?.id !== p.id) fail("login_code_session_failed");
          await recordSession(p, b);
          return sessionOut(v, await profileOut(p));
        } catch (e) {
          await patch("login_codes", `id=eq.${row.id}`, { used_at: null }).catch(() => {});
          throw e;
        }
      }
      case "resolveRef": {
        const ref = str(b.ref || b.referralCode || b.code || b.identifier, 100);
        if (!ref) return err("not_found");
        const rows = await rest(`profiles?or=(referral_code.eq.${esc(ref.toUpperCase())},uid.eq.${esc(ref)},username.eq.${esc(ref)})` +
          `&deleted_at=is.null&banned=eq.false&select=username,uid,display_name&limit=1`);
        return rows.length ? ok({ username: rows[0].username, uid: rows[0].uid,
          displayName: rows[0].display_name || "", name: rows[0].display_name || rows[0].username })
          : err("not_found");
      }
      // ---------- user operations (verified JWT) ----------
      case "sessionCheck": case "getProfile": case "getBalance": {
        const p = await requireUser(req, b);
        const daily = await todayProfit(p);
        return ok({ ...await profileOut(p), dailyProfit: daily, todayProfit: daily });
      }
      case "getAccountSummary": case "getHistory": case "getHistoryOnly": {
        const p = await requireUser(req, b);
        return summary(p);
      }
      case "createDeposit": {
        const p = await requireUser(req, b);
        await assertFeature("deposits", p);
        const amt = reqAmount(b.amount);
        const { ref, stored } = clientRef(p, b);
        const dup = await existingOp("deposits", p, stored, ref);
        if (dup) return ok({ id: dup.id, status: dup.status, duplicate: true,
          clientReference: ref, reference: ref });
        const id = await rpc("svc_create_deposit", { p_user: p.id, p_amount: amt,
          p_network: str(b.network, 100) || null, p_asset: str(b.asset, 20) || "USDT",
          p_address: str(b.depositAddress || b.address || b.wallet, 500) || null,
          p_txid: str(b.txid || b.txId, 500) || null, p_client_reference: stored });
        return ok({ id, status: "pending", duplicate: false,
          clientReference: ref, reference: ref }); // silent for user, admin alert only
      }
      case "withdraw": case "createWithdrawal": case "requestWithdrawal": {
        const p = await requireUser(req, b);
        await assertFeature("withdrawals", p);
        const amt = reqAmount(b.amount);
        const wallet = str(b.wallet || b.address || b.walletAddress || b.wallet_address ||
          b.destination || b.destinationAddress, 500);
        if (!wallet) return err("invalid_address");
        const pw = requireFundPwPresent(p, b);
        const { ref, stored } = clientRef(p, b);
        const dup = await existingOp("withdrawals", p, stored, ref);
        if (dup) return ok({ id: dup.id, status: dup.status, withdrawalStatus: dup.status,
          duplicate: true, clientReference: ref, reference: ref,
          wallet, address: wallet, walletAddress: wallet });
        const id = await rpc("svc_create_withdrawal", { p_user: p.id, p_amount: amt,
          p_address: wallet, p_network: str(b.network, 100) || null,
          p_fund_password: pw, p_client_reference: stored });
        const fresh = await profileById(p.id);
        return ok({ id, status: "pending", withdrawalStatus: "pending", duplicate: false,
          clientReference: ref, reference: ref, amount: amt,
          wallet, address: wallet, walletAddress: wallet,
          network: str(b.network, 100) || null,
          newBalance: fresh ? Number(fresh.balance) : null,
          balance: fresh ? Number(fresh.balance) : null });
      }
      case "cancelWithdrawal": {
        const p = await requireUser(req, b);
        const id = str(b.id || b.withdrawalId, 100);
        if (!isUuid(id)) return err("invalid_id");
        const result = await rpc("svc_cancel_withdrawal", { p_user: p.id, p_id: id });
        return ok({ result, status: result === "ok" ? "cancelled" : result });
      }
      case "submitCode": {
        const p = await requireUser(req, b);
        await assertFeature("sync_codes", p);
        const code = str(b.code, 200);
        if (!code) return err("code_invalid");
        const { ref, stored } = clientRef(p, b);
        const dup = await existingOp("sync_codes", p, stored, ref);
        if (dup) { const [row] = await enrich("sync_codes", [dup], p.id);
          return ok({ id: dup.id, status: dup.status, codeStatus: dup.status,
            duplicate: true, clientReference: ref, reference: ref, ...row }); }
        const id = await rpc("svc_submit_sync_code", { p_user: p.id, p_code: code,
          p_client_reference: stored });
        const rows = await rest(`sync_codes?id=eq.${esc(id)}&limit=1`).catch(() => []);
        const [row] = rows.length ? await enrich("sync_codes", rows, p.id) : [{}];
        return ok({ id, status: "pending", codeStatus: "pending", duplicate: false,
          clientReference: ref, reference: ref, ...row });
      }
      case "activateAutoInvestPlan": {
        const p = await requireUser(req, b);
        await assertFeature("plans", p);
        const amt = reqAmount(b.amount);
        const { ref, stored } = clientRef(p, b);
        const dup = await existingOp("plans", p, stored, ref);
        if (dup) { const [row] = await enrich("plans", [dup], p.id);
          return ok({ id: dup.id, status: dup.status, duplicate: true,
            clientReference: ref, reference: ref, plan: row }); }
        const id = await rpc("svc_activate_plan", { p_user: p.id,
          p_plan_code: str(b.planCode || b.plan || b.code, 50), p_amount: amt,
          p_coin: str(b.coin, 20) || "USDT", p_client_reference: stored });
        const rows = await rest(`plans?id=eq.${esc(id)}&limit=1`).catch(() => []);
        const [row] = rows.length ? await enrich("plans", rows, p.id) : [null];
        const fresh = await profileById(p.id);
        return ok({ id, status: "active", duplicate: false, clientReference: ref,
          reference: ref, plan: row, balance: fresh ? Number(fresh.balance) : null,
          newBalance: fresh ? Number(fresh.balance) : null });
      }
      case "transferInternal": {
        const p = await requireUser(req, b);
        await assertFeature("transfers", p);
        const amt = reqAmount(b.amount);
        const recipientUid = str(b.recipientUid || b.toUid || b.recipient_uid ||
          b.to_uid || b.uid || b.recipient, 100);
        if (!recipientUid) return err("recipient_not_found");
        const recipient = await profileBy({ uid: recipientUid });
        if (!recipient || recipient.id === p.id || recipient.deleted_at || recipient.banned)
          return err("recipient_not_found");
        const pw = requireFundPwPresent(p, b);
        const { ref, stored } = clientRef(p, b);
        const dup = await existingOp("transfers", p, stored, ref);
        if (dup) { const [row] = await enrich("transfers", [dup], p.id);
          return ok({ id: dup.id, status: dup.status, duplicate: true,
            clientReference: ref, reference: ref, transfer: row, ...row }); }
        await verifyFundPassword(p, pw);
        const id = await rpc("svc_transfer_internal", { p_user: p.id,
          p_to_uid: recipientUid, p_amount: amt, p_note: str(b.note, 500) || null,
          p_client_reference: stored });
        const fresh = await profileById(p.id);
        return ok({ id, status: "completed", duplicate: false, amount: amt,
          asset: "USDT", fee: 0, total: amt, recipientAmount: amt,
          recipient: recipient.username, recipientUid, toUid: recipientUid,
          toUsername: recipient.username, clientReference: ref, reference: ref,
          createdAt: new Date().toISOString(),
          newBalance: fresh ? Number(fresh.balance) : null,
          balance: fresh ? Number(fresh.balance) : null });
      }
      case "swapAssets": {
        const p = await requireUser(req, b);
        await assertFeature("swaps", p);
        const from = str(b.fromAsset || b.from || b.from_asset, 20).toUpperCase();
        const to = str(b.toAsset || b.to || b.to_asset, 20).toUpperCase();
        if (!SWAP_ASSETS.includes(from) || !SWAP_ASSETS.includes(to) || from === to)
          return err("invalid_pair");
        const amt = reqAmount(b.fromAmount ?? b.amount);
        const pw = requireFundPwPresent(p, b);
        const { ref, stored } = clientRef(p, b);
        const dup = await existingOp("swaps", p, stored, ref);
        if (dup) { const [row] = await enrich("swaps", [dup], p.id);
          return ok({ id: dup.id, status: dup.status, duplicate: true,
            clientReference: ref, reference: ref, swap: row, ...row }); }
        await verifyFundPassword(p, pw);
        // Rate is computed server-side from live prices; a client-supplied
        // rate is only a divergence guard (>1% stops the swap).
        const [priceFrom, priceTo] = await Promise.all(
          [assetPriceUsd(from), assetPriceUsd(to)]);
        const rate = priceFrom / priceTo;
        const clientRate = posNum(b.rate);
        if (clientRate && Math.abs(clientRate - rate) / rate > 0.01)
          return err("price_diverged");
        const id = await rpc("svc_swap_assets", { p_user: p.id, p_from: from,
          p_from_amount: amt, p_to: to, p_rate: rate, p_client_reference: stored });
        const rows = await rest(`swaps?id=eq.${esc(id)}&limit=1`).catch(() => []);
        const [row] = rows.length ? await enrich("swaps", rows, p.id) : [{}];
        const fresh = await profileById(p.id);
        return ok({ id, status: "completed", duplicate: false,
          fromAsset: from, from, toAsset: to, to, fromAmount: amt, amount: amt,
          toAmount: row.toAmount ?? amt * rate, rate,
          clientReference: ref, reference: ref,
          newBalance: fresh ? Number(fresh.balance) : null,
          balance: fresh ? Number(fresh.balance) : null, swap: row });
      }
      case "setFundPassword": {
        const p = await requireUser(req, b);
        const fp = String(b.newFundPassword || b.fundPassword || "");
        if (fp.length < 6) return err("fund_password_too_short");
        if (p.fund_password_hash) { // changing requires the current one
          const cur = String(b.currentFundPassword || b.current_fund_password || "");
          if (!cur) return err("fund_password_required");
          await verifyFundPassword(p, cur);
        }
        await rpc("svc_set_fund_password", { p_user: p.id, p_password: fp });
        return ok({ fundPasswordEnabled: true, status: "completed" });
      }

      case "listAutoInvestPlans": case "getAutoInvestPlans": {
        const p = await requireUser(req, b);
        const [plans, payouts] = await Promise.all([
          rest(`plans?user_id=eq.${p.id}&order=created_at.desc`),
          rest(`plan_payouts?user_id=eq.${p.id}&order=paid_at.desc&limit=100`).catch(() => []),
        ]);
        return ok({ plans: await enrich("plans", plans, p.id),
          payouts: payouts.map((x: any) => ({ ...sanitize(x), planId: x.plan_id,
            dayNumber: x.day_number, paidAt: x.paid_at, amount: Number(x.amount) })),
          balance: Number(p.balance) });
      }
      case "getDeposits": case "getWithdrawals": case "getTransfers":
      case "getSwaps": case "getCodes": {
        const p = await requireUser(req, b);
        const table = { getDeposits: "deposits", getWithdrawals: "withdrawals",
          getTransfers: "transfers", getSwaps: "swaps", getCodes: "sync_codes" }[action];
        const col = action === "getTransfers"
          ? `or=(from_user.eq.${p.id},to_user.eq.${p.id})` : `user_id=eq.${p.id}`;
        const items = await enrich(table,
          await rest(`${table}?${col}&order=created_at.desc&limit=100`), p.id);
        const key = { deposits: "deposits", withdrawals: "withdrawals",
          transfers: "transfers", swaps: "swaps", sync_codes: "codes" }[table];
        return ok({ items, [key]: items });
      }
      case "getOperationByReference": {
        const p = await requireUser(req, b);
        const ref = str(b.clientReference || b.reference, 128);
        if (!ref) return ok({ found: false });
        for (const t of ["deposits", "withdrawals", "transfers", "swaps", "sync_codes", "plans"]) {
          const row = await existingOp(t, p, `${p.id}:${ref}`, ref);
          if (row) { const [op] = await enrich(t, [row], p.id);
            const kind = t === "sync_codes" ? "code" : t.replace(/s$/, "");
            return ok({ found: true, kind, kinds: t, operation: op, status: row.status }); }
        }
        return ok({ found: false });
      }
      case "listInbox": {
        const p = await requireUser(req, b);
        const items = await enrich("notification_inbox",
          await rest(`notification_inbox?user_id=eq.${p.id}&order=created_at.desc&limit=100`), p.id);
        return ok({ items, notifications: items,
          unreadCount: items.filter((i: any) => !i.read).length });
      }
      case "markInboxRead": case "clearInbox": {
        const p = await requireUser(req, b);
        if (action === "clearInbox") {
          await rest(`notification_inbox?user_id=eq.${p.id}`,
            { method: "DELETE", headers: { Prefer: "return=minimal" } });
        } else {
          const ids = (Array.isArray(b.ids) ? b.ids : [b.id]).filter(Boolean).map(String);
          if (ids.some((x) => !isUuid(x))) return err("invalid_id");
          await patch("notification_inbox",
            `user_id=eq.${p.id}${ids.length ? `&id=in.(${ids.map(esc).join(",")})` : ""}`,
            { read_at: new Date().toISOString() });
        }
        return ok({});
      }
      case "registerPushToken": {
        const p = await requireUser(req, b);
        const token = str(b.token, 1000);
        if (token.length < 10) return err("invalid_token");
        await rest("push_tokens?on_conflict=token", { method: "POST",
          headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
          body: JSON.stringify({ user_id: p.id, device_id: str(b.deviceId, 200) || null,
            token, platform: str(b.platform, 100) || null,
            language: str(b.language || b.lang, 10) || "ar",
            updated_at: new Date().toISOString() }) });
        return ok({});
      }
      case "createSupportTicket": {
        const p = await requireUser(req, b);
        await assertFeature("support", p);
        const message = str(b.message || b.body, 5000);
        const subject = str(b.subject, 200) || message.slice(0, 80);
        if (!message && !subject) return err("empty_ticket");
        const t = await insert("support_tickets", { user_id: p.id,
          category: str(b.category, 100) || null, subject: subject || null,
          related_ref: str(b.relatedRef || b.reference, 200) || null });
        if (message) await insert("support_messages",
          { ticket_id: t.id, sender: "user", body: message });
        const [ticket] = await enrich("support_tickets", [t], p.id);
        return ok({ id: t.id, ticketId: t.id, status: t.status, ticket });
      }
      case "listSupportTickets": {
        const p = await requireUser(req, b);
        const rows = await rest(`support_tickets?user_id=eq.${p.id}&order=updated_at.desc&limit=100`);
        const tickets = await enrich("support_tickets", rows, p.id);
        if (rows.length) {
          const msgs = await rest(`support_messages?ticket_id=in.(${rows.map((r: any) => r.id).join(",")})` +
            `&order=created_at.desc&limit=500`).catch(() => []);
          for (const t of tickets) {
            const mine = msgs.filter((m: any) => m.ticket_id === t.id);
            t.messageCount = mine.length;
            t.lastMessage = mine[0]?.body || "";
            t.messages = (await enrich("support_messages", [...mine].reverse(), p.id));
          }
        }
        return ok({ tickets, items: tickets });
      }
      case "replySupportTicket": {
        const p = await requireUser(req, b);
        const ticketId = str(b.ticketId || b.ticket_id || b.id, 100);
        if (!isUuid(ticketId)) return err("invalid_id");
        const message = str(b.message || b.body, 5000);
        if (!message) return err("empty_message");
        const t = await rest(`support_tickets?id=eq.${esc(ticketId)}&user_id=eq.${p.id}&limit=1`);
        if (!t.length) return err("not_found");
        await insert("support_messages", { ticket_id: ticketId, sender: "user", body: message });
        await patch("support_tickets", `id=eq.${ticketId}`,
          { status: "open", updated_at: new Date().toISOString() });
        return ok({ id: ticketId, ticketId, status: "open" });
      }
      case "getSupportMessages": {
        const p = await requireUser(req, b);
        const ticketId = str(b.ticketId || b.ticket_id || b.id, 100);
        if (!isUuid(ticketId)) return err("invalid_id");
        const t = await rest(`support_tickets?id=eq.${esc(ticketId)}&user_id=eq.${p.id}&limit=1`);
        if (!t.length) return err("not_found");
        const messages = await enrich("support_messages",
          await rest(`support_messages?ticket_id=eq.${ticketId}&order=created_at.asc`), p.id);
        const [ticket] = await enrich("support_tickets", t, p.id);
        return ok({ messages, items: messages, ticket, ticketId, id: ticketId });
      }
      case "createPriceAlert": {
        const p = await requireUser(req, b);
        await assertFeature("price_alerts", p);
        const symbol = str(b.symbol, 30).toUpperCase();
        const condRaw = str(b.condition || b.direction, 30).toLowerCase();
        const direction = ["above", "over", "gt", ">", ">=", "greater_than", "up"].includes(condRaw)
          ? "above" : ["below", "under", "lt", "<", "<=", "less_than", "down"].includes(condRaw)
          ? "below" : null;
        const target = posNum(b.target ?? b.targetPrice ?? b.price);
        if (!/^[A-Z0-9]{2,20}$/.test(symbol) || !direction || !target)
          return err("invalid_price_alert");
        const r = await insert("price_alerts", { user_id: p.id, symbol,
          direction, target_price: target });
        const [alert] = await enrich("price_alerts", [r], p.id);
        return ok({ id: r.id, alert, symbol, condition: direction, direction,
          target, targetPrice: target });
      }
      case "listPriceAlerts": {
        const p = await requireUser(req, b);
        const alerts = await enrich("price_alerts",
          await rest(`price_alerts?user_id=eq.${p.id}&active=eq.true&order=created_at.desc`), p.id);
        return ok({ alerts, items: alerts });
      }
      case "deletePriceAlert": {
        const p = await requireUser(req, b);
        const id = str(b.id || b.alertId, 100);
        if (!isUuid(id)) return err("invalid_id");
        const rows = await patch("price_alerts", `id=eq.${esc(id)}&user_id=eq.${p.id}`,
          { active: false });
        if (!rows.length) return err("not_found");
        return ok({ id, deleted: true });
      }
      case "updateProfile": {
        const p = await requireUser(req, b);
        const updates: Record<string, unknown> = {};
        if (b.displayName != null || b.name != null)
          updates.display_name = str(b.displayName ?? b.name, 100) || null;
        if (b.language != null || b.lang != null)
          updates.language = str(b.language ?? b.lang, 10) || p.language;
        let avatarSaved = false, avatarDeleted = false;
        const dataUrl = str(b.avatarDataUrl || b.avatar_data_url || "", 8000000);
        const avatarB64 = b.avatarBase64 || (dataUrl.startsWith("data:") ? dataUrl : "");
        if (b.avatarDelete === true || b.avatar === null || b.avatarUrl === null) {
          updates.avatar_path = null; updates.avatar_url = null; avatarDeleted = true;
        } else if (avatarB64) {
          const path = await uploadImage("avatars", p.id, "avatar",
            { base64: avatarB64, mimeType: b.avatarMimeType }, 6000000);
          updates.avatar_path = path; updates.avatar_url = null; avatarSaved = true;
        } else {
          const url = str(b.avatarUrl || b.avatar_url || b.avatar, 1000);
          const path = str(b.avatarPath || b.avatar_path, 500);
          if (url && /^https:\/\//.test(url)) {
            updates.avatar_url = url; updates.avatar_path = null; avatarSaved = true;
          } else if (path) {
            if (!path.startsWith(`${p.id}/`)) return err("invalid_avatar_path");
            updates.avatar_path = path; updates.avatar_url = null; avatarSaved = true;
          } else if (url) return err("invalid_avatar_url");
        }
        const fresh = Object.keys(updates).length
          ? (await patch("profiles", `id=eq.${p.id}`, updates))[0] || p : p;
        return ok({ ...await profileOut(fresh), avatarSaved, avatarDeleted,
          status: "completed" });
      }
      case "getTeam": case "getReferrals": {
        const p = await requireUser(req, b);
        const members = await rest(`profiles?invited_by=eq.${p.id}` +
          `&select=id,username,uid,display_name,created_at,balance&order=created_at.desc`);
        const memberRows = members.map((m: any) => ({ username: m.username, uid: m.uid,
          displayName: m.display_name || "", name: m.display_name || m.username,
          level: 1, createdAt: m.created_at, joinedAt: m.created_at }));
        const l2Rows = members.length ? await rest(
          `profiles?invited_by=in.(${members.map((m: any) => m.id).join(",")})` +
          `&select=username,uid,display_name,created_at,invited_by&order=created_at.desc`)
          .catch(() => []) : [];
        const level2Members = l2Rows.map((m: any) => ({ username: m.username,
          uid: m.uid, displayName: m.display_name || "",
          name: m.display_name || m.username, level: 2,
          createdAt: m.created_at, joinedAt: m.created_at }));
        const base = { code: p.referral_code, referralCode: p.referral_code,
          inviteCode: p.referral_code,
          link: `https://exurs7app.github.io/VaultaX2/?ref=${p.referral_code}`,
          referralLink: `https://exurs7app.github.io/VaultaX2/?ref=${p.referral_code}`,
          inviteLink: `https://exurs7app.github.io/VaultaX2/?ref=${p.referral_code}`,
          username: p.username, uid: p.uid, teamCount: members.length,
          teamEarnings: Number(p.team_earnings || 0),
          level1: members.length, level1Count: members.length,
          level2: level2Members.length, level2Count: level2Members.length,
          rates: { level1: 0.20, level2: 0, profitRate: 0.20, directOnly: true },
          totals: { members: members.length, level1: members.length,
            level2: level2Members.length, earnings: Number(p.team_earnings || 0) },
          members: memberRows, team: memberRows, level2Members };
        if (action === "getTeam") return ok(base);
        const rewards = await enrich("referral_rewards",
          await rest(`referral_rewards?referrer_id=eq.${p.id}&order=created_at.desc&limit=100`), p.id);
        return ok({ ...base, items: rewards, referrals: rewards, rewards });
      }
      case "getUserByUID": {
        await requireUser(req, b);
        const uid = str(b.uid || b.recipientUid || b.toUid || b.identifier, 100);
        const rows = await rest(`profiles?uid=eq.${esc(uid)}&deleted_at=is.null&banned=eq.false` +
          `&select=username,uid,display_name&limit=1`);
        return rows.length ? ok({ username: rows[0].username, uid: rows[0].uid,
          recipientUid: rows[0].uid, toUid: rows[0].uid,
          displayName: rows[0].display_name || "",
          name: rows[0].display_name || rows[0].username }) : err("not_found");
      }
      case "listSessions": {
        const p = await requireUser(req, b);
        if (b.deviceId) await recordSession(p, b);
        const rows = await rest(`device_sessions?user_id=eq.${p.id}&revoked_at=is.null` +
          `&order=last_seen_at.desc&limit=50`);
        const sessions = (await enrich("device_sessions", rows, p.id))
          .map((s: any) => ({ ...s, username: p.username,
            current: !!b.deviceId && s.device_id === str(b.deviceId, 200) }));
        return ok({ sessions, items: sessions });
      }
      case "revokeSession": case "revokeOtherSessions": {
        const p = await requireUser(req, b);
        let filter: string;
        if (action === "revokeSession") {
          const sid = str(b.sessionId || b.id, 100);
          const targetDevice = str(b.targetDeviceId, 200);
          if (isUuid(sid)) filter = `id=eq.${esc(sid)}&user_id=eq.${p.id}`;
          else if (targetDevice)
            filter = `user_id=eq.${p.id}&device_id=eq.${esc(targetDevice)}`;
          else return err("invalid_id");
        } else {
          filter = `user_id=eq.${p.id}` +
            (b.deviceId ? `&device_id=neq.${esc(str(b.deviceId, 200))}` : "");
        }
        const rows = await patch("device_sessions", `${filter}&revoked_at=is.null`,
          { revoked_at: new Date().toISOString() });
        return ok({ revoked: rows.length, status: "completed" });
      }
      case "saveWithdrawalAddress": {
        const p = await requireUser(req, b);
        const network = str(b.network, 100);
        const address = str(b.address || b.wallet || b.walletAddress, 500);
        if (!network || !address) return err("invalid_address");
        await rest("withdrawal_addresses?on_conflict=user_id,network", { method: "POST",
          headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
          body: JSON.stringify({ user_id: p.id, network, address }) });
        const addrs = await rest(`withdrawal_addresses?user_id=eq.${p.id}`);
        const withdrawalAddresses: Record<string, string> = {};
        for (const a of addrs) withdrawalAddresses[a.network] = a.address;
        return ok({ network, address, wallet: address, walletAddress: address,
          withdrawalAddresses });
      }
      case "changePassword": {
        const p = await requireUser(req, b);
        const current = String(b.currentPassword || b.oldPassword || "");
        const next = String(b.newPassword || "");
        if (next.length < 8) return err("weak_password");
        if (b.confirmPassword != null && String(b.confirmPassword) !== next)
          return err("password_mismatch");
        try { await auth("token?grant_type=password", { email: p.email, password: current }); }
        catch { return err("invalid_credentials"); }
        const r = await fetch(`${URL_}/auth/v1/admin/users/${p.id}`,
          { method: "PUT", headers: H, body: JSON.stringify({ password: next }) });
        if (!r.ok) return err("weak_password");
        return ok({ status: "completed" });
      }
      case "requestEmailChange": {
        const p = await requireUser(req, b);
        const newEmail = str(b.newEmail || b.email, 254).toLowerCase();
        if (!isEmail(newEmail) || newEmail === p.email) return err("invalid_email");
        const taken = await profileBy({ email: newEmail });
        if (taken && taken.id !== p.id) return err("email_taken");
        const r = await fetch(`${URL_}/auth/v1/user`, { method: "PUT",
          headers: { apikey: SRK, Authorization: `Bearer ${p._auth.token}`,
            "Content-Type": "application/json" },
          body: JSON.stringify({ email: newEmail }) });
        if (!r.ok) return err("email_change_failed");
        await insert("auth_events", { user_id: p.id, email: newEmail,
          action: "email_change_requested" }).catch(() => {});
        return ok({ cooldownSeconds: 60, pendingEmail: newEmail });
      }
      case "confirmEmailChange": {
        const p = await requireUser(req, b);
        const newEmail = str(b.newEmail || b.email, 254).toLowerCase();
        if (!isEmail(newEmail)) return err("invalid_email");
        const v = await auth("verify", { type: "email_change", email: newEmail,
          token: str(b.code, 20) });
        if (v.user?.id !== p.id) return err("invalid_code");
        const fresh = (await patch("profiles", `id=eq.${p.id}`, { email: newEmail }))[0] || p;
        return ok({ ...await profileOut(fresh), status: "completed" });
      }
      case "requestFundPasswordReset": {
        const p = await requireUser(req, b);
        await auth("otp", { email: p.email, create_user: false });
        return ok({ cooldownSeconds: 60 });
      }
      case "resetFundPassword": {
        const p = await requireUser(req, b);
        const fp = String(b.newFundPassword || b.fundPassword || "");
        if (fp.length < 6) return err("fund_password_too_short");
        const v = await auth("verify", { type: "email", email: p.email,
          token: str(b.code, 20) });
        if (v.user?.id !== p.id) return err("invalid_code");
        await rpc("svc_set_fund_password", { p_user: p.id, p_password: fp });
        return ok({ fundPasswordEnabled: true, status: "completed" });
      }
      case "setTwoFactor": {
        const p = await requireUser(req, b);
        const enabled = b.enabled === true || b.twoFactor === true;
        if (enabled === !!p.two_factor_enabled)
          return ok({ twoFactorEnabled: enabled, twoFactor: enabled, pendingCode: false });
        const code = str(b.code, 20);
        if (!code) { // step 1: email a confirmation code
          await auth("otp", { email: p.email, create_user: false });
          return ok({ twoFactorEnabled: !!p.two_factor_enabled,
            twoFactor: !!p.two_factor_enabled, pendingCode: true });
        }
        const v = await auth("verify", { type: "email", email: p.email, token: code });
        if (v.user?.id !== p.id) return err("invalid_code");
        await patch("profiles", `id=eq.${p.id}`, { two_factor_enabled: enabled });
        return ok({ twoFactorEnabled: enabled, twoFactor: enabled, pendingCode: false });
      }
      case "submitVerification": {
        const p = await requireUser(req, b);
        if (p.verification_status === "verified") return err("already_verified");
        const files = Array.isArray(b.files) ? b.files : [];
        // Client-supplied storage paths/URLs are never accepted for KYC.
        for (const f of files) if (f && (f.path || f.url || f.storagePath))
          return err("kyc_path_not_accepted");
        if (b.frontPath || b.backPath || b.frontUrl || b.backUrl)
          return err("kyc_path_not_accepted");
        const pick = (key: string, b64: unknown, mime: unknown) =>
          files.find((f: any) => f.key === key || f.name === key) ||
          (b64 ? { base64: b64, mimeType: mime } : null);
        const front = pick("front", b.frontBase64 || b.frontImageBase64,
          b.mimeType || b.frontMimeType);
        const back = pick("back", b.backBase64 || b.backImageBase64, b.backMimeType);
        const selfie = pick("selfie", b.selfieBase64, b.selfieMimeType);
        if (!front) return err("kyc_front_required");
        const frontPath = await uploadKyc(p.id, "front", front);
        if (!frontPath) return err("invalid_kyc_image");
        const backPath = back ? await uploadKyc(p.id, "back", back) : null;
        if (back && !backPath) return err("invalid_kyc_image");
        const selfiePath = selfie ? await uploadKyc(p.id, "selfie", selfie) : null;
        const identity = { ...identityOf(p),
          fullName: str(b.fullName || b.name, 200) || identityOf(p).fullName || "",
          docType: str(b.docType || b.documentType, 100),
          documentType: str(b.documentType || b.docType, 100),
          idNumber: str(b.idNumber || b.documentNumber, 100),
          dateOfBirth: str(b.dateOfBirth || b.dob, 30),
          nationality: str(b.nationality, 100), residence: str(b.residence, 100),
          country: str(b.country || b.countryCode || b.residence, 100),
          issueCountry: str(b.issueCountry, 100),
          ...(selfiePath ? { selfiePath } : {}) };
        const submittedAt = new Date().toISOString();
        const { ref, stored } = clientRef(p, b);
        await patch("profiles", `id=eq.${p.id}`, { verification_status: "pending",
          verification_front_path: frontPath,
          verification_back_path: backPath || p.verification_back_path || null,
          verification_submitted_at: submittedAt, verification_reference: stored,
          verification_reject_reason: null,
          verification_note: JSON.stringify(identity) });
        return ok({ verificationStatus: "pending", status: "pending",
          verificationSubmittedAt: submittedAt, submittedAt,
          clientReference: ref, reference: ref, identity });
      }
      case "deleteAccount": {
        const p = await requireUser(req, b);
        if (b.code) {
          const v = await auth("verify", { type: "email", email: p.email,
            token: str(b.code, 20) });
          if (v.user?.id !== p.id) return err("invalid_code");
        } else {
          try { await auth("token?grant_type=password",
            { email: p.email, password: String(b.password || "") }); }
          catch { return err("invalid_credentials"); }
        }
        await patch("profiles", `id=eq.${p.id}`,
          { deleted_at: new Date().toISOString(), status: "deleted" });
        await patch("device_sessions", `user_id=eq.${p.id}&revoked_at=is.null`,
          { revoked_at: new Date().toISOString() }).catch(() => {});
        await rest(`push_tokens?user_id=eq.${p.id}`,
          { method: "DELETE", headers: { Prefer: "return=minimal" } }).catch(() => {});
        await audit("user_delete_account", p.username);
        return ok({ deleted: true, status: "completed" });
      }
      case "resendWelcome": {
        const p = await requireUser(req, b);
        const n = await notify(p.id, "welcome", "مرحباً بك في VaultaX", "");
        return ok({ ...n, sent: n.pushSent });
      }

      // ---------- admin (master password, audited) ----------
      case "adminLogin": {
        await requireAdmin(req, b);
        return ok({ admin: true });
      }
      case "adminDashboard": case "adminDeposits": case "adminUsers": case "adminTrades": {
        await requireAdmin(req, b);
        const [deposits, withdrawals, codes, users, tickets, kyc] = await Promise.all([
          rest("deposits?status=eq.pending&order=created_at.desc&limit=100"),
          rest("withdrawals?status=eq.pending&order=created_at.desc&limit=100"),
          rest("sync_codes?status=eq.pending&order=created_at.desc&limit=100"),
          rest("profiles?select=username,email,uid,balance,banned,verification_status,status,created_at&order=created_at.desc&limit=200"),
          rest("support_tickets?status=in.(open,answered)&select=id&limit=1000").catch(() => []),
          rest("profiles?verification_status=eq.pending&select=id&limit=1000").catch(() => []),
        ]);
        const dep = await enrich("deposits", deposits);
        const wdr = await enrich("withdrawals", withdrawals);
        const cod = await enrich("sync_codes", codes);
        const usr = users.map((u: any) => ({ ...sanitize(u), balance: Number(u.balance),
          verificationStatus: u.verification_status, createdAt: u.created_at,
          accountStatus: u.banned ? "banned" : u.status }));
        const counts = { deposits: dep.length, withdrawals: wdr.length, codes: cod.length,
          trades: cod.length, users: usr.length, support: tickets.length, kyc: kyc.length,
          pendingDeposits: dep.length, pendingWithdrawals: wdr.length,
          pendingCodes: cod.length, pendingKyc: kyc.length, openTickets: tickets.length };
        const stats = { ...counts, counts,
          totalBalance: usr.reduce((a: number, u: any) => a + u.balance, 0),
          banned: usr.filter((u: any) => u.banned).length,
          verified: usr.filter((u: any) => u.verification_status === "verified").length };
        if (action === "adminDeposits") return ok({ deposits: dep, items: dep, counts, stats });
        if (action === "adminUsers") return ok({ users: usr, items: usr, counts, stats });
        if (action === "adminTrades") return ok({ codes: cod, trades: cod, items: cod, counts, stats });
        return ok({ deposits: dep, withdrawals: wdr, codes: cod, trades: cod,
          users: usr, counts, stats });
      }
      case "adminDecideDeposit": case "adminDecideWithdrawal": case "adminDecideTrade": {
        await requireAdmin(req, b);
        const id = str(b.id || b.row, 100);
        if (!isUuid(id)) return err("invalid_id");
        const approve = decisionOf(b);
        if (approve === null) return err("invalid_decision");
        const fn = { adminDecideDeposit: "decide_deposit",
          adminDecideWithdrawal: "decide_withdrawal",
          adminDecideTrade: "decide_sync_code" }[action];
        const args: Record<string, unknown> = { p_id: id, p_approve: approve, p_admin: "admin" };
        const approvedAmount = b.approvedAmount ?? b.amount;
        if (action !== "adminDecideTrade" && approve && approvedAmount != null) {
          const amt = posNum(approvedAmount);
          if (!amt) return err("invalid_amount");
          args.p_approved_amount = amt;
        }
        const result = await rpc(fn, args);
        await audit(action, id, { approve, approvedAmount: args.p_approved_amount ?? null, result });
        return ok({ result, status: result === "already_decided" ? "already_decided"
          : approve ? "approved" : "rejected", id });
      }
      case "adminBulkDecide": {
        await requireAdmin(req, b);
        const kindRaw = str(b.kind || b.type, 50).toLowerCase();
        const kindMap: Record<string, [string, string, string]> = {
          deposit: ["decide_deposit", "deposit", "deposits"],
          deposits: ["decide_deposit", "deposit", "deposits"],
          withdrawal: ["decide_withdrawal", "withdrawal", "withdrawals"],
          withdrawals: ["decide_withdrawal", "withdrawal", "withdrawals"],
          trade: ["decide_sync_code", "trade", "trades"],
          trades: ["decide_sync_code", "trade", "trades"],
          code: ["decide_sync_code", "code", "codes"],
          codes: ["decide_sync_code", "code", "codes"],
          sync_code: ["decide_sync_code", "code", "codes"],
          sync_codes: ["decide_sync_code", "code", "codes"],
        };
        const mapped = kindMap[kindRaw];
        if (!mapped) return err("invalid_kind");
        const approve = decisionOf(b);
        if (approve === null) return err("invalid_decision");
        const rawIds = Array.isArray(b.ids) ? b.ids
          : Array.isArray(b.rows) ? b.rows
          : Array.isArray(b.items) ? b.items.map((x: any) => x?.id || x?.row) : [];
        const ids = [...new Set(rawIds.map((x: any) => str(x, 100)).filter(Boolean))];
        if (!ids.length || ids.length > 200) return err("invalid_ids");
        const results = [];
        for (const id of ids) {
          if (!isUuid(id)) { results.push({ id, ok: false, error: "invalid_id" }); continue; }
          try {
            const args: Record<string, unknown> = { p_id: id, p_approve: approve, p_admin: "admin" };
            const item = Array.isArray(b.items)
              ? b.items.find((x: any) => str(x?.id || x?.row, 100) === id) : null;
            const amt = item?.approvedAmount ?? b.approvedAmount;
            if (mapped[1] !== "trade" && mapped[1] !== "code" && approve && amt != null) {
              const n = posNum(amt);
              if (!n) { results.push({ id, ok: false, error: "invalid_amount" }); continue; }
              args.p_approved_amount = n;
            }
            const result = await rpc(mapped[0], args);
            results.push({ id, ok: true, result,
              status: result === "already_decided" ? "already_decided"
                : approve ? "approved" : "rejected" });
          } catch (e: any) {
            results.push({ id, ok: false, error: cleanCode(e) });
          }
        }
        const succeeded = results.filter((r) => r.ok).length;
        await audit("bulk_decide", mapped[1], { count: results.length, succeeded, approve });
        return ok({ kind: mapped[1], kinds: mapped[2], type: mapped[1],
          results, succeeded, failed: results.length - succeeded });
      }
      case "adminSetBan": {
        await requireAdmin(req, b);
        const p = await profileBy(b);
        if (!p) return err("not_found");
        const banned = b.banned === true || b.ban === true;
        await patch("profiles", `id=eq.${p.id}`, { banned });
        await audit(banned ? "ban" : "unban", p.username);
        return ok({ username: p.username, uid: p.uid, banned });
      }
      case "adminWithdrawals": case "adminKycList": case "adminPlans":
      case "adminReferrals": case "adminSupportTickets": case "adminTradeCodes":
      case "adminAuditLog": {
        await requireAdmin(req, b);
        if (action === "adminWithdrawals") {
          const rows = await rest(`withdrawals?order=created_at.desc&limit=200` +
            (b.status ? `&status=eq.${esc(str(b.status, 30))}` : ""));
          const withdrawals = await enrich("withdrawals", rows);
          return ok({ withdrawals, items: withdrawals });
        }
        if (action === "adminKycList") {
          const limit = Math.min(500, Math.max(1, Math.trunc(Number(b.limit) || 200)));
          let q = "profiles?select=id,username,email,uid,verification_status," +
            "verification_front_path,verification_back_path,verification_reference," +
            "verification_reject_reason,verification_submitted_at,verification_note,created_at" +
            `&order=created_at.desc&limit=${limit}`;
          const target = str(b.identifier || b.username || b.uid || b.email, 254);
          if (target) {
            const p = await profileBy({ identifier: target });
            if (!p) return ok({ users: [], items: [] });
            q += `&id=eq.${p.id}`;
          } else if (b.status && b.status !== "all") {
            q += `&verification_status=eq.${esc(b.status === "approved" ? "verified" : str(b.status, 30))}`;
          } else q += "&verification_status=neq.unverified";
          const rows = await rest(q);
          const users = [];
          for (const u of rows) {
            const identity = identityOf(u);
            users.push({ username: u.username, email: u.email, uid: u.uid,
              status: u.verification_status, verificationStatus: u.verification_status,
              verificationReference: stripRef(u.verification_reference),
              reference: stripRef(u.verification_reference),
              rejectReason: u.verification_reject_reason || "",
              verificationRejectReason: u.verification_reject_reason || "",
              submittedAt: u.verification_submitted_at || null,
              verificationSubmittedAt: u.verification_submitted_at || null,
              createdAt: u.created_at, identity,
              fullName: identity.fullName || "", docType: identity.docType || "",
              documentType: identity.documentType || identity.docType || "",
              idNumber: identity.idNumber || "", dateOfBirth: identity.dateOfBirth || "",
              nationality: identity.nationality || "", residence: identity.residence || "",
              country: identity.country || "",
              hasFrontImage: !!u.verification_front_path,
              hasBackImage: !!u.verification_back_path,
              ...(b.includeImages ? {
                frontImageUrl: await signedObject("kyc", u.verification_front_path),
                backImageUrl: await signedObject("kyc", u.verification_back_path) } : {}) });
          }
          return ok({ users, items: users });
        }
        if (action === "adminPlans") {
          const rows = await rest(`plans?order=created_at.desc&limit=200` +
            (b.status ? `&status=eq.${esc(str(b.status, 30))}` : ""));
          const plans = await enrich("plans", rows);
          return ok({ plans, items: plans });
        }
        if (action === "adminReferrals") {
          if (b.op === "decide") {
            const id = str(b.id, 100);
            if (!isUuid(id)) return err("invalid_id");
            const approve = decisionOf(b);
            if (approve === null) return err("invalid_decision");
            const amtRaw = b.approvedAmount ?? b.rewardAmount ?? b.amount;
            const amt = amtRaw == null || amtRaw === "" ? null : Number(amtRaw);
            if (approve && amt !== null && (!Number.isFinite(amt) || amt < 0))
              return err("invalid_amount");
            const result = await rpc("decide_referral_reward",
              { p_id: id, p_approve: approve, p_admin: "admin",
                p_rejection_reason: str(b.rejectionReason || b.reason, 500) || null,
                p_approved_amount: amt });
            await audit("referral_decide", id, { approve, result, amount: amt });
            return ok({ result, id, status: approve ? "approved" : "rejected",
              approvedAmount: amt });
          }
          const items = await enrich("referral_rewards",
            await rest("referral_rewards?order=created_at.desc&limit=200"));
          const pending = items.filter((x: any) => x.status === "pending");
          return ok({ items, referrals: items,
            rates: { level1: 0.20, level2: 0, l1_rate: 0.20, l2_rate: 0, profitRate: 0.20, directOnly: true },
            summary: { pending: pending.length,
              pendingAmount: pending.reduce((a: number, x: any) => a + Number(x.rewardAmount || 0), 0),
              rewards: items.filter((x: any) => x.status === "approved")
                .reduce((a: number, x: any) => a + Number(x.rewardAmount || 0), 0) } });
        }
        if (action === "adminSupportTickets") {
          const rows = await rest(`support_tickets?order=updated_at.desc&limit=200` +
            (b.status ? `&status=eq.${esc(str(b.status, 30))}` : ""));
          const tickets = await enrich("support_tickets", rows);
          if (rows.length) {
            const msgs = await rest(`support_messages?ticket_id=in.(${rows.map((r: any) => r.id).join(",")})` +
              `&order=created_at.asc&limit=1000`).catch(() => []);
            for (const t of tickets) {
              t.messages = await enrich("support_messages",
                msgs.filter((m: any) => m.ticket_id === t.id));
              t.messageCount = t.messages.length;
              t.lastMessage = t.messages[t.messages.length - 1]?.body || "";
            }
          }
          return ok({ tickets, items: tickets });
        }
        if (action === "adminTradeCodes") {
          if (b.op === "create") {
            const code = str(b.code, 200);
            if (!code) return err("code_invalid");
            const rate = b.rate == null ? null : nonNegNum(b.rate);
            const fixed = b.fixedAmount == null ? null : posNum(b.fixedAmount);
            const minBal = nonNegNum(b.minimumBalance ?? 0);
            const maxUses = b.maxUses == null ? null : Math.trunc(Number(b.maxUses));
            if ((b.rate != null && rate === null) || (b.fixedAmount != null && !fixed) ||
                minBal === null || (maxUses !== null && (!Number.isFinite(maxUses) || maxUses <= 0)))
              return err("invalid_input");
            const r = await insert("admin_trade_codes", { code,
              tier: str(b.tier, 50) || "regular", rate, fixed_amount: fixed,
              minimum_balance: minBal, max_uses: maxUses,
              expires_at: b.expiresAt || null, active: b.active !== false });
            await audit("trade_code_create", code);
            return ok({ item: sanitize(r), code: sanitize(r) });
          }
          if (b.op === "update") {
            const id = str(b.id, 100);
            if (!isUuid(id)) return err("invalid_id");
            const body: Record<string, unknown> = {};
            if (b.active != null) body.active = b.active === true;
            if (b.rate != null) { const n = nonNegNum(b.rate); if (n === null) return err("invalid_input"); body.rate = n; }
            if (b.fixedAmount != null) { const n = posNum(b.fixedAmount); if (!n) return err("invalid_amount"); body.fixed_amount = n; }
            if (b.minimumBalance != null) { const n = nonNegNum(b.minimumBalance); if (n === null) return err("invalid_input"); body.minimum_balance = n; }
            if (b.maxUses != null) body.max_uses = Math.trunc(Number(b.maxUses));
            if (b.expiresAt !== undefined) body.expires_at = b.expiresAt || null;
            if (b.tier) body.tier = str(b.tier, 50);
            const rows = await patch("admin_trade_codes", `id=eq.${esc(id)}`, body);
            if (!rows.length) return err("not_found");
            await audit("trade_code_update", id);
            return ok({ item: sanitize(rows[0]), items: sanitize(rows) });
          }
          if (b.op === "delete") {
            const id = str(b.id, 100);
            if (!isUuid(id)) return err("invalid_id");
            await rest(`admin_trade_codes?id=eq.${esc(id)}`,
              { method: "DELETE", headers: { Prefer: "return=minimal" } });
            await audit("trade_code_delete", id);
            return ok({ deleted: true });
          }
          const codes = sanitize(await rest("admin_trade_codes?order=created_at.desc&limit=500"));
          return ok({ codes, items: codes });
        }
        const items = sanitize(await rest("admin_audit?order=created_at.desc&limit=200"));
        return ok({ items, audit: items });
      }
      case "adminKycDecide": {
        await requireAdmin(req, b);
        const approve = decisionOf(b) ??
          (b.status === "approved" || b.status === "verified" ? true
            : b.status === "rejected" ? false : null);
        if (approve === null) return err("invalid_decision");
        const reason = str(b.reason || b.rejectReason, 1000);
        if (!approve && !reason) return err("reject_reason_required");
        const p = await profileBy(b);
        if (!p) return err("not_found");
        // Only a pending submission can be decided (no re-deciding).
        if (p.verification_status !== "pending") return err("kyc_not_pending");
        const rows = await patch("profiles",
          `id=eq.${p.id}&verification_status=eq.pending`,
          { verification_status: approve ? "verified" : "rejected",
            verification_reject_reason: approve ? null : reason,
            verified_at: approve ? new Date().toISOString() : null,
            verification_decided_at: new Date().toISOString() });
        if (!rows.length) return err("kyc_not_pending");
        const n = await notify(p.id, "kyc",
          approve ? "تم توثيق حسابك" : "تم رفض التوثيق", approve ? "" : reason);
        await audit("kyc_decide", p.username, { approve, reason: approve ? null : reason });
        return ok({ username: p.username, uid: p.uid,
          verificationStatus: approve ? "verified" : "rejected",
          status: approve ? "verified" : "rejected",
          rejectReason: approve ? "" : reason, notification: n });
      }
      case "adminKycDeleteImages": {
        await requireAdmin(req, b);
        const p = await profileBy(b);
        if (!p) return err("not_found");
        const idn = identityOf(p);
        const paths = [p.verification_front_path, p.verification_back_path,
          idn.selfiePath].filter((x: any) => x && !/^https?:\/\//.test(x));
        if (paths.length) {
          const r = await fetch(`${URL_}/storage/v1/object/kyc`, { method: "DELETE",
            headers: H, body: JSON.stringify({ prefixes: paths }) });
          if (!r.ok) return err("kyc_delete_failed");
        }
        delete idn.selfiePath;
        await patch("profiles", `id=eq.${p.id}`, { verification_front_path: null,
          verification_back_path: null, verification_note: JSON.stringify(idn) });
        await audit("kyc_delete_images", p.username, { deleted: paths.length });
        return ok({ deleted: paths.length, username: p.username,
          hasFrontImage: false, hasBackImage: false });
      }
      case "adminUserDetail": {
        await requireAdmin(req, b);
        const p = await profileBy(b);
        if (!p) return err("not_found");
        const [notes, deposits, withdrawals, plans, sessions, transfers, swaps, codes] =
          await Promise.all([
            rest(`admin_user_notes?user_id=eq.${p.id}&order=created_at.desc`),
            rest(`deposits?user_id=eq.${p.id}&order=created_at.desc&limit=50`),
            rest(`withdrawals?user_id=eq.${p.id}&order=created_at.desc&limit=50`),
            rest(`plans?user_id=eq.${p.id}&order=created_at.desc`),
            rest(`device_sessions?user_id=eq.${p.id}&order=last_seen_at.desc`),
            rest(`transfers?or=(from_user.eq.${p.id},to_user.eq.${p.id})&order=created_at.desc&limit=50`),
            rest(`swaps?user_id=eq.${p.id}&order=created_at.desc&limit=50`),
            rest(`sync_codes?user_id=eq.${p.id}&order=created_at.desc&limit=50`),
          ]);
        return ok({ user: { ...await profileOut(p), identity: identityOf(p),
            verificationStatus: p.verification_status,
            rejectReason: p.verification_reject_reason || "" },
          notes: sanitize(notes),
          deposits: await enrich("deposits", deposits, p.id),
          withdrawals: await enrich("withdrawals", withdrawals, p.id),
          plans: await enrich("plans", plans, p.id),
          sessions: await enrich("device_sessions", sessions, p.id),
          transfers: await enrich("transfers", transfers, p.id),
          swaps: await enrich("swaps", swaps, p.id),
          codes: await enrich("sync_codes", codes, p.id) });
      }
      case "adminUserNote": {
        await requireAdmin(req, b);
        const p = await profileBy(b);
        if (!p) return err("not_found");
        if (b.op === "delete") {
          const id = str(b.id, 100);
          if (!isUuid(id)) return err("invalid_id");
          await rest(`admin_user_notes?id=eq.${esc(id)}&user_id=eq.${p.id}`,
            { method: "DELETE", headers: { Prefer: "return=minimal" } });
          return ok({ deleted: true });
        }
        const note = str(b.note, 5000);
        if (!note) return err("empty_note");
        const r = await insert("admin_user_notes",
          { user_id: p.id, note, tags: Array.isArray(b.tags) ? b.tags.map(String) : null });
        await audit("user_note", p.username);
        return ok({ item: sanitize(r), username: p.username });
      }
      case "adminAdjustBalance": {
        await requireAdmin(req, b);
        const p = await profileBy(b);
        if (!p) return err("not_found");
        const delta = Number(b.delta ?? b.amount);
        if (!Number.isFinite(delta) || delta === 0 || Math.abs(delta) > 1e12)
          return err("invalid_amount");
        const balance = await rpc("admin_adjust_balance",
          { p_user: p.id, p_delta: delta, p_note: str(b.note, 500) || null });
        await audit("adjust_balance", p.username, { delta });
        return ok({ balance: Number(balance), username: p.username, uid: p.uid, delta });
      }
      case "adminPlanControl": {
        await requireAdmin(req, b);
        const op = str(b.op || b.control, 50);
        const id = str(b.id || b.planId, 100);
        if (!isUuid(id)) return err("invalid_id");
        const body: Record<string, unknown> = {};
        if (op === "pause") { body.status = "paused"; body.admin_paused_at = new Date().toISOString(); }
        else if (op === "resume") { body.status = "active"; body.admin_paused_at = null; }
        else if (op === "cancel") { body.status = "cancelled";
          body.admin_cancelled_at = new Date().toISOString();
          const s = b.settlement == null ? null : nonNegNum(b.settlement);
          if (b.settlement != null && s === null) return err("invalid_amount");
          body.admin_settlement = s; }
        else if (op === "extend") {
          const end = new Date(b.endAt || "");
          if (isNaN(end.getTime())) return err("invalid_date");
          body.end_at = end.toISOString();
          body.admin_next_override = b.nextPayoutAt || null;
        } else return err("invalid_op");
        if (b.note) body.admin_control_note = str(b.note, 1000);
        const rows = await patch("plans", `id=eq.${esc(id)}`, body);
        if (!rows.length) return err("not_found");
        if (op === "cancel" && Number(b.settlement) > 0)
          await rpc("admin_adjust_balance", { p_user: rows[0].user_id,
            p_delta: Number(b.settlement), p_note: "plan_cancel_settlement" });
        await audit("plan_control", id, { op });
        const [plan] = await enrich("plans", rows);
        return ok({ plan, id, op });
      }
      case "adminExpiringPlans": case "adminPlanRenewalNotify": {
        await requireAdmin(req, b);
        const soon = new Date(Date.now() + 24 * 3600000).toISOString();
        const rows = await rest(`plans?status=eq.active&end_at=lte.${soon}&order=end_at.asc`);
        const plans = await enrich("plans", rows);
        if (action === "adminPlanRenewalNotify") {
          let sent = 0, pushSent = 0;
          for (const pl of rows) if (!pl.end_reminder_sent_at) {
            const n = await notify(pl.user_id, "plan", "خطتك على وشك الانتهاء", "");
            pushSent += n.pushSent;
            await patch("plans", `id=eq.${pl.id}`,
              { end_reminder_sent_at: new Date().toISOString() });
            sent++;
          }
          return ok({ sent, pushSent, plans });
        }
        return ok({ plans, items: plans });
      }
      case "adminBroadcast": case "adminSendPush": case "adminSendToUser": {
        await requireAdmin(req, b);
        const title = str(b.title, 500), body = str(b.body || b.message, 5000);
        if (!title && !body) return err("empty_notification");
        let users: any[];
        if (action === "adminSendToUser") {
          const p = await profileBy(b);
          if (!p) return err("not_found");
          users = [p];
        } else users = await segmentUsers(b.segment || b.target || b);
        let tokens = 0, pushSent = 0, bell = 0, fcmConfigured = false;
        for (const u of users) {
          const n = await notify(u.id, str(b.kind, 50) || "broadcast", title, body, b.data || {});
          tokens += n.tokens; pushSent += n.pushSent;
          if (n.bell) bell++;
          fcmConfigured = fcmConfigured || n.fcmConfigured;
        }
        await insert("admin_campaign_log", { name: str(b.name || title, 500),
          segment: sanitize(typeof b.segment === "object" ? b.segment
            : { segment: str(b.segment || b.target || "all", 100) }),
          sent_count: bell }).catch(() => {});
        await audit("broadcast", title, { users: users.length, bell, tokens, pushSent });
        return ok({ sent: bell, recipients: users.length, bell, tokens, pushSent,
          fcmConfigured });
      }
      case "adminSegmentPreview": case "adminListPushUsers": {
        await requireAdmin(req, b);
        const users = await segmentUsers(b.segment || b.target || b);
        return ok({ count: users.length,
          users: sanitize(users.slice(0, 200)).map((u: any) =>
            ({ ...u, balance: Number(u.balance), createdAt: u.created_at })) });
      }
      case "adminPushTemplates": case "adminSavePushTemplates": {
        await requireAdmin(req, b);
        if (action === "adminSavePushTemplates" || b.op) {
          if (b.op === "delete") {
            const id = str(b.id, 100);
            if (!isUuid(id)) return err("invalid_id");
            await rest(`push_templates?id=eq.${esc(id)}`,
              { method: "DELETE", headers: { Prefer: "return=minimal" } });
            return ok({ deleted: true });
          }
          const list = Array.isArray(b.templates) ? b.templates : [b];
          const saved = [];
          for (const t of list) {
            if (!str(t.name, 200)) return err("invalid_template");
            saved.push(await rest("push_templates?on_conflict=name", { method: "POST",
              headers: { Prefer: "resolution=merge-duplicates,return=representation" },
              body: JSON.stringify({ name: str(t.name, 200),
                title_ar: t.title_ar ?? t.titleAr ?? t.title ?? null,
                body_ar: t.body_ar ?? t.bodyAr ?? t.body ?? null,
                title_en: t.title_en ?? t.titleEn ?? null,
                body_en: t.body_en ?? t.bodyEn ?? null }) }));
          }
          await audit("push_templates_save", saved.length);
          const templates = sanitize(saved.flat());
          return ok({ templates, items: templates });
        }
        const templates = sanitize(await rest("push_templates?order=created_at.desc"));
        return ok({ templates, items: templates });
      }

      case "adminListSchedules": case "adminSaveSchedule": case "adminDeleteSchedule":
      case "adminToggleSchedule": case "adminRecurringPush": case "adminGetDailyPush":
      case "adminSetDailyPush": case "adminSetupScheduleTrigger": {
        await requireAdmin(req, b);
        if (action === "adminSetupScheduleTrigger")
          return ok({ cron: "pg_cron", schedules: sanitize(await rest("push_schedules?active=eq.true")) });
        if (action === "adminGetDailyPush") return ok({
          dailyPush: await getSetting("daily_push", {}),
          schedules: sanitize(await rest("push_schedules?order=created_at.desc")) });
        if (action === "adminSetDailyPush") {
          const src = (b.value && typeof b.value === "object") ? b.value
            : (b.dailyPush && typeof b.dailyPush === "object") ? b.dailyPush
            : { enabled: b.enabled, time: b.time || b.timeOfDay, title: b.title,
                body: b.body || b.message, segment: b.segment || b.target };
          const clean: Record<string, unknown> = {};
          for (const k of ["enabled", "time", "timeOfDay", "title", "body", "message",
            "segment", "target", "days", "language", "templateId", "name"])
            if (src[k] !== undefined) clean[k] = src[k];
          await setSetting("daily_push", sanitize(clean));
          return ok({ dailyPush: sanitize(clean) });
        }
        if (action === "adminDeleteSchedule") {
          const id = str(b.id, 100);
          if (!isUuid(id)) return err("invalid_id");
          await rest(`push_schedules?id=eq.${esc(id)}`,
            { method: "DELETE", headers: { Prefer: "return=minimal" } });
          return ok({ deleted: true });
        }
        if (action === "adminToggleSchedule") {
          const id = str(b.id, 100);
          if (!isUuid(id)) return err("invalid_id");
          const rows = await patch("push_schedules", `id=eq.${esc(id)}`,
            { active: b.active === true });
          return ok({ item: sanitize(rows[0] || null), items: sanitize(rows) });
        }
        if (action === "adminSaveSchedule" || action === "adminRecurringPush") {
          const time = str(b.timeOfDay || b.time || "12:00", 20);
          if (!/^\d{1,2}:\d{2}(:\d{2})?$/.test(time)) return err("invalid_time");
          const body = { name: str(b.name, 200) || null,
            template_id: isUuid(b.templateId) ? b.templateId : null,
            title: str(b.title, 500) || null, body: str(b.body || b.message, 5000) || null,
            target: sanitize(b.target || { segment: str(b.segment, 100) || "all" }),
            time_of_day: time,
            days: Array.isArray(b.days) ? b.days.map(Number).filter((d: number) => d >= 0 && d <= 6)
              : [0, 1, 2, 3, 4, 5, 6],
            language: str(b.language, 10) || null, active: b.active !== false };
          const r = isUuid(b.id)
            ? (await patch("push_schedules", `id=eq.${esc(b.id)}`, body))[0]
            : await insert("push_schedules", body);
          if (!r) return err("not_found");
          await audit("push_schedule_save", r.id);
          return ok({ item: sanitize(r), schedule: sanitize(r) });
        }
        const schedules = sanitize(await rest("push_schedules?order=created_at.desc"));
        return ok({ schedules, items: schedules });
      }
      case "adminListScheduledPush": case "adminSchedulePush":
      case "adminCancelScheduledPush": case "adminUpdateScheduledPush": {
        await requireAdmin(req, b);
        if (action === "adminCancelScheduledPush") {
          const id = str(b.id, 100);
          if (!isUuid(id)) return err("invalid_id");
          await patch("scheduled_push", `id=eq.${esc(id)}`, { status: "cancelled" });
          return ok({ id, status: "cancelled" });
        }
        if (action === "adminUpdateScheduledPush") {
          const id = str(b.id, 100);
          if (!isUuid(id)) return err("invalid_id");
          const body: Record<string, unknown> = {};
          if (b.title !== undefined) body.title = str(b.title, 500);
          if (b.body !== undefined || b.message !== undefined)
            body.body = str(b.body || b.message, 5000);
          if (b.sendAt !== undefined) body.send_at = b.sendAt;
          if (b.target !== undefined || b.segment !== undefined)
            body.target = sanitize(b.target || { segment: str(b.segment, 100) || "all" });
          const rows = await patch("scheduled_push", `id=eq.${esc(id)}`, body);
          return ok({ item: sanitize(rows[0] || null), items: sanitize(rows) });
        }
        if (action === "adminSchedulePush") {
          const sendAt = new Date(b.sendAt || b.send_at || "");
          if (isNaN(sendAt.getTime())) return err("invalid_date");
          const r = await insert("scheduled_push", { title: str(b.title, 500) || null,
            body: str(b.body || b.message, 5000) || null,
            target: sanitize(b.target || { segment: str(b.segment, 100) || "all" }),
            send_at: sendAt.toISOString() });
          await audit("scheduled_push_create", r.id);
          return ok({ item: sanitize(r), id: r.id });
        }
        const items = sanitize(await rest("scheduled_push?order=send_at.asc&limit=200"));
        return ok({ items, scheduledPush: items });
      }
      case "adminTasks": {
        await requireAdmin(req, b);
        if (b.op === "create" || (!b.op && b.title)) {
          const title = str(b.title, 500);
          if (!title) return err("empty_task");
          const r = await insert("admin_tasks", { title, due_at: b.dueAt || null,
            priority: str(b.priority, 50) || null, note: str(b.note, 2000) || null,
            username: str(b.username || b.identifier, 100) || null });
          await audit("task_create", r.id);
          return ok({ item: sanitize(r), task: sanitize(r) });
        }
        if (b.op === "done") {
          const id = str(b.id, 100);
          if (!isUuid(id)) return err("invalid_id");
          const rows = await patch("admin_tasks", `id=eq.${esc(id)}`,
            { done_at: new Date().toISOString() });
          return ok({ item: sanitize(rows[0] || null), items: sanitize(rows) });
        }
        if (b.op === "delete") {
          const id = str(b.id, 100);
          if (!isUuid(id)) return err("invalid_id");
          await rest(`admin_tasks?id=eq.${esc(id)}`,
            { method: "DELETE", headers: { Prefer: "return=minimal" } });
          return ok({ deleted: true });
        }
        const tasks = sanitize(await rest("admin_tasks?order=created_at.desc&limit=200"));
        return ok({ tasks, items: tasks });
      }
      case "adminCampaigns": {
        await requireAdmin(req, b);
        const campaigns = sanitize(
          await rest("admin_campaign_log?order=created_at.desc&limit=100"));
        return ok({ campaigns, items: campaigns });
      }
      case "adminAnalytics": case "adminStats": case "adminLiquidity":
      case "adminLiveOps": case "adminFocusQueue": case "adminCalendar": {
        await requireAdmin(req, b);
        const [users, deposits, withdrawals, codes, plans, tickets] = await Promise.all([
          rest("profiles?select=id,balance,banned,verification_status,created_at&limit=1000"),
          rest("deposits?select=amount,approved_amount,status,created_at&limit=1000"),
          rest("withdrawals?select=amount,approved_amount,status,created_at&limit=1000"),
          rest("sync_codes?select=reward_amount,status,created_at&limit=1000"),
          rest("plans?select=amount,daily_profit,status,end_at,created_at&limit=1000"),
          rest("support_tickets?select=status,created_at&limit=1000")]);
        const sum = (rows: any[], f: (x: any) => number) =>
          rows.reduce((a, x) => a + (f(x) || 0), 0);
        const byStatus = (rows: any[]) => rows.reduce(
          (m: any, x: any) => (m[x.status] = (m[x.status] || 0) + 1, m), {});
        const stats = { users: users.length,
          banned: users.filter((u: any) => u.banned).length,
          verified: users.filter((u: any) => u.verification_status === "verified").length,
          totalBalance: sum(users, (u) => Number(u.balance)),
          deposits: { count: deposits.length, byStatus: byStatus(deposits),
            approvedTotal: sum(deposits.filter((d: any) =>
              d.status === "approved" || d.status === "completed"),
              (d) => Number(d.approved_amount ?? d.amount)) },
          withdrawals: { count: withdrawals.length, byStatus: byStatus(withdrawals),
            approvedTotal: sum(withdrawals.filter((w: any) =>
              w.status === "approved" || w.status === "completed"),
              (w) => Number(w.approved_amount ?? w.amount)) },
          codes: { count: codes.length, byStatus: byStatus(codes),
            rewards: sum(codes, (c) => Number(c.reward_amount)) },
          plans: { count: plans.length, byStatus: byStatus(plans),
            capital: sum(plans.filter((p: any) => p.status === "active"),
              (p) => Number(p.amount)),
            dailyProfit: sum(plans.filter((p: any) => p.status === "active"),
              (p) => Number(p.daily_profit)) },
          support: { count: tickets.length, byStatus: byStatus(tickets) } };
        if (action === "adminLiquidity") return ok({ totalBalance: stats.totalBalance,
          pendingWithdrawals: sum(withdrawals.filter((w: any) => w.status === "pending"),
            (w) => Number(w.amount)),
          activePlanCapital: stats.plans.capital, dailyProfitDue: stats.plans.dailyProfit });
        if (action === "adminFocusQueue") return ok({
          pendingDeposits: stats.deposits.byStatus.pending || 0,
          pendingWithdrawals: stats.withdrawals.byStatus.pending || 0,
          pendingCodes: stats.codes.byStatus.pending || 0,
          openTickets: stats.support.byStatus.open || 0,
          pendingKyc: users.filter((u: any) => u.verification_status === "pending").length });
        if (action === "adminCalendar") return ok({
          expiringPlans: await enrich("plans", plans.filter((p: any) => p.status === "active")
            .sort((a: any, z: any) => String(a.end_at).localeCompare(String(z.end_at))).slice(0, 50)),
          scheduledPush: sanitize(await rest(
            "scheduled_push?status=eq.pending&order=send_at.asc&limit=50")),
          tasks: sanitize(await rest("admin_tasks?done_at=is.null&order=due_at.asc&limit=50")) });
        return ok({ stats, analytics: stats });
      }
      case "adminDuplicates": {
        await requireAdmin(req, b);
        const users = await rest("profiles?select=username,email,uid,created_at&limit=1000");
        const seen = new Map<string, any[]>(), dup: any[] = [];
        for (const u of users) for (const k of [u.email?.toLowerCase(), u.username?.toLowerCase()]) {
          if (!k) continue;
          const arr = seen.get(k) || []; arr.push(u); seen.set(k, arr);
        }
        for (const [k, arr] of seen) if (arr.length > 1) dup.push({ key: k, users: sanitize(arr) });
        const sessions = await rest(
          "device_sessions?select=user_id,device_id&device_id=not.is.null&limit=1000");
        const byDevice = new Map<string, Set<string>>();
        for (const s of sessions) {
          const set = byDevice.get(s.device_id) || new Set();
          set.add(s.user_id); byDevice.set(s.device_id, set);
        }
        const sharedDevices = [...byDevice].filter(([, v]) => v.size > 1)
          .map(([device_id, v]) => ({ device_id, deviceId: device_id, userCount: v.size }));
        return ok({ duplicates: dup, sharedDevices });
      }
      case "adminSupportReply": case "adminSupportInsights": {
        await requireAdmin(req, b);
        if (action === "adminSupportInsights") {
          const tickets = await rest("support_tickets?select=status,category,created_at&limit=1000");
          return ok({ total: tickets.length,
            byStatus: tickets.reduce((m: any, t: any) =>
              (m[t.status] = (m[t.status] || 0) + 1, m), {}),
            byCategory: tickets.reduce((m: any, t: any) =>
              (m[t.category || "other"] = (m[t.category || "other"] || 0) + 1, m), {}) });
        }
        const ticketId = str(b.ticketId || b.ticket_id || b.id, 100);
        if (!isUuid(ticketId)) return err("invalid_id");
        const message = str(b.message || b.body, 5000);
        if (!message) return err("empty_message");
        const t = await rest(`support_tickets?id=eq.${esc(ticketId)}&limit=1`);
        if (!t.length) return err("not_found");
        await insert("support_messages", { ticket_id: ticketId, sender: "admin", body: message });
        await patch("support_tickets", `id=eq.${ticketId}`,
          { status: str(b.status, 30) || "answered", updated_at: new Date().toISOString() });
        const n = await notify(t[0].user_id, "support", "رد الدعم", message);
        await audit("support_reply", ticketId);
        const [ticket] = await enrich("support_tickets", t);
        return ok({ id: ticketId, ticketId, ticket, notification: n });
      }
      case "adminGetSettings": case "adminSetSettings": case "adminGetVersion":
      case "adminGetMinVersion": case "adminSetMinVersion": {
        await requireAdmin(req, b);
        if (action === "adminGetSettings") {
          const settings = await settingsObject();
          return ok({ settings, featureFlags: settings.featureFlags,
            depositCatalog: settings.depositCatalog,
            supportChannels: settings.supportChannels,
            latestVersion: settings.latestVersion, minVersion: settings.minVersion,
            apkUrl: settings.apkUrl });
        }
        if (action === "adminSetSettings") {
          // One-object contract: settings:{...} (top-level patch also
          // accepted). adminPassword is stripped everywhere, never saved.
          const src: Record<string, any> = sanitize(
            (b.settings && typeof b.settings === "object") ? b.settings : { ...b });
          delete src.action; delete src.settings;
          if (b.key) {
            if (SECRET_KEYS.test(str(b.key, 100))) return err("invalid_setting");
            await setSetting(str(b.key, 100), b.value);
          }
          const stored: Record<string, any> =
            (await getSetting("admin_settings", {})) as Record<string, any> || {};
          const audiences = { ...(stored.featureFlagAudiences || {}) };
          const applyFlags = async (flags: any) => {
            const entries = Array.isArray(flags)
              ? flags.map((f: any) => [f.key, f]) : Object.entries(flags || {});
            for (const [key, f] of entries as any[]) {
              if (!key || typeof f !== "object") continue;
              if (f.audience) audiences[key] = f.audience;
              await rest("feature_flags?on_conflict=key", { method: "POST",
                headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
                body: JSON.stringify({ key, enabled: f.enabled !== false,
                  rollout_percent: Math.min(100, Math.max(0,
                    Math.trunc(Number(f.rolloutPercent ?? f.rollout_percent ?? 100)))) }) });
            }
            flagCache = null;
          };
          const upsertCatalog = async (d: any) => {
            const asset = str(d.asset, 20) || "USDT", network = str(d.network, 100);
            const address = str(d.address || d.current, 500);
            if (!network || !address) return;
            await rest("deposit_catalog?on_conflict=asset,network,address", { method: "POST",
              headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
              body: JSON.stringify({ asset, network,
                network_label: d.networkLabel ?? d.network_label ?? null, address,
                memo: d.memo ?? null,
                minimum_amount: nonNegNum(d.minimumAmount ?? d.minimum_amount ?? 0) ?? 0,
                rollout_percent: Math.min(100, Math.max(0,
                  Math.trunc(Number(d.rolloutPercent ?? d.rollout ?? d.rollout_percent ?? 100)))),
                active: d.active !== false && d.enabled !== false }) });
          };
          const catalogByCombo = async (asset: string, network: string) =>
            (await rest(`deposit_catalog?asset=eq.${esc(asset)}&network=eq.${esc(network)}` +
              `&order=created_at.desc&limit=1`))[0] || null;
          const replaceChannels = async (list: any[]) => {
            const norm = (c: any) => [str(c.kind || c.type, 50) || "link",
              str(c.label, 200), str(c.value, 1000), str(c.display, 200),
              c.active !== false && c.enabled !== false].join("|");
            const current = await rest("support_channels?select=*&order=sort_order")
              .catch(() => []);
            const wanted = list.filter((c: any) => str(c.value, 1000) || c.label);
            if (current.length === wanted.length &&
                current.every((c: any, i: number) => norm(c) === norm(wanted[i]))) return;
            await rest("support_channels?id=not.is.null",
              { method: "DELETE", headers: { Prefer: "return=minimal" } });
            let i = 0;
            for (const c of list) {
              const value = str(c.value, 1000);
              if (!value && !c.label) continue;
              await insert("support_channels", { kind: str(c.kind || c.type, 50) || "link",
                label: str(c.label, 200) || null, value,
                display: str(c.display, 200) || value,
                active: c.active !== false && c.enabled !== false,
                sort_order: Math.trunc(Number(c.sortOrder ?? c.sort_order ?? i)) });
              i++;
            }
          };
          for (const [key, value] of Object.entries(src)) {
            if (SECRET_KEYS.test(key)) continue;
            if (key === "featureFlags") { await applyFlags(value); continue; }
            if (key === "depositCatalog" && Array.isArray(value)) {
              for (const d of value) await upsertCatalog(d);
              continue;
            }
            if (key === "depositCatalogAdd" || key === "depositAddressUpdate") {
              const v: any = value || {};
              if (v.confirmAddress != null && str(v.confirmAddress, 500) !== str(v.address, 500))
                return err("address_confirmation_mismatch");
              const existing = await catalogByCombo(str(v.asset, 20) || "USDT", str(v.network, 100));
              if (existing && key === "depositAddressUpdate")
                await patch("deposit_catalog", `id=eq.${existing.id}`,
                  { address: str(v.address, 500), memo: v.memo ?? existing.memo,
                    rollout_percent: Math.min(100, Math.max(0,
                      Math.trunc(Number(v.rollout ?? v.rolloutPercent ?? existing.rollout_percent)))) });
              else await upsertCatalog(v);
              continue;
            }
            if (key === "depositRolloutUpdate") {
              const v: any = value || {};
              const existing = await catalogByCombo(str(v.asset, 20) || "USDT", str(v.network, 100));
              if (existing) await patch("deposit_catalog", `id=eq.${existing.id}`,
                { rollout_percent: Math.min(100, Math.max(0, Math.trunc(Number(v.rollout ?? 100)))),
                  ...(v.memo !== undefined ? { memo: v.memo } : {}) });
              continue;
            }
            if (key === "depositCatalogToggle") {
              const v: any = value || {};
              const existing = await catalogByCombo(str(v.asset, 20) || "USDT", str(v.network, 100));
              if (existing) await patch("deposit_catalog", `id=eq.${existing.id}`,
                { active: v.enabled !== false });
              continue;
            }
            if (key === "depositCatalogDelete") {
              const v: any = value || {};
              await rest(`deposit_catalog?asset=eq.${esc(str(v.asset, 20) || "USDT")}` +
                `&network=eq.${esc(str(v.network, 100))}`,
                { method: "DELETE", headers: { Prefer: "return=minimal" } });
              continue;
            }
            if ((key === "supportChannels" || key === "supportChannelsUpdate") &&
                Array.isArray(value)) { await replaceChannels(value); continue; }
            if (key === "opsConfigUpdate" && value && typeof value === "object") {
              const cur = (await getSetting("ops_config", {})) as Record<string, any> || {};
              await setSetting("ops_config", { ...cur, ...sanitize(value) });
              stored.opsConfig = { ...(stored.opsConfig || {}), ...sanitize(value) };
              continue;
            }
            if (key === "latestVersion" || key === "minVersion" || key === "apkUrl") continue;
            stored[key] = sanitize(value);
          }
          if (Array.isArray(b.featureFlags)) await applyFlags(b.featureFlags);
          if (Array.isArray(b.depositCatalog) && !src.depositCatalog)
            for (const d of b.depositCatalog) await upsertCatalog(d);
          if (Array.isArray(b.supportChannels) && !src.supportChannels)
            await replaceChannels(b.supportChannels);
          stored.featureFlagAudiences = audiences;
          await setSetting("admin_settings", stored);
          if (src.latestVersion != null || src.minVersion != null || src.apkUrl ||
              b.latestVersion != null || b.minVersion != null || b.apkUrl) {
            const upd: any = await getSetting("app_update",
              { latest_version: 115, min_version: 115, apk_url: "https://github.com/Exurs7app/VaultaX2/raw/refs/heads/main/VaultaX2.apk" });
            const lv = src.latestVersion ?? b.latestVersion;
            const mv = src.minVersion ?? b.minVersion;
            const url = src.apkUrl || b.apkUrl;
            if (lv != null && Number.isFinite(Number(lv))) upd.latest_version = Math.trunc(Number(lv));
            if (mv != null && Number.isFinite(Number(mv))) upd.min_version = Math.trunc(Number(mv));
            if (url) upd.apk_url = str(url, 1000);
            await setSetting("app_update", upd);
          }
          await audit("admin_set_settings", Object.keys(src).join(",").slice(0, 500));
          const settings = await settingsObject();
          return ok({ settings, featureFlags: settings.featureFlags,
            depositCatalog: settings.depositCatalog,
            supportChannels: settings.supportChannels });
        }
        const upd: any = await getSetting("app_update", { latest_version: 115, min_version: 115, apk_url: "https://github.com/Exurs7app/VaultaX2/raw/refs/heads/main/VaultaX2.apk" });
        if (action === "adminSetMinVersion") {
          const mv = Number(b.minVersion ?? b.version);
          if (!Number.isFinite(mv) || mv < 0) return err("invalid_version");
          upd.min_version = Math.trunc(mv);
          if (b.latestVersion != null) upd.latest_version = Math.trunc(Number(b.latestVersion));
          if (b.apkUrl) upd.apk_url = str(b.apkUrl, 1000);
          await setSetting("app_update", upd);
          return ok({ appUpdate: sanitize(upd), latestVersion: upd.latest_version,
            minVersion: upd.min_version, apkUrl: upd.apk_url || "" });
        }
        return ok({ latestVersion: upd.latest_version ?? 115,
          minVersion: upd.min_version ?? 115, apkUrl: upd.apk_url || "",
          appUpdate: sanitize(upd) });
      }
      case "adminDbStats": {
        await requireAdmin(req, b);
        return ok({ db: sanitize(await rpc("svc_db_stats", {})) });
      }
      case "adminDbCleanup": {
        await requireAdmin(req, b);
        const days = Math.trunc(Number(b.days ?? 90));
        if (!Number.isFinite(days) || days < 30 || days > 3650)
          return err("invalid_cleanup_days");
        const dryRun = b.dryRun !== false;
        if (!dryRun && b.confirm !== true) return err("confirmation_required");
        const result = await rpc("svc_db_cleanup", { p_days: days, p_dry_run: dryRun });
        if (!dryRun) await audit("db_cleanup", String(days), result);
        return ok({ cleanup: sanitize(result), dryRun });
      }
      case "adminBackup": {
        await requireAdmin(req, b);
        const tables = ["profiles", "deposits", "withdrawals", "transfers", "swaps",
          "sync_codes", "plans", "referral_rewards", "support_tickets",
          "app_settings", "feature_flags", "deposit_catalog"];
        const counts: Record<string, number> = {};
        for (const t of tables)
          counts[t] = (await rest(`${t}?select=id&limit=1000`).catch(() =>
            rest(`${t}?select=*&limit=1000`).catch(() => []))).length;
        await audit("backup", "counts", counts);
        return ok({ counts, cappedAt: 1000 });
      }
      case "adminTestAdminAlert": {
        await requireAdmin(req, b);
        const configured = !!Deno.env.get("FCM_SERVICE_ACCOUNT_JSON");
        await insert("push_log", { kind: "admin_alert", title: "Test admin alert",
          body: "VaultaX2", success: false,
          error: configured ? "no_admin_recipient" : "fcm_not_configured" }).catch(() => {});
        await audit("test_admin_alert", "");
        return ok({ queued: false, sent: 0, pushSent: 0, fcmConfigured: configured,
          error: configured ? "no_admin_recipient" : "fcm_not_configured" });
      }
      case "adminAssistantChat":
        return err("removed");
      default:
        return err("unknown_action");
    }
  } catch (e: any) {
    return err(cleanCode(e), e?.extra && typeof e.extra === "object" ? e.extra : {});
  }
});
// Map any internal/DB/auth failure to a clean stable code; raw messages,
// constraint names and SQLSTATEs never reach the client.
function cleanCode(e: any): string {
  const code = String(e?.code || "");
  const msg = String(e?.message || "");
  const known = ["UNAUTHORIZED", "banned", "account_deleted", "invalid_credentials",
    "invalid_code", "weak_password", "password_mismatch", "email_taken", "username_taken",
    "invalid_email", "invalid_username", "account_exists", "google_credential_missing",
    "google_login_failed", "two_factor_challenge_required", "login_code_session_failed",
    "email_change_failed", "insufficient_balance", "below_minimum", "fund_password_invalid",
    "fund_password_required", "fund_password_not_set", "fund_password_too_short",
    "fund_password_unverifiable", "code_invalid", "plan_invalid", "invalid_pair",
    "recipient_not_found", "active_plan_conflict", "pending_code_conflict",
    "user_not_found", "not_found", "invalid_amount", "invalid_address", "invalid_id",
    "invalid_input", "invalid_decision", "invalid_kind", "invalid_ids", "invalid_op",
    "invalid_date", "invalid_time", "invalid_version", "invalid_setting",
    "invalid_template", "invalid_token", "invalid_price_alert", "invalid_avatar_path",
    "invalid_avatar_url", "invalid_image", "invalid_kyc_image", "kyc_front_required",
    "kyc_path_not_accepted", "kyc_not_pending", "kyc_upload_failed", "kyc_delete_failed",
    "already_verified", "reject_reason_required", "empty_ticket", "empty_message",
    "empty_note", "empty_task", "empty_notification", "feature_disabled",
    "price_unavailable", "price_diverged", "invalid_admin_password", "too_many_attempts",
    "invalid_cleanup_days", "confirmation_required", "address_confirmation_mismatch",
    "upload_failed", "auth_error", "removed", "Error"];
  if (known.includes(code)) return code;
  const hit = known.find((k) => k !== "Error" && msg.includes(k));
  if (hit) return hit;
  if (msg === "Error") return "Error";
  if (/balance_check|amount_check/.test(msg)) return "insufficient_balance";
  if (code === "23505") return "duplicate";
  if (["23514", "23502", "23503", "22P02"].includes(code) ||
      /violates|invalid input syntax/.test(msg)) return "invalid_input";
  return "server_error";
}
