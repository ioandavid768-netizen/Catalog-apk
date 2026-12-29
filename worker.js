var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/push.js
var enc = new TextEncoder();
var b64 = /* @__PURE__ */ __name((buf) => btoa(String.fromCharCode(...new Uint8Array(buf))), "b64");
var b64u = /* @__PURE__ */ __name((buf) => b64(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), "b64u");
var fromB64 = /* @__PURE__ */ __name((s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)), "fromB64");
var cached = { token: null, exp: 0 };
async function accessToken(sa) {
  const now = Math.floor(Date.now() / 1e3);
  if (cached.token && cached.exp - 60 > now) return cached.token;
  const header = b64u(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claim = b64u(enc.encode(JSON.stringify({
    iss: sa.client_email,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600
  })));
  const der = fromB64(sa.private_key.replace(/-----(BEGIN|END) PRIVATE KEY-----/g, "").replace(/\s+/g, ""));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(header + "." + claim));
  const jwt = header + "." + claim + "." + b64u(sig);
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: "grant_type=" + encodeURIComponent("urn:ietf:params:oauth:grant-type:jwt-bearer") + "&assertion=" + jwt
  });
  if (!r.ok) throw new Error("FCM oauth " + r.status);
  const j = await r.json();
  cached = { token: j.access_token, exp: now + (j.expires_in || 3600) };
  return cached.token;
}
__name(accessToken, "accessToken");
async function sendPush(env, userId, title, body) {
  if (!env.FCM_SERVICE_ACCOUNT) return;
  const tokens = (await env.DB.prepare("SELECT token FROM device_tokens WHERE user_id=?").bind(userId).all()).results;
  if (!tokens.length) return;
  const sa = JSON.parse(env.FCM_SERVICE_ACCOUNT);
  const access = await accessToken(sa);
  const url = "https://fcm.googleapis.com/v1/projects/" + sa.project_id + "/messages:send";
  await Promise.all(tokens.map(async (t) => {
    const r = await fetch(url, {
      method: "POST",
      headers: { authorization: "Bearer " + access, "content-type": "application/json" },
      body: JSON.stringify({ message: { token: t.token, notification: { title, body }, android: { priority: "HIGH" } } })
    });
    if (r.ok) return;
    const txt = await r.text();
    if (r.status === 401) cached = { token: null, exp: 0 };
    if (r.status === 404 || txt.includes("UNREGISTERED")) {
      await env.DB.prepare("DELETE FROM device_tokens WHERE token=?").bind(t.token).run();
    } else {
      console.error("[push] FCM " + r.status + " " + txt.slice(0, 300));
    }
  }));
}
__name(sendPush, "sendPush");

// src/accounts.js
async function register(env, body, helpers) {
  const username = String(body.username || "").trim().toLowerCase();
  const fullName = String(body.full_name || "").trim().slice(0, 80);
  if (!/^[a-z0-9._-]{3,32}$/.test(username)) return { status: 400, error: "Utilizatorul are 3-32 caractere: litere, cifre, punct, - sau _." };
  if (typeof body.password !== "string" || body.password.length < 8) return { status: 400, error: "Parola trebuie s\u0103 aib\u0103 minim 8 caractere." };
  if (!fullName) return { status: 400, error: "Numele este obligatoriu." };
  if (await env.DB.prepare("SELECT 1 AS x FROM users WHERE username=?").bind(username).first()) return { status: 409, error: "Utilizatorul exist\u0103 deja." };
  const hash = await helpers.hashPassword(body.password);
  const ADMIN = "(SELECT id FROM users WHERE username=?)";
  await env.DB.batch([
    env.DB.prepare("INSERT INTO users (username, password_hash, role, full_name) VALUES (?, ?, 'admin', ?)").bind(username, hash, fullName),
    // calendarul scolar e national: se copiaza ultimul an existent
    env.DB.prepare("INSERT INTO school_years (label, start_date, end_date, is_current, closed, structure, owner_id) SELECT label, start_date, end_date, 1, 0, structure, " + ADMIN + " FROM school_years WHERE start_date<=? AND owner_id=(SELECT id FROM users WHERE is_super=1) ORDER BY start_date DESC LIMIT 1").bind(username, helpers.today),
    env.DB.prepare("INSERT INTO subjects (name, sort_order, owner_id) VALUES ('Purtare', 100, " + ADMIN + ")").bind(username)
  ]);
  const user = await env.DB.prepare("SELECT id, role, password_hash, full_name FROM users WHERE username=?").bind(username).first();
  return { status: 200, token: await helpers.mintToken(user, env.TOKEN_SECRET), role: user.role, id: user.id, full_name: user.full_name };
}
__name(register, "register");
var BY_STUDENT = /* @__PURE__ */ __name((table) => "SELECT 1 AS x FROM " + table + " t JOIN users u ON u.id=t.student_id WHERE t.id=? AND u.owner_id=?", "BY_STUDENT");
var RULES = [
  [/^\/api\/admin\/grades\/(\d+)$/, BY_STUDENT("grades")],
  [/^\/api\/admin\/absences\/(\d+)$/, BY_STUDENT("absences")],
  [/^\/api\/admin\/absence-plans\/(\d+)$/, BY_STUDENT("absence_plans")],
  [/^\/api\/admin\/subjects\/(\d+)$/, "SELECT 1 AS x FROM subjects WHERE id=? AND owner_id=?"],
  [/^\/api\/admin\/years\/(\d+)$/, "SELECT 1 AS x FROM school_years WHERE id=? AND owner_id=?"],
  [/^\/api\/admin\/calendar\/(\d+)$/, "SELECT 1 AS x FROM calendar_events WHERE id=? AND owner_id=?"]
];
async function ownsRequest(env, adminId, path, url, body) {
  const has = /* @__PURE__ */ __name(async (sql, id) => !!await env.DB.prepare(sql).bind(id, adminId).first(), "has");
  for (const [re, sql] of RULES) {
    const m = path.match(re);
    if (m && !await has(sql, m[1])) return false;
  }
  const checks = [
    ["student_id", "SELECT 1 AS x FROM users WHERE id=? AND role='student' AND owner_id=?"],
    ["subject_id", "SELECT 1 AS x FROM subjects WHERE id=? AND owner_id=?"],
    ["year_id", "SELECT 1 AS x FROM school_years WHERE id=? AND owner_id=?"]
  ];
  for (const [key, sql] of checks) {
    for (const v of [url.searchParams.get(key), body && body[key]]) {
      if (v !== null && v !== void 0 && v !== "" && v !== "0" && !await has(sql, Number(v))) return false;
    }
  }
  for (const l of body && Array.isArray(body.lessons) ? body.lessons : []) {
    if (!await has(checks[1][1], Number(l && l.subject_id))) return false;
  }
  return true;
}
__name(ownsRequest, "ownsRequest");

// src/holidays.js
var FIXED = ["01-01", "01-02", "01-06", "01-07", "01-24", "05-01", "06-01", "08-15", "10-05", "11-30", "12-01", "12-25", "12-26"];
function easter(year) {
  const d = (19 * (year % 19) + 15) % 30;
  const e = (2 * (year % 4) + 4 * (year % 7) - d + 34) % 7;
  return Date.UTC(year, Math.floor((d + e + 114) / 31) - 1, (d + e + 114) % 31 + 1 + 13);
}
__name(easter, "easter");
function isHoliday(iso) {
  if (FIXED.includes(iso.slice(5))) return true;
  const days = Math.round((Date.parse(iso + "T00:00:00Z") - easter(Number(iso.slice(0, 4)))) / 864e5);
  return [-2, 0, 1, 49, 50].includes(days);
}
__name(isHoliday, "isHoliday");

// src/index.js
var enc2 = new TextEncoder();
var dec = new TextDecoder();
var TZ = "Europe/Bucharest";
var FAKE_ERROR = { error: "Ne pare r\u0103u, a ap\u0103rut o eroare. Re\xEEnc\u0103rca\u021Bi mai t\xE2rziu." };
var TOKEN_DAYS = 30;
var RENEW_BELOW_DAYS = 15;
var LOGIN_MAX_FAILS = 5;
var IP_MAX_FAILS = 20;
var LOGIN_WINDOW_S = 15 * 60;
var ROMAN = ["", "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII", "XIII", "XIV"];
var b642 = {
  enc: /* @__PURE__ */ __name((buf) => btoa(String.fromCharCode(...new Uint8Array(buf))), "enc"),
  dec: /* @__PURE__ */ __name((s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)), "dec")
};
var b64u2 = /* @__PURE__ */ __name((buf) => b642.enc(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), "b64u");
var b64uDec = /* @__PURE__ */ __name((s) => b642.dec(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4)), "b64uDec");
function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8" } });
}
__name(json, "json");
function logError(where, err) {
  console.error("[" + where + "] " + (err && err.stack ? err.stack : String(err)));
}
__name(logError, "logError");
function same(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
__name(same, "same");
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", enc2.encode(password.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 1e5 }, key, 256);
  return "pbkdf2$100000$" + b642.enc(salt) + "$" + b642.enc(bits);
}
__name(hashPassword, "hashPassword");
async function verifyPassword(password, stored) {
  const [alg, iter, salt, hash] = stored.split("$");
  if (alg !== "pbkdf2") return false;
  const key = await crypto.subtle.importKey("raw", enc2.encode(password.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: b642.dec(salt), iterations: parseInt(iter, 10) }, key, 256);
  return same(b642.enc(bits), hash);
}
__name(verifyPassword, "verifyPassword");
var hmacKey = /* @__PURE__ */ __name((secret) => crypto.subtle.importKey("raw", enc2.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]), "hmacKey");
async function signToken(payload, secret) {
  const body = b64u2(enc2.encode(JSON.stringify(payload)));
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(secret), enc2.encode(body));
  return body + "." + b64u2(sig);
}
__name(signToken, "signToken");
async function verifyToken(token, secret) {
  const [body, sig] = (token || "").split(".");
  if (!body || !sig) return null;
  try {
    const ok = await crypto.subtle.verify("HMAC", await hmacKey(secret), b64uDec(sig), enc2.encode(body));
    if (!ok) return null;
    const p = JSON.parse(dec.decode(b64uDec(body)));
    if (!p.exp || p.exp < Date.now() / 1e3) return null;
    return p;
  } catch (e) {
    return null;
  }
}
__name(verifyToken, "verifyToken");
async function pwVersion(passwordHash) {
  return b64u2(await crypto.subtle.digest("SHA-256", enc2.encode(passwordHash))).slice(0, 16);
}
__name(pwVersion, "pwVersion");
async function mintToken(user, secret) {
  return signToken({ uid: user.id, role: user.role, exp: Math.floor(Date.now() / 1e3) + 60 * 60 * 24 * TOKEN_DAYS, pv: await pwVersion(user.password_hash) }, secret);
}
__name(mintToken, "mintToken");
async function loginLockRemaining(env, keys) {
  const now = Math.floor(Date.now() / 1e3);
  const r = await env.DB.prepare("SELECT max(locked_until) AS lu FROM login_attempts WHERE key IN (?1, ?2) AND locked_until > ?3").bind(keys[0], keys[1], now).first();
  return r && r.lu ? r.lu - now : 0;
}
__name(loginLockRemaining, "loginLockRemaining");
async function loginFailed(env, key, max) {
  const now = Math.floor(Date.now() / 1e3);
  await env.DB.prepare(
    "INSERT INTO login_attempts (key, fails, first_fail, locked_until) VALUES (?1, 1, ?2, 0) ON CONFLICT(key) DO UPDATE SET locked_until = CASE WHEN (CASE WHEN ?2 - first_fail > ?3 THEN 1 ELSE fails + 1 END) >= ?4 THEN ?2 + ?3 ELSE 0 END, fails = CASE WHEN ?2 - first_fail > ?3 THEN 1 ELSE fails + 1 END, first_fail = CASE WHEN ?2 - first_fail > ?3 THEN ?2 ELSE first_fail END"
  ).bind(key, now, LOGIN_WINDOW_S, max).run();
}
__name(loginFailed, "loginFailed");
function nowRo(date = /* @__PURE__ */ new Date()) {
  const parts = new Intl.DateTimeFormat("en-GB", { timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", weekday: "short", hour12: false }).formatToParts(date);
  const g = /* @__PURE__ */ __name((t) => parts.find((p) => p.type === t).value, "g");
  const hour = g("hour") === "24" ? "00" : g("hour");
  return { date: g("year") + "-" + g("month") + "-" + g("day"), time: hour + ":" + g("minute"), weekday: { Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6, Sun: 7 }[g("weekday")] };
}
__name(nowRo, "nowRo");
function addMinutes(hhmm, mins) {
  const [h, m] = hhmm.split(":").map(Number);
  const t = h * 60 + m + mins;
  return String(Math.floor(t / 60) % 24).padStart(2, "0") + ":" + String(t % 60).padStart(2, "0");
}
__name(addMinutes, "addMinutes");
var ddmm = /* @__PURE__ */ __name((iso) => iso.slice(8, 10) + "." + iso.slice(5, 7), "ddmm");
var shortName = /* @__PURE__ */ __name((full) => full.trim().split(/\s+/).pop(), "shortName");
var round2 = /* @__PURE__ */ __name((n) => Math.round(n * 100) / 100, "round2");
function toInt(v) {
  if (v === null || v === void 0 || v === "" || typeof v === "boolean") return null;
  const n = Number(v);
  return Number.isInteger(n) ? n : null;
}
__name(toInt, "toInt");
function isDate(s) {
  if (typeof s !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const t = /* @__PURE__ */ new Date(s + "T00:00:00Z");
  return !isNaN(t.getTime()) && t.toISOString().slice(0, 10) === s;
}
__name(isDate, "isDate");
var isTime = /* @__PURE__ */ __name((s) => typeof s === "string" && /^([01]\d|2[0-3]):[0-5]\d$/.test(s), "isTime");
var cleanText = /* @__PURE__ */ __name((v, max) => typeof v === "string" ? v.trim().slice(0, max) : "", "cleanText");
var DATE_ERR = "Data trebuie s\u0103 fie \xEEn formatul AAAA-LL-ZZ.";
function validStructure(s) {
  const range = /* @__PURE__ */ __name((r) => Array.isArray(r) && r.length === 2 && isDate(r[0]) && isDate(r[1]) && r[0] <= r[1], "range");
  if (!s || typeof s !== "object" || Array.isArray(s)) return false;
  if (!Array.isArray(s.modules) || s.modules.length === 0) return false;
  for (const m of s.modules) {
    if (!m || !range(m.courses)) return false;
    if (m.vacation !== void 0 && m.vacation !== null && !(Array.isArray(m.vacation) && (m.vacation.length === 0 || range(m.vacation)))) return false;
  }
  if (s.extra_breaks !== void 0 && !(Array.isArray(s.extra_breaks) && s.extra_breaks.every(range))) return false;
  return true;
}
__name(validStructure, "validStructure");
async function ownerOf(env, studentId) {
  const r = await env.DB.prepare("SELECT owner_id FROM users WHERE id=?").bind(studentId).first();
  return r ? r.owner_id : null;
}
__name(ownerOf, "ownerOf");
async function isStudent(env, id) {
  return !!await env.DB.prepare("SELECT 1 AS x FROM users WHERE id=? AND role='student'").bind(id).first();
}
__name(isStudent, "isStudent");
async function getYears(env, owner) {
  return (await env.DB.prepare("SELECT * FROM school_years WHERE owner_id=? ORDER BY start_date").bind(owner).all()).results;
}
__name(getYears, "getYears");
function currentYear(years2) {
  return years2.find((y) => y.is_current === 1) || years2[years2.length - 1];
}
__name(currentYear, "currentYear");
function yearForDate(years2, date) {
  let found = null;
  for (const y of years2) if (y.start_date <= date) found = y;
  return found || years2[0];
}
__name(yearForDate, "yearForDate");
function workingYear(years2, date) {
  const cur = currentYear(years2);
  return cur && cur.start_date > date ? cur : yearForDate(years2, date);
}
__name(workingYear, "workingYear");
function parseStructure(y) {
  try {
    return JSON.parse(y && y.structure || "{}");
  } catch (e) {
    return {};
  }
}
__name(parseStructure, "parseStructure");
function isBreakDay(structure, date) {
  const ranges = [];
  for (const m of structure.modules || []) if (m.vacation) ranges.push(m.vacation);
  for (const r of structure.extra_breaks || []) ranges.push(r);
  return ranges.some((r) => r[0] <= date && date <= r[1]);
}
__name(isBreakDay, "isBreakDay");
function shiftDate(iso, days) {
  const t = /* @__PURE__ */ new Date(iso + "T00:00:00Z");
  t.setUTCDate(t.getUTCDate() + days);
  return t.toISOString().slice(0, 10);
}
__name(shiftDate, "shiftDate");
function nextClassName(name) {
  const m = /^a\s+([IVX]+)-a\s*(.*)$/.exec(name || "");
  if (!m) return name || null;
  const i = ROMAN.indexOf(m[1]);
  if (i < 0) return name;
  if (i >= 12) return "Absolvent";
  return "a " + ROMAN[i + 1] + "-a" + (m[2] ? " " + m[2] : "");
}
__name(nextClassName, "nextClassName");
function nextLabel(label) {
  const m = /(\d{4})\s*-\s*(\d{4})/.exec(label || "");
  if (!m) return label + " (nou)";
  return String(parseInt(m[1], 10) + 1) + " - " + String(parseInt(m[2], 10) + 1);
}
__name(nextLabel, "nextLabel");
function yearOut(y, className) {
  return { id: y.id, label: y.label, start_date: y.start_date, end_date: y.end_date, is_current: y.is_current === 1, closed: y.closed === 1, class_name: className || null, structure: parseStructure(y) };
}
__name(yearOut, "yearOut");
async function notify(env, studentId, yearId, message, ref) {
  await env.DB.prepare("INSERT INTO notifications (student_id, message, year_id, ref) VALUES (?, ?, ?, ?)").bind(studentId, message, yearId, ref).run();
  try {
    await sendPush(env, studentId, "Catalog \u0218colar", message);
  } catch (e) {
    logError("push", e);
  }
}
__name(notify, "notify");
async function addAbsence(env, o) {
  const { studentId, subjectId, date, excused = 1, teacher = null } = o;
  let { slot = null } = o;
  const auto = slot !== null;
  const subj = await env.DB.prepare("SELECT name, teacher FROM subjects WHERE id=?").bind(subjectId).first();
  const stu = await env.DB.prepare("SELECT full_name FROM users WHERE id=?").bind(studentId).first();
  if (!subj || !stu) return false;
  if (slot === null) {
    const free = await env.DB.prepare("SELECT t.slot FROM timetable t WHERE t.student_id=?1 AND t.subject_id=?2 AND t.weekday=?3 AND t.year_id=?4 AND NOT EXISTS (SELECT 1 FROM absences a WHERE a.student_id=?1 AND a.subject_id=?2 AND a.absence_date=?5 AND a.slot=t.slot) ORDER BY t.slot").bind(studentId, subjectId, (/* @__PURE__ */ new Date(date + "T00:00:00Z")).getUTCDay(), yearForDate(await getYears(env, await ownerOf(env, studentId)), date).id, date).first();
    if (free) slot = free.slot;
    else if (await env.DB.prepare("SELECT 1 AS x FROM absences a JOIN timetable t ON t.student_id=a.student_id AND t.subject_id=a.subject_id AND t.slot=a.slot AND t.year_id=a.year_id WHERE a.student_id=? AND a.subject_id=? AND a.absence_date=? AND t.weekday=?").bind(studentId, subjectId, date, (/* @__PURE__ */ new Date(date + "T00:00:00Z")).getUTCDay()).first()) return false;
  }
  if (slot === null || auto) {
    const dup = await env.DB.prepare("SELECT 1 AS x FROM absences WHERE student_id=? AND subject_id=? AND absence_date=? AND slot IS NULL").bind(studentId, subjectId, date).first();
    if (dup) return false;
  }
  const years2 = await getYears(env, await ownerOf(env, studentId));
  const yearId = yearForDate(years2, date).id;
  const by = teacher || subj.teacher || "";
  const r = await env.DB.prepare("INSERT OR IGNORE INTO absences (student_id, subject_id, absence_date, slot, excused, entered_by, year_id) VALUES (?,?,?,?,?,?,?)").bind(studentId, subjectId, date, slot, excused ? 1 : 0, by, yearId).run();
  if (r.meta.changes > 0) {
    await notify(env, studentId, currentYear(years2).id, shortName(stu.full_name) + " - " + subj.name + " - Absen\u021Ba: " + ddmm(date) + (by ? " introdus\u0103 de prof. " + by : ""), "a" + r.meta.last_row_id);
    return true;
  }
  return false;
}
__name(addAbsence, "addAbsence");
async function addGrade(env, o) {
  const { studentId, subjectId, value, date } = o;
  const subj = await env.DB.prepare("SELECT name, teacher FROM subjects WHERE id=?").bind(subjectId).first();
  const stu = await env.DB.prepare("SELECT full_name FROM users WHERE id=?").bind(studentId).first();
  if (!subj || !stu) return null;
  const years2 = await getYears(env, await ownerOf(env, studentId));
  const yearId = yearForDate(years2, date).id;
  const r = await env.DB.prepare("INSERT INTO grades (student_id, subject_id, value, grade_date, entered_by, year_id) VALUES (?,?,?,?,?,?)").bind(studentId, subjectId, value, date, subj.teacher || "", yearId).run();
  await notify(env, studentId, currentYear(years2).id, shortName(stu.full_name) + " - " + subj.name + " - Nota: " + value + " / " + ddmm(date) + (subj.teacher ? " introdus\u0103 de prof. " + subj.teacher : ""), "g" + r.meta.last_row_id);
  return r.meta.last_row_id;
}
__name(addGrade, "addGrade");
async function runAbsenceCron(env, onlyOwner = null) {
  const now = nowRo();
  const delay = parseInt(env.ABSENCE_DELAY_MIN || "10", 10);
  let added = 0;
  if (now.weekday <= 5 && !isHoliday(now.date)) {
    const plans2 = (await env.DB.prepare("SELECT p.*, u.owner_id FROM absence_plans p JOIN users u ON u.id=p.student_id WHERE p.active=1 AND p.start_date<=?1 AND p.end_date>=?1 AND (?2 IS NULL OR u.owner_id=?2)").bind(now.date, onlyOwner).all()).results;
    for (const plan of plans2) {
     try {
      const year = yearForDate(await getYears(env, plan.owner_id), now.date);
      if (!year || isBreakDay(parseStructure(year), now.date)) continue;
      const lessons = (await env.DB.prepare("SELECT * FROM timetable WHERE student_id=? AND year_id=? AND weekday=? AND slot BETWEEN ? AND ? ORDER BY slot").bind(plan.student_id, year.id, now.weekday, plan.from_slot, plan.to_slot).all()).results;
      for (const l of lessons) {
        if (addMinutes(l.start_time, delay) > now.time) continue;
        if (await env.DB.prepare("SELECT 1 AS x FROM absence_skips WHERE student_id=? AND subject_id=? AND absence_date=? AND slot=?").bind(plan.student_id, l.subject_id, now.date, l.slot).first()) continue;
        const ok = await addAbsence(env, { studentId: plan.student_id, subjectId: l.subject_id, date: now.date, slot: l.slot, teacher: l.teacher, excused: plan.excused });
        if (ok) added++;
      }
     } catch (err) {
      logError("plan " + plan.id, err);
     }
    }
  }
  await env.DB.prepare("UPDATE absence_plans SET active=0 WHERE end_date<?").bind(now.date).run();
  return added;
}
__name(runAbsenceCron, "runAbsenceCron");
async function classFor(env, studentId, yearId) {
  const r = await env.DB.prepare("SELECT class_name FROM student_years WHERE student_id=? AND year_id=?").bind(studentId, yearId).first();
  return r ? r.class_name : null;
}
__name(classFor, "classFor");
async function withExemptions(env, year, subjects) {
  if (year.closed !== 1) return subjects;
  const rows = (await env.DB.prepare("SELECT subject_id, label FROM year_exemptions WHERE year_id=?").bind(year.id).all()).results;
  return subjects.map((s) => ({ ...s, exempt_label: (rows.find((r) => r.subject_id === s.id) || {}).label || null }));
}
__name(withExemptions, "withExemptions");
async function buildCatalog(env, studentId, year) {
  const allSubjects = (await env.DB.prepare("SELECT * FROM subjects WHERE owner_id=? ORDER BY sort_order").bind(year.owner_id).all()).results;
  const subjects = await withExemptions(env, year, allSubjects);
  const grades = (await env.DB.prepare("SELECT id, subject_id, value, grade_date FROM grades WHERE student_id=? AND year_id=? ORDER BY grade_date, id").bind(studentId, year.id).all()).results;
  const absences = (await env.DB.prepare("SELECT id, subject_id, absence_date, slot, excused FROM absences WHERE student_id=? AND year_id=? ORDER BY absence_date, slot").bind(studentId, year.id).all()).results;
  const out = subjects.map((s) => {
    const g = grades.filter((x) => x.subject_id === s.id);
    const a = absences.filter((x) => x.subject_id === s.id);
    let average = null;
    if (s.exempt_label) average = s.exempt_label;
    else if (g.length) average = round2(g.reduce((t, x) => t + x.value, 0) / g.length);
    return {
      id: s.id,
      name: s.name,
      teacher: s.teacher,
      exempt: !!s.exempt_label,
      average,
      grades: g.map((x) => ({ id: x.id, value: x.value, date: x.grade_date })),
      absences: a.map((x) => ({ id: x.id, date: x.absence_date, slot: x.slot, excused: !!x.excused }))
    };
  });
  return {
    year: yearOut(year, await classFor(env, studentId, year.id)),
    total_absences: absences.length,
    unexcused_absences: absences.filter((a) => !a.excused).length,
    subjects: out
  };
}
__name(buildCatalog, "buildCatalog");
async function buildHistory(env, studentId) {
  const owner = await ownerOf(env, studentId);
  const years2 = await getYears(env, owner);
  const subjects = (await env.DB.prepare("SELECT id, name, exempt_label FROM subjects WHERE owner_id=? ORDER BY sort_order").bind(owner).all()).results;
  const rows = (await env.DB.prepare("SELECT year_id, subject_id, avg(value) AS avg, count(*) AS n FROM grades WHERE student_id=? GROUP BY year_id, subject_id").bind(studentId).all()).results;
  const abs = (await env.DB.prepare("SELECT year_id, count(*) AS total, sum(CASE WHEN excused=0 THEN 1 ELSE 0 END) AS unexcused FROM absences WHERE student_id=? GROUP BY year_id").bind(studentId).all()).results;
  const out = [];
  for (const y of years2) {
    const subs = [];
    for (const s of await withExemptions(env, y, subjects)) {
      const r = rows.find((x) => x.year_id === y.id && x.subject_id === s.id);
      subs.push({ id: s.id, name: s.name, average: s.exempt_label ? s.exempt_label : r ? round2(r.avg) : null });
    }
    const rounded = subs.filter((s) => typeof s.average === "number").map((s) => ({ name: s.name, v: Math.round(s.average) }));
    const general = rounded.length ? round2(rounded.reduce((t, x) => t + x.v, 0) / rounded.length) : null;
    const failing = rounded.filter((x) => x.v < (x.name === "Purtare" ? 6 : 5)).length;
    let status = "\xCEn curs";
    if (y.closed === 1) status = !rounded.length ? "F\u0103r\u0103 note" : failing === 0 ? "Promovat" : "Corigent la " + failing + " materii";
    const a = abs.find((x) => x.year_id === y.id);
    out.push({ year: yearOut(y, await classFor(env, studentId, y.id)), general_average: general, status, total_absences: a ? a.total : 0, unexcused_absences: a ? a.unexcused || 0 : 0, subjects: subs });
  }
  return out;
}
__name(buildHistory, "buildHistory");
async function rolloverYear(env, body, owner) {
  const years2 = await getYears(env, owner);
  const cur = currentYear(years2);
  if (!cur) return { error: "Nu exist\u0103 niciun an \u0219colar." };
  if (nowRo().date <= cur.end_date) return { error: "Anul \u0219colar nou se poate \xEEncepe doar dup\u0103 " + cur.end_date.split("-").reverse().join(".") + ", c\xE2nd se \xEEncheie anul curent." };
  if (years2.some((y) => y.start_date > cur.start_date)) return { error: "Exist\u0103 deja un an \u0219colar dup\u0103 cel curent." };
  const src = parseStructure(cur).modules;
  const valid = Array.isArray(src) && src.length > 0 && src.every((m) => m && Array.isArray(m.courses) && m.courses.length === 2 && m.courses.every((d) => typeof d === "string"));
  if (!valid) return { error: "Structura anului curent este incomplet\u0103 (module cu perioade de cursuri)." };
  const mods = src.map((m) => ({
    name: m.name,
    courses: m.courses.map((d) => shiftDate(d, 364)),
    vacation: Array.isArray(m.vacation) ? m.vacation.map((d) => shiftDate(d, 364)) : []
  }));
  const DAY = 864e5;
  for (const [i, m] of src.entries()) {
    if (!Array.isArray(m.vacation) || m.vacation.length !== 2) continue;
    const y = Number(m.vacation[0].slice(0, 4));
    const e = new Date(easter(y)).toISOString().slice(0, 10);
    if (e < m.vacation[0] || e > m.vacation[1]) continue;
    const delta = Math.round((easter(y + 1) - easter(y)) / DAY);
    mods[i].vacation = m.vacation.map((d) => shiftDate(d, delta));
    mods[i].courses[1] = shiftDate(mods[i].vacation[0], -1);
    if (mods[i + 1]) mods[i + 1].courses[0] = shiftDate(mods[i].vacation[1], 1);
  }
  const nextYearDay = (d) => Number(d.slice(0, 4)) + 1 + d.slice(4).replace("-02-29", "-02-28");
  const extraBreaks = (parseStructure(cur).extra_breaks || []).map((x) => x.map(nextYearDay));
  const label = String(body.label || nextLabel(cur.label));
  const startNew = mods[0].courses[0];
  const endNew = mods[mods.length - 1].courses[1];
  if (years2.some((y) => y.start_date === startNew)) return { error: "Anul urm\u0103tor exist\u0103 deja." };
  const NEW = "(SELECT id FROM school_years WHERE start_date=? AND label=? AND owner_id=" + Number(owner) + ")";
  const stmts = [
    env.DB.prepare("UPDATE school_years SET is_current=0, closed=1 WHERE id=?").bind(cur.id),
    env.DB.prepare("INSERT INTO school_years (label, start_date, end_date, is_current, closed, structure, owner_id) VALUES (?,?,?,1,0,?,?)").bind(label, startNew, endNew, JSON.stringify({ modules: mods, extra_breaks: extraBreaks }), owner)
  ];
  const sy = (await env.DB.prepare("SELECT student_id, class_name FROM student_years WHERE year_id=?").bind(cur.id).all()).results;
  for (const s of sy) {
    stmts.push(env.DB.prepare("INSERT OR REPLACE INTO student_years (student_id, year_id, class_name) VALUES (?, " + NEW + ", ?)").bind(s.student_id, startNew, label, nextClassName(s.class_name)));
  }
  stmts.push(env.DB.prepare(
    "INSERT INTO timetable (student_id, weekday, slot, start_time, end_time, subject_id, teacher, year_id) SELECT t.student_id, t.weekday, t.slot, t.start_time, t.end_time, t.subject_id, t.teacher, " + NEW + " FROM timetable t WHERE t.year_id=? AND t.student_id NOT IN (SELECT student_id FROM student_years WHERE year_id=" + NEW + " AND class_name='Absolvent') AND NOT EXISTS (SELECT 1 FROM timetable WHERE year_id=" + NEW + ")"
  ).bind(startNew, label, cur.id, startNew, label, startNew, label));
  const classes2 = (await env.DB.prepare("SELECT id, name, grade FROM owner_classes WHERE owner_id=?").bind(owner).all()).results;
  for (const c of classes2.sort((a, b) => b.grade - a.grade)) {
    if (c.grade >= 12) continue;
    stmts.push(env.DB.prepare("UPDATE owner_classes SET name=?, grade=? WHERE id=?").bind(nextClassName(c.name), c.grade + 1, c.id));
    stmts.push(env.DB.prepare("INSERT INTO owner_class_members (student_id, year_id, class_id) SELECT student_id, " + NEW + ", class_id FROM owner_class_members WHERE year_id=? AND class_id=?").bind(startNew, label, cur.id, c.id));
    stmts.push(env.DB.prepare("INSERT INTO owner_class_timetable (class_id, year_id, weekday, slot, start_time, end_time, subject_id, teacher_id) SELECT class_id, " + NEW + ", weekday, slot, start_time, end_time, subject_id, teacher_id FROM owner_class_timetable WHERE year_id=? AND class_id=?").bind(startNew, label, cur.id, c.id));
  }
  stmts.push(env.DB.prepare("INSERT OR REPLACE INTO year_exemptions (year_id, subject_id, label) SELECT ?, id, exempt_label FROM subjects WHERE owner_id=? AND exempt_label IS NOT NULL").bind(cur.id, owner));
  stmts.push(env.DB.prepare("INSERT INTO owner_schedule (owner_id, class_id, year_id, config) SELECT owner_id, class_id, " + NEW + ", config FROM owner_schedule WHERE owner_id=? AND year_id=?").bind(startNew, label, owner, cur.id));
  stmts.push(env.DB.prepare("UPDATE users SET school_year=?, class_name=(SELECT class_name FROM student_years WHERE student_id=users.id AND year_id=" + NEW + ") WHERE role='student' AND owner_id=?").bind(label, startNew, label, owner));
  stmts.push(env.DB.prepare("UPDATE absence_plans SET active=0 WHERE student_id IN (SELECT id FROM users WHERE owner_id=?)").bind(owner));
  await env.DB.batch(stmts);
  const created = await env.DB.prepare("SELECT id FROM school_years WHERE start_date=? AND label=? AND owner_id=?").bind(startNew, label, owner).first();
  return { ok: true, year_id: created ? created.id : null, label };
}
__name(rolloverYear, "rolloverYear");
async function handle(request, env, ctx) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method;
  if (path === "/" || path === "/api/health") return json({ ok: true, app: "Catagol API", version: 2 });
  if (/^\/api\/(account|support|messages)(\/|$)/.test(path)) return json(FAKE_ERROR, 503);
  if (path === "/api/register" && method === "POST") {
    const b = await request.json().catch(() => ({}));
    const r = await register(env, b, { hashPassword, mintToken, today: nowRo().date });
    const { status, ...data } = r;
    return json(data, status);
  }
  if (path === "/api/login" && method === "POST") {
    const b = await request.json().catch(() => ({}));
    const username = String(b.username || "").trim().toLowerCase();
    const userKey = "u:" + username.slice(0, 64);
    const ipKey = "ip:" + (request.headers.get("cf-connecting-ip") || "necunoscut");
    const wait = await loginLockRemaining(env, [userKey, ipKey]);
    if (wait > 0) return json({ error: "Prea multe \xEEncerc\u0103ri gre\u0219ite. \xCEncearc\u0103 din nou peste " + Math.ceil(wait / 60) + " min." }, 429);
    const user = await env.DB.prepare("SELECT * FROM users WHERE username=?").bind(username).first();
    if (!user || !await verifyPassword(String(b.password || ""), user.password_hash)) {
      await loginFailed(env, userKey, LOGIN_MAX_FAILS);
      await loginFailed(env, ipKey, IP_MAX_FAILS);
      return json({ error: "Utilizator sau parol\u0103 incorecte." }, 401);
    }
    await env.DB.prepare("DELETE FROM login_attempts WHERE key=?").bind(userKey).run();
    const token = await mintToken(user, env.TOKEN_SECRET);
    return json({ token, role: user.role, id: user.id, full_name: user.full_name });
  }
  const auth = (request.headers.get("authorization") || "").replace(/^Bearer /, "");
  const session = await verifyToken(auth, env.TOKEN_SECRET);
  if (!session) return json({ error: "Neautentificat." }, 401);
  const authUser = await env.DB.prepare("SELECT id, role, password_hash, owner_id FROM users WHERE id=?").bind(session.uid).first();
  if (!authUser || authUser.role !== session.role || !same(String(session.pv || ""), await pwVersion(authUser.password_hash))) {
    return json({ error: "Neautentificat." }, 401);
  }
  if (session.exp - Math.floor(Date.now() / 1e3) < 60 * 60 * 24 * RENEW_BELOW_DAYS) {
    ctx.newToken = await mintToken(authUser, env.TOKEN_SECRET);
  }
  const isAdmin = session.role === "admin";
  const owner = isAdmin ? authUser.id : authUser.owner_id;
  const studentId = isAdmin ? parseInt(url.searchParams.get("student_id") || "0", 10) : session.uid;
  const needStudent = /* @__PURE__ */ __name(() => studentId ? null : json({ error: "student_id lipse\u0219te." }, 400), "needStudent");
  const wantedYear = parseInt(url.searchParams.get("year_id") || "0", 10);
  if (isAdmin && !path.startsWith("/api/admin") && !await ownsRequest(env, owner, path, url, null)) return json({ error: "Acces interzis." }, 403);
  if (path === "/api/me" && method === "GET") {
    const u = await env.DB.prepare("SELECT id, username, role, full_name, email, phone FROM users WHERE id=?").bind(session.uid).first();
    const years2 = await getYears(env, owner);
    const cy = currentYear(years2);
    u.school_year = cy ? cy.label : null;
    u.class_name = cy ? await classFor(env, session.uid, cy.id) : null;
    return json(u);
  }
  if (path === "/api/devices" && (method === "POST" || method === "DELETE")) {
    const b = await request.json().catch(() => ({}));
    const token = cleanText(b.token, 4096);
    if (token.length < 20) return json({ error: "Token invalid." }, 400);
    if (method === "POST") {
      await env.DB.prepare("INSERT INTO device_tokens (token, user_id) VALUES (?1, ?2) ON CONFLICT(token) DO UPDATE SET user_id=?2, updated_at=datetime('now')").bind(token, session.uid).run();
    } else {
      await env.DB.prepare("DELETE FROM device_tokens WHERE token=? AND user_id=?").bind(token, session.uid).run();
    }
    return json({ ok: true });
  }
  if (path === "/api/years" && method === "GET") {
    const years2 = await getYears(env, owner);
    const out = [];
    for (const y of years2) out.push(yearOut(y, studentId ? await classFor(env, studentId, y.id) : null));
    return json(out);
  }
  if (path === "/api/catalog" && method === "GET") {
    const e = needStudent();
    if (e) return e;
    const years2 = await getYears(env, owner);
    const year = wantedYear && years2.find((y) => y.id === wantedYear) || currentYear(years2);
    if (!year) return json({ error: "Nu exist\u0103 niciun an \u0219colar." }, 404);
    return json(await buildCatalog(env, studentId, year));
  }
  if (path === "/api/history" && method === "GET") {
    const e = needStudent();
    if (e) return e;
    return json(await buildHistory(env, studentId));
  }
  if (path === "/api/timetable" && method === "GET") {
    const e = needStudent();
    if (e) return e;
    const years2 = await getYears(env, owner);
    const year = workingYear(years2, nowRo().date);
    return json((await env.DB.prepare("SELECT t.weekday, t.slot, t.start_time, t.end_time, t.subject_id, s.name AS subject, COALESCE(t.teacher, s.teacher) AS teacher FROM timetable t JOIN subjects s ON s.id=t.subject_id WHERE t.student_id=? AND t.year_id=? ORDER BY t.weekday, t.slot").bind(studentId, year.id).all()).results);
  }
  if (path === "/api/notifications" && method === "GET") {
    const e = needStudent();
    if (e) return e;
    return json((await env.DB.prepare("SELECT id, message, created_at, is_read FROM notifications WHERE student_id=? ORDER BY created_at DESC, id DESC LIMIT 300").bind(studentId).all()).results);
  }
  if (path === "/api/notifications/read-all" && method === "POST") {
    const e = needStudent();
    if (e) return e;
    await env.DB.prepare("UPDATE notifications SET is_read=1 WHERE student_id=?").bind(studentId).run();
    return json({ ok: true });
  }
  if (path === "/api/calendar" && method === "GET") {
    const e = needStudent();
    if (e) return e;
    const month = url.searchParams.get("month") || nowRo().date.slice(0, 7);
    const abs = (await env.DB.prepare("SELECT absence_date AS date, count(*) AS count FROM absences WHERE student_id=? AND substr(absence_date,1,7)=? GROUP BY absence_date").bind(studentId, month).all()).results;
    const events = (await env.DB.prepare("SELECT id, event_date AS date, title, kind FROM calendar_events WHERE owner_id=? AND (student_id IS NULL OR student_id=?) AND substr(event_date,1,7)=? ORDER BY event_date").bind(owner, studentId, month).all()).results;
    return json({ month, absences: abs, events });
  }
  if (path === "/api/subjects" && method === "GET") {
    return json((await env.DB.prepare("SELECT id, name, teacher, exempt_label FROM subjects WHERE owner_id=? ORDER BY sort_order").bind(owner).all()).results);
  }
  if (path.startsWith("/api/admin")) {
    if (!isAdmin) return json({ error: "Acces interzis." }, 403);
    const body = ["POST", "PUT", "PATCH"].includes(method) ? await request.json().catch(() => ({})) : {};
    let m;
    if (!await ownsRequest(env, owner, path, url, body)) return json({ error: "Neg\u0103sit." }, 404);
    if (path === "/api/admin/students" && method === "GET") {
      return json((await env.DB.prepare("SELECT id, username, full_name, class_name, school_year FROM users WHERE role='student' AND owner_id=? ORDER BY id").bind(owner).all()).results);
    }
    if (path === "/api/admin/grades" && method === "POST") {
      const sid = toInt(body.student_id), subj = toInt(body.subject_id), v = toInt(body.value);
      if (!sid || !subj || v === null || v < 1 || v > 10) return json({ error: "Date invalide." }, 400);
      if (body.date !== void 0 && body.date !== null && !isDate(body.date)) return json({ error: DATE_ERR }, 400);
      const bad = await dateError(env, owner, body.date || nowRo().date);
      if (bad) return json({ error: bad }, 409);
      const id = await addGrade(env, { studentId: sid, subjectId: subj, value: v, date: body.date || nowRo().date });
      return id ? json({ id }) : json({ error: "Elev sau materie inexistent\u0103." }, 404);
    }
    if ((m = path.match(/^\/api\/admin\/grades\/(\d+)$/)) && method === "DELETE") {
      const r = await env.DB.prepare("DELETE FROM grades WHERE id=?").bind(m[1]).run();
      await env.DB.prepare("DELETE FROM notifications WHERE ref=?").bind("g" + m[1]).run();
      return r.meta.changes ? json({ ok: true }) : json({ error: "Nota nu exist\u0103." }, 404);
    }
    if (path === "/api/admin/absences" && method === "POST") {
      const sid = toInt(body.student_id), subj = toInt(body.subject_id);
      if (!sid || !subj) return json({ error: "Date invalide." }, 400);
      if (body.date !== void 0 && body.date !== null && !isDate(body.date)) return json({ error: DATE_ERR }, 400);
      const slot = body.slot == null ? null : toInt(body.slot);
      if (body.slot != null && (slot === null || slot < 1 || slot > 12)) return json({ error: "Ora este invalid\u0103." }, 400);
      const bad = await dateError(env, owner, body.date || nowRo().date);
      if (bad) return json({ error: bad }, 409);
      const ok = await addAbsence(env, { studentId: sid, subjectId: subj, date: body.date || nowRo().date, slot, excused: body.excused === void 0 ? 1 : body.excused });
      return ok ? json({ added: true }) : json({ error: "Absen\u021Ba nu a fost ad\u0103ugat\u0103 (exist\u0103 deja sau elevul/materia nu exist\u0103)." }, 409);
    }
    if (m = path.match(/^\/api\/admin\/absences\/(\d+)$/)) {
      if (method === "DELETE") {
        await env.DB.prepare("INSERT OR IGNORE INTO absence_skips (student_id, subject_id, absence_date, slot) SELECT student_id, subject_id, absence_date, slot FROM absences WHERE id=? AND slot IS NOT NULL").bind(m[1]).run();
        const r = await env.DB.prepare("DELETE FROM absences WHERE id=?").bind(m[1]).run();
        await env.DB.prepare("DELETE FROM notifications WHERE ref=?").bind("a" + m[1]).run();
        return r.meta.changes ? json({ ok: true }) : json({ error: "Absen\u021Ba nu exist\u0103." }, 404);
      }
      if (method === "PATCH") {
        const r = await env.DB.prepare("UPDATE absences SET excused=? WHERE id=?").bind(body.excused ? 1 : 0, m[1]).run();
        return r.meta.changes ? json({ ok: true }) : json({ error: "Absen\u021Ba nu exist\u0103." }, 404);
      }
    }
    if (path === "/api/admin/absence-plans") {
      if (method === "GET") return json((await env.DB.prepare("SELECT p.* FROM absence_plans p JOIN users u ON u.id=p.student_id WHERE u.owner_id=? ORDER BY p.id DESC").bind(owner).all()).results);
      if (method === "POST") {
        const sid = toInt(body.student_id);
        const from = body.from_slot == null ? 1 : toInt(body.from_slot);
        const to = body.to_slot == null ? 8 : toInt(body.to_slot);
        if (!sid || !isDate(body.start_date) || !isDate(body.end_date)) return json({ error: "Date invalide. " + DATE_ERR }, 400);
        if (body.end_date < body.start_date) return json({ error: "Data de sf\xE2r\u0219it nu poate fi \xEEnaintea celei de \xEEnceput." }, 400);
        if (from === null || to === null || from < 1 || to > 12 || from > to) return json({ error: "Orele sunt invalide." }, 400);
        if (!await isStudent(env, sid)) return json({ error: "Elev inexistent." }, 404);
        const years2 = await getYears(env, owner);
        const r = await env.DB.prepare("INSERT INTO absence_plans (student_id, start_date, end_date, from_slot, to_slot, year_id, excused) VALUES (?,?,?,?,?,?,?)").bind(sid, body.start_date, body.end_date, from, to, yearForDate(years2, body.start_date).id, body.excused === false || body.excused === 0 ? 0 : 1).run();
        return json({ id: r.meta.last_row_id });
      }
    }
    if ((m = path.match(/^\/api\/admin\/absence-plans\/(\d+)$/)) && method === "DELETE") {
      await env.DB.prepare("UPDATE absence_plans SET active=0 WHERE id=?").bind(m[1]).run();
      return json({ ok: true });
    }
    if (path === "/api/admin/run-cron" && method === "POST") return json({ added: await runAbsenceCron(env, owner) });
    if (path === "/api/admin/timetable" && method === "PUT") {
      const sid = toInt(body.student_id);
      if (!sid || !Array.isArray(body.lessons)) return json({ error: "Date invalide." }, 400);
      if (body.lessons.length > 80) return json({ error: "Prea multe ore \xEEn orar." }, 400);
      if (!await isStudent(env, sid)) return json({ error: "Elev inexistent." }, 404);
      const subjIds = new Set((await env.DB.prepare("SELECT id FROM subjects WHERE owner_id=?").bind(owner).all()).results.map((x) => x.id));
      const lessons = [];
      for (const l of body.lessons) {
        const wd = toInt(l && l.weekday), sl = toInt(l && l.slot), sj = toInt(l && l.subject_id);
        if (wd === null || wd < 1 || wd > 5 || sl === null || sl < 1 || sl > 12 || sj === null || !subjIds.has(sj) || !isTime(l.start_time) || !isTime(l.end_time) || l.start_time >= l.end_time) {
          return json({ error: "Ora " + (lessons.length + 1) + " din orar este invalid\u0103." }, 400);
        }
        lessons.push({ weekday: wd, slot: sl, start_time: l.start_time, end_time: l.end_time, subject_id: sj, teacher: cleanText(l.teacher, 80) || null });
      }
      const years2 = await getYears(env, owner);
      const yid = workingYear(years2, nowRo().date).id;
      const stmts = [env.DB.prepare("DELETE FROM timetable WHERE student_id=? AND year_id=?").bind(sid, yid)];
      for (const l of lessons) {
        stmts.push(env.DB.prepare("INSERT INTO timetable (student_id, weekday, slot, start_time, end_time, subject_id, teacher, year_id) VALUES (?,?,?,?,?,?,?,?)").bind(sid, l.weekday, l.slot, l.start_time, l.end_time, l.subject_id, l.teacher, yid));
      }
      await env.DB.batch(stmts);
      return json({ ok: true, count: lessons.length });
    }
    if (path === "/api/admin/subjects" && method === "POST") {
      const name = cleanText(body.name, 80);
      if (!name) return json({ error: "Numele materiei este obligatoriu." }, 400);
      if ((await env.DB.prepare("SELECT id, name FROM subjects WHERE owner_id=?").bind(owner).all()).results.some((s) => s.id !== 0 && s.name.toLocaleLowerCase("ro") === name.toLocaleLowerCase("ro"))) return json({ error: "Exist\u0103 deja o materie cu acest nume." }, 409);
      const sort = toInt(body.sort_order);
      const r = await env.DB.prepare("INSERT INTO subjects (name, teacher, exempt_label, sort_order, owner_id) VALUES (?,?,?,?,?)").bind(name, cleanText(body.teacher, 80) || null, cleanText(body.exempt_label, 40) || null, sort === null ? 99 : sort, owner).run();
      return json({ id: r.meta.last_row_id });
    }
    if ((m = path.match(/^\/api\/admin\/subjects\/(\d+)$/)) && method === "PUT") {
      const name = cleanText(body.name, 80);
      if (!name) return json({ error: "Numele materiei este obligatoriu." }, 400);
      if ((await env.DB.prepare("SELECT id, name FROM subjects WHERE owner_id=?").bind(owner).all()).results.some((s) => s.id !== Number(m[1]) && s.name.toLocaleLowerCase("ro") === name.toLocaleLowerCase("ro"))) return json({ error: "Exist\u0103 deja o materie cu acest nume." }, 409);
      const old = await env.DB.prepare("SELECT name FROM subjects WHERE id=?").bind(m[1]).first();
      if (old && old.name === "Purtare" && name !== "Purtare") return json({ error: "Purtarea nu poate fi redenumit\u0103." }, 400);
      const r = await env.DB.prepare("UPDATE subjects SET name=?, teacher=?, exempt_label=? WHERE id=?").bind(name, cleanText(body.teacher, 80) || null, cleanText(body.exempt_label, 40) || null, m[1]).run();
      return r.meta.changes ? json({ ok: true }) : json({ error: "Materia nu exist\u0103." }, 404);
    }
    if ((m = path.match(/^\/api\/admin\/subjects\/(\d+)$/)) && method === "DELETE") {
      const subj = await env.DB.prepare("SELECT name FROM subjects WHERE id=?").bind(m[1]).first();
      if (!subj) return json({ error: "Materia nu exist\u0103." }, 404);
      if (subj.name === "Purtare") return json({ error: "Purtarea nu poate fi \u0219tears\u0103." }, 400);
      if (await env.DB.prepare("SELECT 1 AS x FROM grades WHERE subject_id=?1 UNION SELECT 1 FROM absences WHERE subject_id=?1").bind(m[1]).first()) return json({ error: "Materia are note sau absen\u021Be, deci nu poate fi \u0219tears\u0103." }, 409);
      await env.DB.batch(["timetable", "owner_class_timetable", "year_exemptions", "absence_skips"].map((t) => env.DB.prepare("DELETE FROM " + t + " WHERE subject_id=?").bind(m[1])).concat(env.DB.prepare("DELETE FROM subjects WHERE id=?").bind(m[1])));
      return json({ ok: true });
    }
    if (path === "/api/admin/calendar" && method === "POST") {
      if (!isDate(body.date)) return json({ error: DATE_ERR }, 400);
      const title = cleanText(body.title, 200);
      if (!title) return json({ error: "Titlul este obligatoriu." }, 400);
      let sid = null;
      if (body.student_id !== void 0 && body.student_id !== null) {
        sid = toInt(body.student_id);
        if (!sid || !await isStudent(env, sid)) return json({ error: "Elev inexistent." }, 404);
      }
      const years2 = await getYears(env, owner);
      const r = await env.DB.prepare("INSERT INTO calendar_events (student_id, event_date, title, kind, year_id, owner_id) VALUES (?,?,?,?,?,?)").bind(sid, body.date, title, cleanText(body.kind, 30) || "info", yearForDate(years2, body.date).id, owner).run();
      return json({ id: r.meta.last_row_id });
    }
    if (m = path.match(/^\/api\/admin\/calendar\/(\d+)$/)) {
      if (method === "DELETE") {
        await env.DB.prepare("DELETE FROM calendar_events WHERE id=?").bind(m[1]).run();
        return json({ ok: true });
      }
      if (method === "PUT") {
        const title = cleanText(body.title, 200);
        if (!isDate(body.date) || !title) return json({ error: "Date invalide." }, 400);
        const yid = yearForDate(await getYears(env, owner), body.date).id;
        await env.DB.prepare("UPDATE calendar_events SET event_date=?, title=?, kind=?, year_id=? WHERE id=?").bind(body.date, title, cleanText(body.kind, 30) || "info", yid, m[1]).run();
        return json({ ok: true });
      }
    }
    if (path === "/api/admin/password" && method === "PUT") {
      if (typeof body.new_password !== "string" || body.new_password.length < 8) return json({ error: "Parola trebuie s\u0103 aib\u0103 minim 8 caractere." }, 400);
      const newHash = await hashPassword(body.new_password);
      await env.DB.prepare("UPDATE users SET password_hash=? WHERE id=?").bind(newHash, session.uid).run();
      await env.DB.prepare("DELETE FROM device_tokens WHERE user_id=?").bind(session.uid).run();
      ctx.newToken = await mintToken({ id: session.uid, role: session.role, password_hash: newHash }, env.TOKEN_SECRET);
      return json({ ok: true });
    }
    if (path === "/api/admin/years/rollover" && method === "POST") {
      if (body.confirm !== true) return json({ error: "Confirmare lips\u0103." }, 400);
      const r = await rolloverYear(env, body, owner);
      return r.error ? json(r, 400) : json(r);
    }
    if ((m = path.match(/^\/api\/admin\/years\/(\d+)$/)) && method === "PUT") {
      const y = await env.DB.prepare("SELECT * FROM school_years WHERE id=?").bind(m[1]).first();
      if (!y) return json({ error: "An inexistent." }, 404);
      if (body.structure !== void 0 && !validStructure(body.structure)) return json({ error: "Structura anului este invalid\u0103 (module cu perioade de cursuri \xEEn formatul AAAA-LL-ZZ)." }, 400);
      if (body.label !== void 0 && !cleanText(body.label, 60)) return json({ error: "Eticheta anului nu poate fi goal\u0103." }, 400);
      await env.DB.prepare("UPDATE school_years SET label=?, closed=?, structure=? WHERE id=?").bind(
        cleanText(body.label, 60) || y.label,
        body.closed === void 0 ? y.closed : body.closed ? 1 : 0,
        body.structure ? JSON.stringify(body.structure) : y.structure,
        m[1]
      ).run();
      return json({ ok: true });
    }
    if (path === "/api/admin/student-years" && method === "PUT") {
      const sid = toInt(body.student_id), yid = toInt(body.year_id);
      if (!sid || !yid) return json({ error: "Date invalide." }, 400);
      if (!await isStudent(env, sid)) return json({ error: "Elev inexistent." }, 404);
      if (!await env.DB.prepare("SELECT 1 AS x FROM school_years WHERE id=?").bind(yid).first()) return json({ error: "An inexistent." }, 404);
      await env.DB.prepare("INSERT OR REPLACE INTO student_years (student_id, year_id, class_name) VALUES (?,?,?)").bind(sid, yid, cleanText(body.class_name, 40) || null).run();
      return json({ ok: true });
    }
    return json({ error: "Neg\u0103sit." }, 404);
  }
  return json({ error: "Neg\u0103sit." }, 404);
}
__name(handle, "handle");
async function dateError(env, owner, date) {
  if (date > nowRo().date) return "Data nu poate fi \u00een viitor.";
  const y = yearForDate(await getYears(env, owner), date);
  return y && y.closed === 1 ? "Anul \u0219colar este \u00eenchis." : null;
}
var index_default = {
  async fetch(request, env) {
    try {
      const ctx = { newToken: null };
      const res = await handle(request, env, ctx);
      if (ctx.newToken) res.headers.set("x-new-token", ctx.newToken);
      return res;
    } catch (err) {
      logError(request.method + " " + new URL(request.url).pathname, err);
      return json({ error: "Eroare intern\u0103." }, 500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runAbsenceCron(env).catch((err) => logError("cron absente", err)));
    const now = Math.floor(Date.now() / 1e3);
    ctx.waitUntil(env.DB.prepare("DELETE FROM login_attempts WHERE locked_until < ?1 AND first_fail < ?1 - ?2").bind(now, LOGIN_WINDOW_S).run().catch((err) => logError("cron curatare login", err)));
  }
};

// src/entry.js
var json2 = /* @__PURE__ */ __name((d, status = 200) => Response.json(d, { status }), "json");
var fail = /* @__PURE__ */ __name((error, status = 400) => json2({ error }, status), "fail");
var text = /* @__PURE__ */ __name((v, max = 80) => typeof v === "string" ? v.trim().slice(0, max) : "", "text");
var isTime2 = /* @__PURE__ */ __name((s) => typeof s === "string" && /^([01]\d|2[0-3]):[0-5]\d$/.test(s), "isTime");
var ROMAN2 = { 9: "IX", 10: "X", 11: "XI", 12: "XII" };
var ROUTES = /^\/api\/admin\/(classes|teachers|schedule|students(?=\/\d+$|$))(?:\/(\d+))?(\/timetable)?$/;
async function hashPassword2(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 1e5 }, key, 256);
  const b643 = /* @__PURE__ */ __name((b) => btoa(String.fromCharCode(...new Uint8Array(b))), "b64");
  return "pbkdf2$100000$" + b643(salt) + "$" + b643(bits);
}
__name(hashPassword2, "hashPassword");
var currentYear2 = /* @__PURE__ */ __name((db, owner) => db.prepare("SELECT id, label FROM school_years WHERE owner_id=? ORDER BY is_current DESC, start_date DESC LIMIT 1").bind(owner).first(), "currentYear");
function syncStudent(db, studentId, classId, yearId) {
  return [
    db.prepare("DELETE FROM timetable WHERE student_id=? AND year_id=?").bind(studentId, yearId),
    db.prepare("INSERT INTO timetable (student_id, weekday, slot, start_time, end_time, subject_id, teacher, year_id) SELECT ?, c.weekday, c.slot, c.start_time, c.end_time, c.subject_id, t.name, c.year_id FROM owner_class_timetable c LEFT JOIN owner_teachers t ON t.id=c.teacher_id WHERE c.class_id=? AND c.year_id=?").bind(studentId, classId, yearId)
  ];
}
__name(syncStudent, "syncStudent");
function membership(db, studentId, cls, year) {
  return [
    db.prepare("INSERT OR REPLACE INTO owner_class_members (student_id, year_id, class_id) VALUES (?,?,?)").bind(studentId, year.id, cls.id),
    db.prepare("INSERT OR REPLACE INTO student_years (student_id, year_id, class_name) VALUES (?,?,?)").bind(studentId, year.id, cls.name),
    db.prepare("UPDATE users SET class_name=?, school_year=? WHERE id=?").bind(cls.name, year.label, studentId),
    ...syncStudent(db, studentId, cls.id, year.id)
  ];
}
__name(membership, "membership");
async function classes(db, method, id, body, owner) {
  if (method === "GET") return json2((await db.prepare("SELECT id, name, grade FROM owner_classes WHERE owner_id=? ORDER BY grade, name").bind(owner).all()).results);
  const grade = Number(body.grade);
  const letter = text(body.letter, 12).toUpperCase();
  if (!ROMAN2[grade] || !/^[A-Z]( [A-Z]+)?$/.test(letter)) return fail("Alege clasa 9-12 \u0219i litera (ex. A).");
  const name = "a " + ROMAN2[grade] + "-a " + letter;
  if (await db.prepare("SELECT 1 AS x FROM owner_classes WHERE name=? AND id<>? AND owner_id=?").bind(name, id || 0, owner).first()) return fail("Clasa exist\u0103 deja.", 409);
  if (method === "POST" && !id) {
    const r = await db.prepare("INSERT INTO owner_classes (name, grade, owner_id) VALUES (?,?,?)").bind(name, grade, owner).run();
    return json2({ id: r.meta.last_row_id, name });
  }
  if (method === "PUT" && id) {
    const old = await db.prepare("SELECT name FROM owner_classes WHERE id=? AND owner_id=?").bind(id, owner).first();
    if (!old) return fail("Clasa nu exist\u0103.", 404);
    const year = await currentYear2(db, owner);
    await db.batch([
      db.prepare("UPDATE owner_classes SET name=?, grade=? WHERE id=?").bind(name, grade, id),
      db.prepare("UPDATE student_years SET class_name=? WHERE year_id=? AND student_id IN (SELECT student_id FROM owner_class_members WHERE class_id=? AND year_id=?)").bind(name, year.id, id, year.id),
      db.prepare("UPDATE users SET class_name=? WHERE id IN (SELECT student_id FROM owner_class_members WHERE class_id=? AND year_id=?)").bind(name, id, year.id)
    ]);
    return json2({ id, name });
  }
  return fail("Neg\u0103sit.", 404);
}
__name(classes, "classes");
async function teachers(db, method, id, body, owner) {
  if (method === "GET") return json2((await db.prepare("SELECT id, name FROM owner_teachers WHERE owner_id=? ORDER BY name").bind(owner).all()).results);
  const name = text(body.name);
  if (!name) return fail("Numele profesorului este obligatoriu.");
  if (await db.prepare("SELECT 1 AS x FROM owner_teachers WHERE name=? AND id<>? AND owner_id=?").bind(name, id || 0, owner).first()) return fail("Profesorul exist\u0103 deja.", 409);
  if (method === "POST" && !id) {
    const r = await db.prepare("INSERT INTO owner_teachers (name, owner_id) VALUES (?,?)").bind(name, owner).run();
    return json2({ id: r.meta.last_row_id });
  }
  if (method === "PUT" && id) {
    const old = await db.prepare("SELECT name FROM owner_teachers WHERE id=? AND owner_id=?").bind(id, owner).first();
    if (!old) return fail("Profesorul nu exist\u0103.", 404);
    await db.batch([
      db.prepare("UPDATE owner_teachers SET name=? WHERE id=?").bind(name, id),
      db.prepare("UPDATE subjects SET teacher=? WHERE teacher=? AND owner_id=?").bind(name, old.name, owner),
      db.prepare("UPDATE timetable SET teacher=? WHERE teacher=? AND student_id IN (SELECT id FROM users WHERE owner_id=?)").bind(name, old.name, owner)
    ]);
    return json2({ ok: true });
  }
  return fail("Neg\u0103sit.", 404);
}
__name(teachers, "teachers");
async function students(db, method, id, body, owner) {
  const username = text(body.username, 40).toLowerCase();
  const fullName = text(body.full_name);
  const password = typeof body.password === "string" ? body.password : "";
  if (!/^[a-z0-9._-]{3,40}$/.test(username) || !fullName) return fail("Completeaz\u0103 numele \u0219i utilizatorul (minim 3 litere sau cifre).");
  if ((!id || password) && password.length < 8) return fail("Parola trebuie s\u0103 aib\u0103 minim 8 caractere.");
  const cls = await db.prepare("SELECT id, name FROM owner_classes WHERE id=? AND owner_id=?").bind(Number(body.class_id) || 0, owner).first();
  if (!cls) return fail("Alege o clas\u0103 existent\u0103.");
  if (await db.prepare("SELECT 1 AS x FROM users WHERE username=? AND id<>?").bind(username, id || 0).first()) return fail("Numele de utilizator este folosit.", 409);
  const year = await currentYear2(db, owner);
  let sid = id;
  if (method === "POST" && !id) {
    if (await db.prepare("SELECT 1 AS x FROM users WHERE role='student' AND owner_id=?").bind(owner).first()) return fail("Acest cont are deja un elev.", 409);
    const r = await db.prepare("INSERT INTO users (username, password_hash, role, full_name, owner_id) VALUES (?,?,'student',?,?)").bind(username, await hashPassword2(password), fullName, owner).run();
    sid = r.meta.last_row_id;
  } else if (method === "PUT" && id) {
    if (!await db.prepare("SELECT 1 AS x FROM users WHERE id=? AND role='student' AND owner_id=?").bind(id, owner).first()) return fail("Elev inexistent.", 404);
    await db.prepare("UPDATE users SET username=?, full_name=? WHERE id=?").bind(username, fullName, id).run();
    if (password) await db.prepare("UPDATE users SET password_hash=? WHERE id=?").bind(await hashPassword2(password), id).run();
    if (password) await db.prepare("DELETE FROM device_tokens WHERE user_id=?").bind(id).run();
    const cur = await db.prepare("SELECT class_id FROM owner_class_members WHERE student_id=? AND year_id=?").bind(id, year.id).first();
    if (cur && cur.class_id === cls.id) return json2({ id });
  } else return fail("Neg\u0103sit.", 404);
  await db.batch(membership(db, sid, cls, year));
  return json2({ id: sid });
}
__name(students, "students");
async function timetable(db, method, classId, body, owner) {
  if (!await db.prepare("SELECT 1 AS x FROM owner_classes WHERE id=? AND owner_id=?").bind(classId, owner).first()) return fail("Clasa nu exist\u0103.", 404);
  const year = await currentYear2(db, owner);
  if (method === "GET") return json2((await db.prepare("SELECT c.weekday, c.slot, c.start_time, c.end_time, c.subject_id, s.name AS subject, c.teacher_id, t.name AS teacher FROM owner_class_timetable c JOIN subjects s ON s.id=c.subject_id LEFT JOIN owner_teachers t ON t.id=c.teacher_id WHERE c.class_id=? AND c.year_id=? ORDER BY c.weekday, c.slot").bind(classId, year.id).all()).results);
  if (method !== "PUT" || !Array.isArray(body.lessons) || body.lessons.length > 80) return fail("Orar invalid.");
  const subjects = new Set((await db.prepare("SELECT id FROM subjects WHERE owner_id=?").bind(owner).all()).results.map((x) => x.id));
  const known = new Set((await db.prepare("SELECT id FROM owner_teachers WHERE owner_id=?").bind(owner).all()).results.map((x) => x.id));
  const others = (await db.prepare("SELECT c.weekday, c.start_time, c.end_time, c.teacher_id, k.name AS class_name, t.name AS teacher FROM owner_class_timetable c JOIN owner_classes k ON k.id=c.class_id JOIN owner_teachers t ON t.id=c.teacher_id WHERE c.class_id<>? AND c.year_id=?").bind(classId, year.id).all()).results;
  const seen = /* @__PURE__ */ new Set();
  const conflicts = [];
  for (const [i, l] of body.lessons.entries()) {
    const teacher = l?.teacher_id ?? null;
    const key = l?.weekday + "-" + l?.slot;
    if (!Number.isInteger(l?.weekday) || l.weekday < 1 || l.weekday > 7 || !Number.isInteger(l.slot) || l.slot < 1 || l.slot > 12 || seen.has(key) || !subjects.has(l.subject_id) || teacher !== null && !known.has(teacher) || !isTime2(l.start_time) || !isTime2(l.end_time) || l.start_time >= l.end_time) return fail("Ora " + (i + 1) + " din orar este invalid\u0103.");
    seen.add(key);
    for (const o of others) if (o.teacher_id === teacher && o.weekday === l.weekday && l.start_time < o.end_time && o.start_time < l.end_time) conflicts.push({ teacher: o.teacher, class_name: o.class_name, weekday: l.weekday, slot: l.slot });
  }
  if (conflicts.length && body.force !== true) return json2({ error: "Un profesor apare \xEEn dou\u0103 clase la aceea\u0219i or\u0103.", conflicts }, 409);
  const members = (await db.prepare("SELECT student_id FROM owner_class_members WHERE class_id=? AND year_id=?").bind(classId, year.id).all()).results;
  await db.batch([
    db.prepare("DELETE FROM owner_class_timetable WHERE class_id=? AND year_id=?").bind(classId, year.id),
    ...body.lessons.map((l) => db.prepare("INSERT INTO owner_class_timetable (class_id, year_id, weekday, slot, start_time, end_time, subject_id, teacher_id) VALUES (?1,?2,?3,?4,?5,?6,?7,COALESCE(?8, CASE WHEN ?3>5 THEN (SELECT t.id FROM owner_teachers t JOIN subjects s ON s.teacher=t.name WHERE s.id=?7 AND t.owner_id=?9) END))").bind(classId, year.id, l.weekday, l.slot, l.start_time, l.end_time, l.subject_id, l.teacher_id ?? null, owner)),
    ...members.flatMap((m) => syncStudent(db, m.student_id, classId, year.id))
  ]);
  return json2({ ok: true, count: body.lessons.length });
}
__name(timetable, "timetable");
async function schedule(db, method, url, body, owner) {
  const year = await currentYear2(db, owner);
  const classId = Number(method === "GET" ? url.searchParams.get("class_id") : body.class_id) || null;
  const row = await db.prepare("SELECT id, config FROM owner_schedule WHERE owner_id=? AND year_id=? AND class_id IS ?").bind(owner, year.id, classId).first();
  if (method === "GET") return json2({ class_id: classId, config: row ? JSON.parse(row.config) : null });
  if (method !== "PUT" || !body.config || typeof body.config !== "object" || Array.isArray(body.config)) return fail("Program invalid.");
  const config = JSON.stringify(body.config);
  if (config.length > 2e4) return fail("Programul este prea mare.");
  if (classId && !await db.prepare("SELECT 1 AS x FROM owner_classes WHERE id=? AND owner_id=?").bind(classId, owner).first()) return fail("Clasa nu exist\u0103.", 404);
  if (!classId && row) {
    const keep = new Set((body.config.exempt || []).map((x) => x.subject_id));
    for (const x of JSON.parse(row.config).exempt || []) {
      if (!keep.has(x.subject_id)) await db.prepare("UPDATE subjects SET exempt_label=NULL WHERE id=? AND owner_id=? AND exempt_label='Scutit'").bind(x.subject_id, owner).run();
    }
  }
  if (row) await db.prepare("UPDATE owner_schedule SET config=? WHERE id=?").bind(config, row.id).run();
  else await db.prepare("INSERT INTO owner_schedule (owner_id, class_id, year_id, config) VALUES (?,?,?,?)").bind(owner, classId, year.id, config).run();
  return json2({ ok: true });
}
__name(schedule, "schedule");
async function handle2(request, env, ctx, url, match) {
  const me = await index_default.fetch(new Request(new URL("/api/me", url), { headers: request.headers }), env, ctx);
  if (!me.ok) return me;
  const user = await me.clone().json();
  if (user.role !== "admin") return fail("Acces interzis.", 403);
  const owner = user.id;
  const [, area, rawId, sub] = match;
  const id = Number(rawId) || null;
  const body = request.method === "GET" ? {} : await request.json().catch(() => null) || {};
  let res;
  if (area === "classes" && sub && id) res = await timetable(env.DB, request.method, id, body, owner);
  else if (sub) res = fail("Neg\u0103sit.", 404);
  else if (area === "classes") res = await classes(env.DB, request.method, id, body, owner);
  else if (area === "teachers") res = await teachers(env.DB, request.method, id, body, owner);
  else if (area === "students") res = await students(env.DB, request.method, id, body, owner);
  else res = await schedule(env.DB, request.method, url, body, owner);
  const token = me.headers.get("x-new-token");
  if (token) res.headers.set("x-new-token", token);
  return res;
}
__name(handle2, "handle");
var entry_default = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const match = url.pathname.replace(/\/+$/, "").match(ROUTES);
    if (!match || match[1] === "students" && request.method === "GET") return index_default.fetch(request, env, ctx);
    try {
      return await handle2(request, env, ctx, url, match);
    } catch (err) {
      console.error("[admin-v2]", err?.stack || String(err));
      return fail("Eroare intern\u0103.", 500);
    }
  },
  scheduled: index_default.scheduled
};

// src/main.js
var bucharest = /* @__PURE__ */ __name((options) => new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Bucharest", ...options }).format(/* @__PURE__ */ new Date()), "bucharest");
var today = /* @__PURE__ */ __name(() => bucharest(), "today");
var clockNow = /* @__PURE__ */ __name(() => bucharest({ hour: "2-digit", minute: "2-digit", hourCycle: "h23" }), "clockNow");
var addDays = /* @__PURE__ */ __name((iso, n) => new Date(Date.parse(iso + "T00:00:00Z") + n * 864e5).toISOString().slice(0, 10), "addDays");
var isoWeekday = /* @__PURE__ */ __name((iso) => ((/* @__PURE__ */ new Date(iso + "T00:00:00Z")).getUTCDay() + 6) % 7 + 1, "isoWeekday");
var mondayOf = /* @__PURE__ */ __name((iso) => addDays(iso, 1 - isoWeekday(iso)), "mondayOf");
var clock = /* @__PURE__ */ __name((m) => String(Math.floor(m / 60) % 24).padStart(2, "0") + ":" + String(m % 60).padStart(2, "0"), "clock");
var minutes = /* @__PURE__ */ __name((t) => Number(t.slice(0, 2)) * 60 + Number(t.slice(3, 5)), "minutes");
var isTime3 = /* @__PURE__ */ __name((s) => typeof s === "string" && /^([01]\d|2[0-3]):[0-5]\d$/.test(s), "isTime");
var validSlot = /* @__PURE__ */ __name((l) => Number.isInteger(l?.weekday) && l.weekday >= 1 && l.weekday <= 7 && Number.isInteger(l.slot) && l.slot >= 1 && l.slot <= 12 && Number.isInteger(l.subject_id), "validSlot");
var breaksOf = /* @__PURE__ */ __name((structure) => [...(structure.modules || []).map((m) => m.vacation).filter((v) => v && v.length === 2), ...structure.extra_breaks || []], "breaksOf");
var isBreak = /* @__PURE__ */ __name((structure, date) => breaksOf(structure).some(([a, b]) => a <= date && date <= b), "isBreak");
async function periods(db, onlyOwner) {
  const rows = (await db.prepare("SELECT s.owner_id, s.config FROM owner_schedule s JOIN school_years y ON y.id=s.year_id WHERE y.is_current=1 AND s.class_id IS NULL AND (?1 IS NULL OR s.owner_id=?1)").bind(onlyOwner).all()).results;
  return rows.flatMap((r) => (JSON.parse(r.config).exempt || []).map((x) => ({ ...x, owner: r.owner_id })));
}
__name(periods, "periods");
async function syncExemptions(env, onlyOwner = null) {
  const date = today();
  for (const p of await periods(env.DB, onlyOwner)) {
    const active = p.from <= date && date <= p.to ? 1 : 0;
    await env.DB.prepare("UPDATE subjects SET exempt_label=CASE WHEN ?1=1 THEN COALESCE(exempt_label,'Scutit') ELSE NULL END WHERE id=?2 AND owner_id=?3").bind(active, p.subject_id, p.owner).run();
  }
  await env.DB.prepare("INSERT OR IGNORE INTO absence_skips (student_id, subject_id, absence_date, slot) SELECT t.student_id, t.subject_id, ?1, t.slot FROM timetable t JOIN subjects s ON s.id=t.subject_id JOIN school_years y ON y.id=t.year_id WHERE y.is_current=1 AND s.exempt_label IS NOT NULL AND t.weekday=?2").bind(date, isoWeekday(date)).run();
}
__name(syncExemptions, "syncExemptions");
var schoolWeek = /* @__PURE__ */ __name((structure, monday) => [0, 1, 2, 3, 4].some((i) => !isBreak(structure, addDays(monday, i))), "schoolWeek");
function letterAt(structure, ab, monday) {
  let target = monday;
  for (let i = 0; i < 30 && !schoolWeek(structure, target); i++) target = addDays(target, 7);
  const [from, to] = ab.ref <= target ? [ab.ref, target] : [target, ab.ref];
  let count = 0;
  for (let w = addDays(from, 7), i = 0; w <= to && i < 200; w = addDays(w, 7), i++) if (schoolWeek(structure, w)) count++;
  return count % 2 === 0 !== !!ab.flip ? "A" : "B";
}
__name(letterAt, "letterAt");
var letterNow = /* @__PURE__ */ __name((structure, ab) => letterAt(structure, ab, mondayOf(today())), "letterNow");
function lessonTimes(config, weekday, slot) {
  const p = config.days?.[weekday];
  if (!p || slot > p.lessons.length) return null;
  let t = minutes(p.start);
  for (let i = 0; i < slot - 1; i++) t += p.lessons[i] + p.breaks[i];
  return [clock(t), clock(t + p.lessons[slot - 1])];
}
__name(lessonTimes, "lessonTimes");
async function context(db, owner) {
  const year = await db.prepare("SELECT id, structure FROM school_years WHERE owner_id=? ORDER BY is_current DESC, start_date DESC LIMIT 1").bind(owner).first();
  if (!year) return null;
  const row = await db.prepare("SELECT id, config FROM owner_schedule WHERE owner_id=? AND year_id=? AND class_id IS NULL").bind(owner, year.id).first();
  const cls = await db.prepare("SELECT c.id FROM owner_classes c LEFT JOIN owner_class_members m ON m.class_id=c.id AND m.year_id=?2 WHERE c.owner_id=?1 ORDER BY m.student_id IS NULL, c.id LIMIT 1").bind(owner, year.id).first();
  return { db, owner, year, row, cls, config: row ? JSON.parse(row.config) : {}, structure: JSON.parse(year.structure || "{}") };
}
__name(context, "context");
var saveConfig = /* @__PURE__ */ __name((c) => {
  const next = JSON.stringify(c.config);
  const stmt = c.db.prepare("UPDATE owner_schedule SET config=? WHERE id=?").bind(next, c.row.id);
  c.row.config = next;
  return stmt;
}, "saveConfig");
var liveLessons = /* @__PURE__ */ __name(async (c) => (await c.db.prepare("SELECT weekday, slot, subject_id, start_time, end_time FROM owner_class_timetable WHERE class_id=? AND year_id=? ORDER BY weekday, slot").bind(c.cls.id, c.year.id).all()).results.map((l) => [l.weekday, l.slot, l.subject_id, l.start_time, l.end_time]), "liveLessons");
var insertLesson = /* @__PURE__ */ __name((c, weekday, slot, subject, start, end) => c.db.prepare("INSERT INTO owner_class_timetable (class_id, year_id, weekday, slot, start_time, end_time, subject_id, teacher_id) VALUES (?1,?2,?3,?4,?5,?6,?7,(SELECT t.id FROM owner_teachers t JOIN subjects s ON s.teacher=t.name WHERE s.id=?7 AND t.owner_id=?8))").bind(c.cls.id, c.year.id, weekday, slot, start, end, subject, c.owner), "insertLesson");
async function studentSync(c, classId) {
  const members = (await c.db.prepare("SELECT student_id FROM owner_class_members WHERE class_id=? AND year_id=?").bind(classId, c.year.id).all()).results;
  return members.flatMap((m) => [
    c.db.prepare("DELETE FROM timetable WHERE student_id=? AND year_id=?").bind(m.student_id, c.year.id),
    c.db.prepare("INSERT INTO timetable (student_id, weekday, slot, start_time, end_time, subject_id, teacher, year_id) SELECT ?, o.weekday, o.slot, o.start_time, o.end_time, o.subject_id, t.name, o.year_id FROM owner_class_timetable o LEFT JOIN owner_teachers t ON t.id=o.teacher_id WHERE o.class_id=? AND o.year_id=?").bind(m.student_id, classId, c.year.id)
  ]);
}
__name(studentSync, "studentSync");
var ownSubjects = /* @__PURE__ */ __name(async (c) => new Set((await c.db.prepare("SELECT id FROM subjects WHERE owner_id=?").bind(c.owner).all()).results.map((s) => s.id)), "ownSubjects");
async function swap(c) {
  const before = c.row.config;
  const ab = c.config.ab;
  const old = await liveLessons(c);
  const subjects = await ownSubjects(c);
  const next = ab.other.filter((l) => subjects.has(l[2]));
  ab.other = old;
  ab.live = ab.live === "A" ? "B" : "A";
  const after = JSON.stringify(c.config);
  const same = "(SELECT config FROM owner_schedule WHERE id=?)=?";
  await c.db.batch([
    c.db.prepare("DELETE FROM owner_class_timetable WHERE class_id=? AND year_id=? AND " + same).bind(c.cls.id, c.year.id, c.row.id, before),
    ...next.map(([weekday, slot, subject, start, end]) => {
      const times = lessonTimes(c.config, weekday, slot) || [start, end];
      return c.db.prepare("INSERT INTO owner_class_timetable (class_id, year_id, weekday, slot, start_time, end_time, subject_id, teacher_id) SELECT ?1,?2,?3,?4,?5,?6,?7,(SELECT t.id FROM owner_teachers t JOIN subjects s ON s.teacher=t.name WHERE s.id=?7 AND t.owner_id=?8) WHERE (SELECT config FROM owner_schedule WHERE id=?9)=?10").bind(c.cls.id, c.year.id, weekday, slot, times[0], times[1], subject, c.owner, c.row.id, before);
    }),
    c.db.prepare("UPDATE owner_schedule SET config=? WHERE id=? AND config=?").bind(after, c.row.id, before),
    ...await studentSync(c, c.cls.id)
  ]);
  const fresh = await c.db.prepare("SELECT config FROM owner_schedule WHERE id=?").bind(c.row.id).first();
  c.row.config = fresh.config;
  c.config = JSON.parse(fresh.config);
}
__name(swap, "swap");
async function syncWeek(c) {
  if (c?.config.ab && c.cls && letterNow(c.structure, c.config.ab) !== c.config.ab.live) await swap(c);
}
__name(syncWeek, "syncWeek");
async function owners(db) {
  return (await db.prepare("SELECT s.owner_id FROM owner_schedule s JOIN school_years y ON y.id=s.year_id WHERE y.is_current=1 AND s.class_id IS NULL").all()).results.map((o) => o.owner_id);
}
__name(owners, "owners");
async function weekendAbsences(env, onlyOwner = null) {
  const date = today();
  const weekday = isoWeekday(date);
  if (weekday < 6 || isHoliday(date)) return 0;
  const limit = minutes(clockNow()) - parseInt(env.ABSENCE_DELAY_MIN || "10", 10);
  let added = 0;
  for (const owner of onlyOwner ? [onlyOwner] : await owners(env.DB)) {
    const c = await context(env.DB, owner);
    const free = weekday === 6 ? c?.config.saturday_free : c?.config.sunday_free;
    if (!c || free !== false || isBreak(c.structure, date)) continue;
    const lessons = (await env.DB.prepare("SELECT p.student_id, p.excused, o.slot, o.start_time, o.subject_id, s.name AS subject, t.name AS teacher, u.full_name FROM absence_plans p JOIN users u ON u.id=p.student_id JOIN owner_class_members m ON m.student_id=u.id AND m.year_id=?1 JOIN owner_class_timetable o ON o.class_id=m.class_id AND o.year_id=m.year_id AND o.weekday=?2 AND o.slot BETWEEN p.from_slot AND p.to_slot JOIN subjects s ON s.id=o.subject_id LEFT JOIN owner_teachers t ON t.id=o.teacher_id WHERE p.active=1 AND p.start_date<=?3 AND p.end_date>=?3 AND u.owner_id=?4 AND s.exempt_label IS NULL AND NOT EXISTS (SELECT 1 FROM absence_skips k WHERE k.student_id=p.student_id AND k.subject_id=o.subject_id AND k.absence_date=?3 AND k.slot=o.slot)").bind(c.year.id, weekday, date, owner).all()).results;
    for (const l of lessons) {
      if (minutes(l.start_time) > limit) continue;
      const r = await env.DB.prepare("INSERT OR IGNORE INTO absences (student_id, subject_id, absence_date, slot, excused, entered_by, year_id) VALUES (?,?,?,?,?,?,?)").bind(l.student_id, l.subject_id, date, l.slot, l.excused, l.teacher || "", c.year.id).run();
      if (!r.meta.changes) continue;
      added++;
      const message = l.full_name.trim().split(/\s+/).pop() + " - " + l.subject + " - Absen\u021Ba: " + date.slice(8, 10) + "." + date.slice(5, 7) + (l.teacher ? " introdus\u0103 de prof. " + l.teacher : "");
      await env.DB.prepare("INSERT INTO notifications (student_id, message, year_id, ref) VALUES (?,?,?,?)").bind(l.student_id, message, c.year.id, "a" + r.meta.last_row_id).run();
      await sendPush(env, l.student_id, "Catalog \u0218colar", message).catch((err) => console.error("[push weekend]", err?.stack || String(err)));
    }
  }
  return added;
}
__name(weekendAbsences, "weekendAbsences");
async function weeks(env, owner, method, body) {
  const c = await context(env.DB, owner);
  if (!c?.row || !c.cls) return Response.json({ error: "Salveaz\u0103 \xEEnt\xE2i clasa \u0219i programul." }, { status: 400 });
  await syncWeek(c);
  if (method === "PUT") {
    const ab2 = c.config.ab;
    if (body.action === "enable" && !ab2) {
      let ref = mondayOf(today());
      for (let i = 0; i < 30 && !schoolWeek(c.structure, ref); i++) ref = addDays(ref, 7);
      c.config.ab = { ref, flip: false, live: "A", other: await liveLessons(c) };
      await saveConfig(c).run();
    } else if (body.action === "disable" && ab2) {
      if (ab2.live === "B") await swap(c);
      delete c.config.ab;
      await saveConfig(c).run();
    } else if (body.action === "flip" && ab2) {
      ab2.flip = !ab2.flip;
      await saveConfig(c).run();
      await syncWeek(c);
    } else if (body.action === "save" && ab2 && body.week !== ab2.live && Array.isArray(body.lessons) && body.lessons.length <= 80) {
      if (!body.lessons.every(validSlot)) return Response.json({ error: "Orar invalid." }, { status: 400 });
      ab2.other = body.lessons.map((l) => [l.weekday, l.slot, l.subject_id, l.start_time, l.end_time]);
      await saveConfig(c).run();
    } else {
      return Response.json({ error: "S\u0103pt\u0103m\xE2na s-a schimbat \xEEntre timp. \xCEncearc\u0103 din nou." }, { status: 409 });
    }
  }
  const ab = c.config.ab;
  if (!ab) return Response.json({ on: false });
  const letters = {};
  for (let i = -20; i <= 40; i++) {
    const monday = addDays(mondayOf(today()), i * 7);
    letters[monday] = letterAt(c.structure, ab, monday);
  }
  return Response.json({ on: true, live: ab.live, letters, other: ab.other.map(([weekday, slot, subject_id, start_time, end_time]) => ({ weekday, slot, subject_id, start_time, end_time })) });
}
__name(weeks, "weeks");
var main_default = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "");
    const classId = request.method === "PUT" ? Number(path.match(/^\/api\/admin\/classes\/(\d+)\/timetable$/)?.[1]) || 0 : 0;
    const special = classId || path === "/api/admin/weeks" || request.method === "POST" && (path === "/api/admin/absences" || path === "/api/admin/run-cron");
    if (!special) return entry_default.fetch(request, env, ctx);
    const body = request.method === "GET" ? {} : await request.clone().json().catch(() => null) || {};
    if (classId) return entry_default.fetch(request, env, ctx);
    try {
      const me = await entry_default.fetch(new Request(new URL("/api/me", url), { headers: request.headers }), env, ctx);
      if (!me.ok) return me;
      const user = await me.clone().json();
      if (user.role !== "admin") return Response.json({ error: "Acces interzis." }, { status: 403 });
      const token = me.headers.get("x-new-token");
      const renewed = /* @__PURE__ */ __name((res) => {
        if (!token) return res;
        const copy = new Response(res.body, res);
        copy.headers.set("x-new-token", token);
        return copy;
      }, "renewed");
      if (path === "/api/admin/weeks") return renewed(await weeks(env, user.id, request.method, body));
      if (path === "/api/admin/run-cron") {
        await syncWeek(await context(env.DB, user.id));
        await syncExemptions(env, user.id);
        if (isoWeekday(today()) > 5) return renewed(Response.json({ added: await weekendAbsences(env, user.id) }));
      } else {
        const date = body.date || today();
        const subject = await env.DB.prepare("SELECT exempt_label FROM subjects WHERE id=? AND owner_id=?").bind(Number(body.subject_id) || 0, user.id).first();
        const own = (await periods(env.DB, user.id)).filter((p) => p.subject_id === Number(body.subject_id));
        const exempt = own.length ? own.some((p) => p.from <= date && date <= p.to) : !!subject?.exempt_label;
        if (subject && exempt) return Response.json({ error: "E\u0219ti scutit la aceast\u0103 materie \xEEn ziua aleas\u0103, deci nu se pun absen\u021Be." }, { status: 409 });
      }
    } catch (err) {
      console.error("[main]", path, err?.stack || String(err));
      if (path === "/api/admin/weeks" || classId) return Response.json({ error: "Eroare intern\u0103." }, { status: 500 });
    }
    return entry_default.fetch(request, env, ctx);
  },
  async scheduled(event, env, ctx) {
    const log = /* @__PURE__ */ __name((where) => (err) => console.error("[" + where + "]", err?.stack || String(err)), "log");
    await (async () => {
      for (const owner of await owners(env.DB)) await syncWeek(await context(env.DB, owner));
    })().catch(log("saptamani cron"));
    await syncExemptions(env).catch(log("scutiri cron"));
    await weekendAbsences(env).catch(log("weekend cron"));
    return entry_default.scheduled(event, env, ctx);
  }
};

// src/top.js
async function deleteAccount(db, owner) {
  const students3 = "(SELECT id FROM users WHERE id=?1 OR owner_id=?1)";
  const subjects = "(SELECT id FROM subjects WHERE owner_id=?1)";
  const sql = [
    ...["timetable", "grades", "absences", "absence_plans", "notifications", "absence_skips", "student_years", "class_members", "owner_class_members"].map((t) => `DELETE FROM ${t} WHERE student_id IN ${students3}`),
    `DELETE FROM device_tokens WHERE user_id IN ${students3}`,
    `DELETE FROM calendar_events WHERE owner_id=?1 OR student_id IN ${students3}`,
    `DELETE FROM class_timetable WHERE subject_id IN ${subjects}`,
    "DELETE FROM owner_class_timetable WHERE class_id IN (SELECT id FROM owner_classes WHERE owner_id=?1)",
    "DELETE FROM year_exemptions WHERE year_id IN (SELECT id FROM school_years WHERE owner_id=?1)",
    ...["owner_schedule", "owner_classes", "owner_teachers", "subjects", "school_years"].map((t) => `DELETE FROM ${t} WHERE owner_id=?1`),
    "DELETE FROM users WHERE id=?1 OR owner_id=?1"
  ];
  await db.batch(sql.map((s) => db.prepare(s).bind(owner)));
}
__name(deleteAccount, "deleteAccount");
var top_default = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname.replace(/\/+$/, "") !== "/api/admin/account") return main_default.fetch(request, env, ctx);
    try {
      const me = await main_default.fetch(new Request(new URL("/api/me", url), { headers: request.headers }), env, ctx);
      if (!me.ok) return me;
      const user = await me.json();
      if (user.role !== "admin") return Response.json({ error: "Acces interzis." }, { status: 403 });
      const account = await env.DB.prepare("SELECT username, full_name FROM users WHERE id=? AND role='admin'").bind(user.id).first();
      if (!account) return Response.json({ error: "Contul nu exist\u0103." }, { status: 404 });
      if (request.method === "GET") return Response.json(account);
      if (request.method !== "DELETE") return Response.json({ error: "Metod\u0103 nepermis\u0103." }, { status: 405 });
      if ((url.searchParams.get("username") || "").trim().toLowerCase() !== account.username.toLowerCase()) {
        return Response.json({ error: "Numele scris nu este numele contului." }, { status: 400 });
      }
      await deleteAccount(env.DB, user.id);
      return Response.json({ ok: true });
    } catch (err) {
      console.error("[stergere cont]", err?.stack || String(err));
      return Response.json({ error: "Contul nu a putut fi \u0219ters. Nu s-a \u0219ters nimic." }, { status: 500 });
    }
  },
  scheduled: /* @__PURE__ */ __name((event, env, ctx) => main_default.scheduled(event, env, ctx), "scheduled")
};

// src/super.js
var fail2 = /* @__PURE__ */ __name((error, status = 400) => Response.json({ error }, { status }), "fail");
async function hashPassword3(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 1e5 }, key, 256);
  const b643 = /* @__PURE__ */ __name((b) => btoa(String.fromCharCode(...new Uint8Array(b))), "b64");
  return "pbkdf2$100000$" + b643(salt) + "$" + b643(bits);
}
__name(hashPassword3, "hashPassword");
function claimedUid(request) {
  try {
    const body = (request.headers.get("authorization") || "").replace(/^Bearer /, "").split(".")[0];
    return Number(JSON.parse(atob(body.replace(/-/g, "+").replace(/_/g, "/"))).uid) || 0;
  } catch {
    return 0;
  }
}
__name(claimedUid, "claimedUid");
var userById = /* @__PURE__ */ __name((db, id) => db.prepare("SELECT id, role, is_super, blocked, blocked_reason, deleted_at FROM users WHERE id=?").bind(id).first(), "userById");
var blockedMessage = /* @__PURE__ */ __name((u) => (u.blocked === "full" ? "Contul este blocat." : "Contul poate doar s\u0103 vad\u0103, nu \u0219i s\u0103 modifice.") + (u.blocked_reason ? " Motiv: " + u.blocked_reason : ""), "blockedMessage");
async function superRoutes(request, env, ctx, url, path) {
  const me = await top_default.fetch(new Request(new URL("/api/me", url), { headers: request.headers }), env, ctx);
  if (!me.ok) return me;
  const caller = await userById(env.DB, (await me.clone().json()).id);
  if (!caller || caller.role !== "admin" || caller.is_super !== 1) return fail2("Acces interzis.", 403);
  const body = request.method === "PUT" ? await request.json().catch(() => null) || {} : {};
  let res = fail2("Neg\u0103sit.", 404);
  let m;
  if (path === "/api/super/accounts" && request.method === "GET") {
    const rows = (await env.DB.prepare("SELECT a.id, a.username, a.full_name, a.created_at, a.blocked, a.blocked_reason, s.id AS student_id, s.username AS student_username, s.full_name AS student_name, s.class_name FROM users a LEFT JOIN users s ON s.owner_id=a.id AND s.role='student' WHERE a.role='admin' AND a.is_super=0 ORDER BY a.full_name").all()).results;
    res = Response.json(rows);
  } else if ((m = path.match(/^\/api\/super\/accounts\/(\d+)\/block$/)) && request.method === "PUT") {
    const mode = body.mode === "none" ? null : body.mode;
    if (mode !== null && mode !== "readonly" && mode !== "full") return fail2("Mod invalid.");
    const target = await userById(env.DB, Number(m[1]));
    if (!target || target.role !== "admin" || target.is_super === 1) return fail2("Cont inexistent.", 404);
    const reason = mode && typeof body.reason === "string" ? body.reason.trim().slice(0, 200) || null : null;
    const [from, to] = mode ? [1, 2] : [2, 1];
    await env.DB.batch([
      env.DB.prepare("UPDATE users SET blocked=?, blocked_reason=? WHERE id=?").bind(mode, reason, target.id),
      env.DB.prepare("UPDATE absence_plans SET active=? WHERE active=? AND student_id IN (SELECT id FROM users WHERE owner_id=?)").bind(to, from, target.id)
    ]);
    res = Response.json({ ok: true });
  } else if ((m = path.match(/^\/api\/super\/users\/(\d+)\/password$/)) && request.method === "PUT") {
    if (typeof body.new_password !== "string" || body.new_password.length < 8) return fail2("Parola trebuie s\u0103 aib\u0103 minim 8 caractere.");
    const target = await userById(env.DB, Number(m[1]));
    if (!target || target.is_super === 1) return fail2("Cont inexistent.", 404);
    await env.DB.batch([
      env.DB.prepare("UPDATE users SET password_hash=? WHERE id=?").bind(await hashPassword3(body.new_password), target.id),
      env.DB.prepare("DELETE FROM device_tokens WHERE user_id=?").bind(target.id)
    ]);
    res = Response.json({ ok: true });
  }
  const token = me.headers.get("x-new-token");
  if (token) res.headers.set("x-new-token", token);
  return res;
}
__name(superRoutes, "superRoutes");
var super_default = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "");
    try {
      if (path === "/api/login" && request.method === "POST") {
        const res = await top_default.fetch(request, env, ctx);
        if (!res.ok) return res;
        const user = await userById(env.DB, (await res.clone().json()).id);
        return user?.blocked === "full" ? fail2(blockedMessage(user), 403) : res;
      }
      if (path.startsWith("/api/super/")) return await superRoutes(request, env, ctx, url, path);
      const uid = claimedUid(request);
      if (uid) {
        const user = await userById(env.DB, uid);
        const writes = request.method !== "GET" && path !== "/api/devices";
        const identity = request.method === "GET" && path === "/api/me" && !user?.deleted_at;
        if (!identity && (user?.blocked === "full" || user?.blocked === "readonly" && writes)) return fail2(blockedMessage(user), 403);
        if (user?.is_super === 1 && request.method === "DELETE" && path === "/api/admin/account") return fail2("Contul de super admin nu se poate \u0219terge.", 403);
      }
    } catch (err) {
      console.error("[super]", path, err?.stack || String(err));
      return fail2("Eroare intern\u0103.", 500);
    }
    return top_default.fetch(request, env, ctx);
  },
  scheduled: /* @__PURE__ */ __name((event, env, ctx) => top_default.scheduled(event, env, ctx), "scheduled")
};

// src/history.js
var fail3 = /* @__PURE__ */ __name((error, status = 400) => Response.json({ error }, { status }), "fail");
var enc3 = new TextEncoder();
var b64u3 = /* @__PURE__ */ __name((buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), "b64u");
async function tokenFor(user, secret) {
  const pv = b64u3(await crypto.subtle.digest("SHA-256", enc3.encode(user.password_hash))).slice(0, 16);
  const body = b64u3(enc3.encode(JSON.stringify({ uid: user.id, role: user.role, exp: Math.floor(Date.now() / 1e3) + 60, pv })));
  const key = await crypto.subtle.importKey("raw", enc3.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return body + "." + b64u3(await crypto.subtle.sign("HMAC", key, enc3.encode(body)));
}
__name(tokenFor, "tokenFor");
var uidOf = /* @__PURE__ */ __name((request) => {
  try {
    const body = (request.headers.get("authorization") || "").replace(/^Bearer /, "").split(".")[0];
    return Number(JSON.parse(atob(body.replace(/-/g, "+").replace(/_/g, "/"))).uid) || 0;
  } catch {
    return 0;
  }
}, "uidOf");
async function superId(request, env, ctx) {
  const res = await super_default.fetch(new Request(new URL("/api/super/accounts", request.url), { headers: request.headers }), env, ctx);
  return { id: res.ok ? uidOf(request) : 0, res };
}
__name(superId, "superId");
var TABLE = { grade: "grades", absence: "absences" };
var rowOf = /* @__PURE__ */ __name((db, kind, id) => db.prepare("SELECT * FROM " + TABLE[kind] + " WHERE id=?").bind(id).first(), "rowOf");
async function logged(target, request, env, ctx, path, actorId) {
  const m = path.match(/^\/api\/admin\/(grades|absences)(?:\/(\d+))?$/);
  if (!m || !["POST", "PATCH", "DELETE"].includes(request.method)) return target.fetch(request, env, ctx);
  const kind = m[1] === "grades" ? "grade" : "absence";
  let before = null, studentId = 0, lastId = 0;
  try {
    if (m[2]) before = await rowOf(env.DB, kind, m[2]);
    else {
      studentId = Number((await request.clone().json()).student_id) || 0;
      lastId = (await env.DB.prepare("SELECT COALESCE(max(id),0) AS n FROM " + TABLE[kind] + " WHERE student_id=?").bind(studentId).first()).n;
    }
  } catch (err) {
    console.error("[istoric inainte]", err?.stack || String(err));
  }
  const res = await target.fetch(request, env, ctx);
  if (!res.ok) return res;
  try {
    const action = request.method === "POST" ? "add" : request.method === "PATCH" ? "edit" : "delete";
    const row = action === "add" ? await env.DB.prepare("SELECT * FROM " + TABLE[kind] + " WHERE student_id=? AND id>? ORDER BY id DESC").bind(studentId, lastId).first() : before;
    if (row) {
      const owner = await env.DB.prepare("SELECT owner_id FROM users WHERE id=?").bind(row.student_id).first();
      await env.DB.prepare("INSERT INTO audit_log (actor_id, owner_id, action, kind, item_id, data) VALUES (?,?,?,?,?,?)").bind(actorId || uidOf(request), owner?.owner_id || 0, action, kind, row.id, JSON.stringify(row)).run();
    }
  } catch (err) {
    console.error("[istoric]", err?.stack || String(err));
  }
  return res;
}
__name(logged, "logged");
async function undo(env, id) {
  const e = await env.DB.prepare("SELECT * FROM audit_log WHERE id=?").bind(id).first();
  if (!e) return fail3("Modificare inexistent\u0103.", 404);
  if (e.undone_at) return fail3("Modificarea a fost deja anulat\u0103.", 409);
  const row = JSON.parse(e.data);
  const db = env.DB, table = TABLE[e.kind];
  const ops = [];
  const slotKey = [row.student_id, row.subject_id, row.absence_date, row.slot];
  if (e.action !== "delete" && !await rowOf(db, e.kind, e.item_id)) return fail3("Elementul nu mai exist\u0103.", 409);
  if (e.action === "add") {
    if (e.kind === "absence" && row.slot !== null) ops.push(db.prepare("INSERT OR IGNORE INTO absence_skips (student_id, subject_id, absence_date, slot) VALUES (?,?,?,?)").bind(...slotKey));
    ops.push(db.prepare("DELETE FROM " + table + " WHERE id=?").bind(e.item_id));
    ops.push(db.prepare("DELETE FROM notifications WHERE ref=?").bind(e.kind[0] + e.item_id));
  } else if (e.action === "edit") {
    ops.push(db.prepare("UPDATE absences SET excused=? WHERE id=?").bind(row.excused, e.item_id));
  } else {
    const cols = Object.keys(row);
    ops.push(db.prepare("INSERT INTO " + table + " (" + cols.join(",") + ") VALUES (" + cols.map(() => "?").join(",") + ")").bind(...cols.map((c) => row[c])));
    if (e.kind === "absence" && row.slot !== null) ops.push(db.prepare("DELETE FROM absence_skips WHERE student_id=? AND subject_id=? AND absence_date=? AND slot=?").bind(...slotKey));
  }
  ops.push(db.prepare("UPDATE audit_log SET undone_at=datetime('now') WHERE id=?").bind(e.id));
  try {
    await db.batch(ops);
  } catch (err) {
    console.error("[anulare]", err?.stack || String(err));
    return fail3("Nu se poate anula: exist\u0103 deja sau materia ori elevul au fost \u0219terse.", 409);
  }
  return Response.json({ ok: true });
}
__name(undo, "undo");
var history_default = {
  async fetch(request, env, ctx) {
    const path = new URL(request.url).pathname.replace(/\/+$/, "");
    try {
      let m;
      if (path === "/api/super/history" || (m = path.match(/^\/api\/super\/history\/(\d+)\/undo$/))) {
        const me = await superId(request, env, ctx);
        if (!me.id) return me.res;
        if (m && request.method === "POST") return await undo(env, Number(m[1]));
        if (path === "/api/super/history" && request.method === "GET") {
          const owner = Number(new URL(request.url).searchParams.get("owner_id")) || 0;
          return Response.json((await env.DB.prepare("SELECT h.*, a.full_name AS actor, s.name AS subject FROM audit_log h LEFT JOIN users a ON a.id=h.actor_id LEFT JOIN subjects s ON s.id=json_extract(h.data,'$.subject_id') WHERE (?1=0 OR h.owner_id=?1) ORDER BY h.id DESC LIMIT 200").bind(owner).all()).results);
        }
        return fail3("Neg\u0103sit.", 404);
      }
      const actAs = Number(request.headers.get("x-act-as")) || 0;
      if (actAs) {
        const me = await superId(request, env, ctx);
        if (!me.id) return me.res;
        if (path === "/api/admin/password" || path === "/api/admin/account") return fail3("Folose\u0219te func\u021Biile de super admin.", 403);
        const user = await env.DB.prepare("SELECT id, role, password_hash, is_super FROM users WHERE id=?").bind(actAs).first();
        if (!user || user.role !== "admin" || user.is_super === 1) return fail3("Cont inexistent.", 404);
        const headers = new Headers(request.headers);
        headers.delete("x-act-as");
        headers.set("authorization", "Bearer " + await tokenFor(user, env.TOKEN_SECRET));
        const res = await logged(top_default, new Request(request, { headers }), env, ctx, path, me.id);
        const out = new Response(res.body, res);
        out.headers.delete("x-new-token");
        const renewed = me.res.headers.get("x-new-token");
        if (renewed) out.headers.set("x-new-token", renewed);
        return out;
      }
      return await logged(super_default, request, env, ctx, path, 0);
    } catch (err) {
      console.error("[history]", path, err?.stack || String(err));
      return fail3("Eroare intern\u0103.", 500);
    }
  },
  scheduled: /* @__PURE__ */ __name((event, env, ctx) => super_default.scheduled(event, env, ctx), "scheduled")
};

// src/trash.js
var fail4 = /* @__PURE__ */ __name((error, status = 400) => Response.json({ error }, { status }), "fail");
var enc4 = new TextEncoder();
var b64u4 = /* @__PURE__ */ __name((buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), "b64u");
var DAYS = 30;
var STUDENT_TABLES = ["timetable", "grades", "absences", "absence_plans", "notifications", "absence_skips", "student_years", "class_members", "owner_class_members", "calendar_events"];
var userById2 = /* @__PURE__ */ __name((db, id) => db.prepare("SELECT * FROM users WHERE id=?").bind(id).first(), "userById");
var plans = /* @__PURE__ */ __name((db, owner, from, to) => db.prepare("UPDATE absence_plans SET active=? WHERE active=? AND student_id IN (SELECT id FROM users WHERE owner_id=?)").bind(to, from, owner), "plans");
var mark = /* @__PURE__ */ __name((db, u, kind) => db.prepare("UPDATE users SET deleted_at=datetime('now'), deleted_kind=?, deleted_meta=?, blocked='full', blocked_reason='Cont \u0219ters.' WHERE id=?").bind(kind, JSON.stringify([u.blocked, u.blocked_reason]), u.id), "mark");
var unmark = /* @__PURE__ */ __name((db, u) => {
  const [blocked, reason] = JSON.parse(u.deleted_meta || "[null,null]");
  return db.prepare("UPDATE users SET deleted_at=NULL, deleted_kind=NULL, deleted_meta=NULL, blocked=?, blocked_reason=? WHERE id=?").bind(blocked, reason, u.id);
}, "unmark");
async function remove(env, admin, body) {
  const db = env.DB;
  if (String(body.confirm || "").trim().toLowerCase() !== admin.username.toLowerCase()) return fail4("Numele scris nu este numele contului.");
  if (admin.deleted_at) return fail4("Contul de admin este deja \xEEn co\u0219. Restaureaz\u0103-l \xEEnt\xE2i.", 409);
  const student = await db.prepare("SELECT * FROM users WHERE role='student' AND owner_id=?").bind(admin.id).first();
  if (body.target === "student") {
    if (!student) return fail4("Contul nu are elev.", 404);
    await db.batch([plans(db, admin.id, 1, 2), mark(db, student, "student"), db.prepare("UPDATE users SET owner_id=? WHERE id=?").bind(-admin.id, student.id)]);
  } else if (body.target === "admin") {
    await db.batch([plans(db, admin.id, 1, 2), mark(db, admin, "admin")]);
  } else if (body.target === "all") {
    await db.batch([plans(db, admin.id, 1, 2), mark(db, admin, "all"), ...student ? [mark(db, student, "part")] : []]);
  } else return fail4("Alege: elev, admin sau am\xE2ndoi.");
  return Response.json({ ok: true });
}
__name(remove, "remove");
async function restore(env, id) {
  const db = env.DB, u = await userById2(db, id);
  if (!u?.deleted_at || !["student", "admin", "all"].includes(u.deleted_kind)) return fail4("Nu se mai poate restaura.", 404);
  if (u.deleted_kind === "student") {
    const owner = -u.owner_id, admin = await userById2(db, owner);
    if (!admin) return fail4("Adminul acestui elev nu mai exist\u0103.", 409);
    if (await db.prepare("SELECT 1 AS x FROM users WHERE role='student' AND owner_id=?").bind(owner).first()) return fail4("Adminul are deja alt elev.", 409);
    await db.batch([unmark(db, u), db.prepare("UPDATE users SET owner_id=? WHERE id=?").bind(owner, u.id), ...admin.blocked ? [] : [plans(db, owner, 2, 1)]]);
  } else {
    const part = await db.prepare("SELECT * FROM users WHERE owner_id=? AND deleted_kind='part'").bind(u.id).first();
    const wasBlocked = JSON.parse(u.deleted_meta || "[null]")[0];
    await db.batch([unmark(db, u), ...part ? [unmark(db, part)] : [], ...wasBlocked ? [] : [plans(db, u.id, 2, 1)]]);
  }
  return Response.json({ ok: true });
}
__name(restore, "restore");
async function purgeStudent(db, id) {
  await db.batch([
    ...STUDENT_TABLES.map((t) => db.prepare("DELETE FROM " + t + " WHERE student_id=?").bind(id)),
    db.prepare("DELETE FROM device_tokens WHERE user_id=?").bind(id),
    db.prepare("DELETE FROM users WHERE id=? AND role='student'").bind(id)
  ]);
}
__name(purgeStudent, "purgeStudent");
async function purgeDetached(db, owner) {
  const rows = (await db.prepare("SELECT id FROM users WHERE role='student' AND owner_id=?").bind(-owner).all()).results;
  for (const r of rows) await purgeStudent(db, r.id);
}
__name(purgeDetached, "purgeDetached");
async function purgeAccount(env, ctx, admin) {
  await purgeDetached(env.DB, admin.id);
  const pv = b64u4(await crypto.subtle.digest("SHA-256", enc4.encode(admin.password_hash))).slice(0, 16);
  const body = b64u4(enc4.encode(JSON.stringify({ uid: admin.id, role: "admin", exp: Math.floor(Date.now() / 1e3) + 60, pv })));
  const key = await crypto.subtle.importKey("raw", enc4.encode(env.TOKEN_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const token = body + "." + b64u4(await crypto.subtle.sign("HMAC", key, enc4.encode(body)));
  const res = await top_default.fetch(new Request("https://intern/api/admin/account?username=" + encodeURIComponent(admin.username), { method: "DELETE", headers: { authorization: "Bearer " + token } }), env, ctx);
  if (!res.ok) throw new Error("stergere cont " + admin.id + ": " + res.status);
  await env.DB.prepare("DELETE FROM audit_log WHERE owner_id=?").bind(admin.id).run();
}
__name(purgeAccount, "purgeAccount");
async function purgeExpired(env, ctx) {
  const u = await env.DB.prepare("SELECT * FROM users WHERE deleted_kind IN ('student','admin','all') AND deleted_at <= datetime('now', ?) LIMIT 1").bind("-" + DAYS + " days").first();
  if (!u) return;
  if (u.deleted_kind === "student") await purgeStudent(env.DB, u.id);
  else if (u.deleted_kind === "all") await purgeAccount(env, ctx, u);
  else await env.DB.prepare("UPDATE users SET username='sters_'||id, password_hash='sters', deleted_kind='admin_done' WHERE id=?").bind(u.id).run();
}
__name(purgeExpired, "purgeExpired");
async function superOnly(request, env, ctx) {
  const res = await history_default.fetch(new Request(new URL("/api/super/accounts", request.url), { headers: request.headers }), env, ctx);
  return res.ok ? null : res;
}
__name(superOnly, "superOnly");
var trash_default = {
  async fetch(request, env, ctx) {
    const path = new URL(request.url).pathname.replace(/\/+$/, "");
    try {
      const del = path.match(/^\/api\/super\/accounts\/(\d+)\/(delete|block)$/);
      const back = path.match(/^\/api\/super\/trash\/(\d+)\/restore$/);
      if (del || back || path === "/api/super/trash") {
        const denied = await superOnly(request, env, ctx);
        if (denied) return denied;
        if (back && request.method === "POST") return await restore(env, Number(back[1]));
        if (path === "/api/super/trash" && request.method === "GET") {
          return Response.json((await env.DB.prepare("SELECT id, username, full_name, deleted_kind, deleted_at, datetime(deleted_at, ?) AS purge_at FROM users WHERE deleted_kind IN ('student','admin','all') ORDER BY deleted_at DESC").bind("+" + DAYS + " days").all()).results);
        }
        if (del) {
          const admin = await userById2(env.DB, Number(del[1]));
          if (!admin || admin.role !== "admin" || admin.is_super === 1) return fail4("Cont inexistent.", 404);
          if (del[2] === "block" && admin.deleted_at) return fail4("Contul este \xEEn co\u0219.", 409);
          if (del[2] === "delete" && request.method === "POST") return await remove(env, admin, await request.json().catch(() => null) || {});
          if (del[2] === "block") return history_default.fetch(request, env, ctx);
        }
        return fail4("Neg\u0103sit.", 404);
      }
      if (path === "/api/admin/account" && request.method === "DELETE") {
        const me = await history_default.fetch(new Request(new URL("/api/me", request.url), { headers: request.headers }), env, ctx);
        if (!me.ok) return me;
        const user = await me.json();
        const typed = (new URL(request.url).searchParams.get("username") || "").trim().toLowerCase();
        const acc = await env.DB.prepare("SELECT blocked FROM users WHERE id=?").bind(user.id).first();
        if (acc?.blocked) return fail4("Contul este blocat.", 403);
        if (user.role === "admin" && typed === String(user.username).toLowerCase()) await purgeDetached(env.DB, user.id);
      }
    } catch (err) {
      console.error("[cos]", path, err?.stack || String(err));
      return fail4("Eroare intern\u0103.", 500);
    }
    return history_default.fetch(request, env, ctx);
  },
  async scheduled(event, env, ctx) {
    await purgeExpired(env, ctx).catch((err) => console.error("[cos cron]", err?.stack || String(err)));
    return history_default.scheduled(event, env, ctx);
  }
};

// src/chat.js
var fail5 = /* @__PURE__ */ __name((error, status = 400) => Response.json({ error }, { status }), "fail");
var superRow = /* @__PURE__ */ __name((db) => db.prepare("SELECT id FROM users WHERE is_super=1 AND role='admin'").first(), "superRow");
var push = /* @__PURE__ */ __name((env, id, title, body) => sendPush(env, id, title, body).catch((err) => console.error("[chat push]", err?.stack || String(err))), "push");
async function chat(request, env, ctx, url, path) {
  const me = await trash_default.fetch(new Request(new URL("/api/me", url), { headers: request.headers }), env, ctx);
  if (!me.ok) return me;
  const db = env.DB;
  const user = await db.prepare("SELECT id, role, is_super, full_name FROM users WHERE id=?").bind((await me.clone().json()).id).first();
  if (!user || user.role !== "admin") return fail5("Acces interzis.", 403);
  const isSuper = user.is_super === 1;
  const body = request.method === "POST" ? await request.json().catch(() => null) || {} : {};
  let res = fail5("Neg\u0103sit.", 404);
  if (path === "/api/chat/device" && request.method === "POST") {
    const token2 = String(body.token || "");
    if (token2.length < 20 || token2.length > 4096) return fail5("Token invalid.");
    await db.prepare("INSERT OR REPLACE INTO device_tokens (token, user_id) VALUES (?,?)").bind(token2, user.id).run();
    res = Response.json({ ok: true });
  } else if (path === "/api/chat/unread" && request.method === "GET") {
    const rows = (await db.prepare("SELECT m.owner_id, u.full_name, count(*) AS n, max(m.id) AS last_id FROM messages m JOIN users u ON u.id=m.owner_id WHERE m.seen=0 AND m.from_super=? AND (?=1 OR m.owner_id=?) GROUP BY m.owner_id").bind(isSuper ? 0 : 1, isSuper ? 1 : 0, user.id).all()).results;
    for (const r of rows) r.text = (await db.prepare("SELECT body FROM messages WHERE id=?").bind(r.last_id).first())?.body;
    res = Response.json(rows);
  } else if (path === "/api/chat" && request.method === "GET") {
    const owner = isSuper ? Number(url.searchParams.get("owner_id")) || 0 : user.id;
    const rows = (await db.prepare("SELECT id, from_super, body, at FROM messages WHERE owner_id=? ORDER BY id DESC LIMIT 100").bind(owner).all()).results;
    await db.prepare("UPDATE messages SET seen=1 WHERE owner_id=? AND from_super=? AND seen=0").bind(owner, isSuper ? 0 : 1).run();
    res = Response.json(rows);
  } else if (path === "/api/chat" && request.method === "POST") {
    const text2 = String(body.body || "").trim();
    if (!text2 || text2.length > 1e3) return fail5("Scrie un mesaj de cel mult 1000 de caractere.");
    let targets = [user.id];
    if (isSuper) {
      const sql = "SELECT id FROM users WHERE role='admin' AND is_super=0 AND deleted_at IS NULL";
      targets = body.all === true ? (await db.prepare(sql).all()).results.map((r) => r.id) : (await db.prepare(sql + " AND id=?").bind(Number(body.owner_id) || 0).all()).results.map((r) => r.id);
      if (!targets.length) return fail5("Cont inexistent.", 404);
    }
    await db.batch(targets.map((id) => db.prepare("INSERT INTO messages (owner_id, from_super, body) VALUES (?,?,?)").bind(id, isSuper ? 1 : 0, text2)));
    const boss = isSuper ? null : await superRow(db);
    const sends = isSuper ? targets.map((id) => push(env, id, "Mesaj de la Super Admin", text2.slice(0, 200))) : boss ? [push(env, boss.id, "Mesaj de la " + user.full_name, text2.slice(0, 200))] : [];
    ctx.waitUntil(Promise.all(sends));
    res = Response.json({ ok: true });
  }
  const token = me.headers.get("x-new-token");
  if (token) res.headers.set("x-new-token", token);
  return res;
}
__name(chat, "chat");
async function notifyChanges(env) {
  const db = env.DB;
  const rows = (await db.prepare("SELECT h.actor_id, u.full_name, count(*) AS n, max(h.id) AS top FROM audit_log h JOIN users u ON u.id=h.actor_id WHERE h.notified=0 AND u.is_super=0 GROUP BY h.actor_id").all()).results;
  if (!rows.length) return;
  const boss = await superRow(db);
  if (!boss) return;
  await db.prepare("UPDATE audit_log SET notified=1 WHERE notified=0 AND id<=?").bind(Math.max(...rows.map((r) => r.top))).run();
  for (const r of rows) await push(env, boss.id, "Modific\u0103ri \xEEn catalog", r.full_name + (r.n === 1 ? " a f\u0103cut o modificare." : " a f\u0103cut " + r.n + " modific\u0103ri."));
}
__name(notifyChanges, "notifyChanges");
var chat_default = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "");
    if (path === "/api/chat" || path.startsWith("/api/chat/")) {
      try {
        return await chat(request, env, ctx, url, path);
      } catch (err) {
        console.error("[chat]", path, err?.stack || String(err));
        return fail5("Eroare intern\u0103.", 500);
      }
    }
    return trash_default.fetch(request, env, ctx);
  },
  async scheduled(event, env, ctx) {
    await notifyChanges(env).catch((err) => console.error("[chat cron]", err?.stack || String(err)));
    return trash_default.scheduled(event, env, ctx);
  }
};

// src/fixes.js
var fail6 = /* @__PURE__ */ __name((error, status) => Response.json({ error }, { status }), "fail");
var today2 = /* @__PURE__ */ __name(() => new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Bucharest" }).format(/* @__PURE__ */ new Date()), "today");
var WINDOW = 15 * 60;
var MAX_FAILS = 5;
var TEMPLATE = {
  label: "2026 - 2027",
  start: "2026-09-07",
  end: "2027-06-18",
  until: "2027-09-05",
  structure: {
    modules: [
      ["2026-09-07", "2026-10-23", "2026-10-24", "2026-11-01"],
      ["2026-11-02", "2026-12-22", "2026-12-23", "2027-01-10"],
      ["2027-01-11", "2027-02-19", "2027-02-20", "2027-02-28"],
      ["2027-03-01", "2027-04-23", "2027-04-24", "2027-05-04"],
      ["2027-05-05", "2027-06-18", "2027-06-19", "2027-09-05"]
    ].map(([a, b, c, d], i) => ({ name: "Modulul " + (i + 1), courses: [a, b], vacation: [c, d] })),
    extra_breaks: [["2026-11-30", "2026-12-01"]]
  }
};
function claimedUid2(request) {
  try {
    const body = (request.headers.get("authorization") || "").replace(/^Bearer /, "").split(".")[0];
    return Number(JSON.parse(atob(body.replace(/-/g, "+").replace(/_/g, "/"))).uid) || 0;
  } catch {
    return 0;
  }
}
__name(claimedUid2, "claimedUid");
var bodyOf = /* @__PURE__ */ __name(async (request) => await request.clone().json().catch(() => null) || {}, "bodyOf");
async function login(request, env, ctx) {
  const name = String((await bodyOf(request)).username || "").trim().toLowerCase().slice(0, 64);
  const key = "ui:" + name + "|" + (request.headers.get("cf-connecting-ip") || "necunoscut");
  const now = Math.floor(Date.now() / 1e3);
  const lock = await env.DB.prepare("SELECT locked_until AS lu FROM login_attempts WHERE key=?1 AND locked_until>?2").bind(key, now).first();
  if (lock) return fail6("Prea multe \xEEncerc\u0103ri gre\u0219ite. \xCEncearc\u0103 din nou peste " + Math.ceil((lock.lu - now) / 60) + " min.", 429);
  await env.DB.prepare("DELETE FROM login_attempts WHERE key=?").bind("u:" + name).run();
  const res = await chat_default.fetch(request, env, ctx);
  if (res.status === 401) {
    await env.DB.prepare(
      "INSERT INTO login_attempts (key, fails, first_fail, locked_until) VALUES (?1, 1, ?2, 0) ON CONFLICT(key) DO UPDATE SET locked_until = CASE WHEN (CASE WHEN ?2 - first_fail > ?3 THEN 1 ELSE fails + 1 END) >= ?4 THEN ?2 + ?3 ELSE 0 END, fails = CASE WHEN ?2 - first_fail > ?3 THEN 1 ELSE fails + 1 END, first_fail = CASE WHEN ?2 - first_fail > ?3 THEN ?2 ELSE first_fail END"
    ).bind(key, now, WINDOW, MAX_FAILS).run();
  } else if (res.ok) {
    await env.DB.prepare("DELETE FROM login_attempts WHERE key=?").bind(key).run();
  }
  return res;
}
__name(login, "login");
async function register2(request, env, ctx) {
  const res = await chat_default.fetch(request, env, ctx);
  if (!res.ok || today2() > TEMPLATE.until) return res;
  const { id } = await res.clone().json();
  const values = [TEMPLATE.label, TEMPLATE.start, TEMPLATE.end, JSON.stringify(TEMPLATE.structure), id];
  const changed = await env.DB.prepare("UPDATE school_years SET label=?, start_date=?, end_date=?, structure=? WHERE owner_id=?").bind(...values).run();
  if (!changed.meta.changes) await env.DB.prepare("INSERT INTO school_years (label, start_date, end_date, structure, owner_id, is_current, closed) VALUES (?,?,?,?,?,1,0)").bind(...values).run();
  return res;
}
__name(register2, "register");
async function years(request, env, ctx) {
  const res = await chat_default.fetch(request, env, ctx);
  if (!res.ok) return res;
  const list = await res.clone().json();
  for (const y of list) for (const m of y.structure?.modules || []) if (m.vacation && m.vacation.length !== 2) delete m.vacation;
  return new Response(JSON.stringify(list), res);
}
__name(years, "years");
async function dayOff(env, body) {
  const date = String(body.date || today2());
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return false;
  const year = await env.DB.prepare("SELECT y.structure FROM school_years y JOIN users u ON u.owner_id=y.owner_id WHERE u.id=?1 AND y.start_date<=?2 ORDER BY y.start_date DESC LIMIT 1").bind(Number(body.student_id) || 0, date).first();
  if (!year) return false;
  const s = JSON.parse(year.structure || "{}");
  const ranges = [...(s.modules || []).map((m) => m.vacation), ...s.extra_breaks || []];
  return isHoliday(date) || ranges.some((r) => r && r.length === 2 && r[0] <= date && date <= r[1]);
}
__name(dayOff, "dayOff");
var fixes_default = {
  async fetch(request, env, ctx) {
    const path = new URL(request.url).pathname.replace(/\/+$/, "");
    const { method } = request;
    try {
      if (path === "/api/login" && method === "POST") return await login(request, env, ctx);
      if (path === "/api/register" && method === "POST") return await register2(request, env, ctx);
      if (path === "/api/years" && method === "GET") return await years(request, env, ctx);
      if (path === "/api/admin/absences" && method === "POST") {
        const body = await bodyOf(request);
        if (await dayOff(env, body)) return fail6("Zi liber\u0103 sau vacan\u021B\u0103: nu se pun absen\u021Be.", 409);
      }
      if (path === "/api/admin/account" && method === "DELETE") {
        const u = await env.DB.prepare("SELECT blocked FROM users WHERE id=?").bind(claimedUid2(request)).first();
        if (u?.blocked) return fail6("Contul este blocat.", 403);
      }
    } catch (err) {
      console.error("[fixes]", path, err?.stack || String(err));
      return fail6("Eroare intern\u0103.", 500);
    }
    return chat_default.fetch(request, env, ctx);
  },
  scheduled: /* @__PURE__ */ __name((event, env, ctx) => chat_default.scheduled(event, env, ctx), "scheduled")
};

// src/extra.js
var today3 = /* @__PURE__ */ __name(() => new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Bucharest" }).format(/* @__PURE__ */ new Date()), "today");
var addDays2 = /* @__PURE__ */ __name((iso, n) => new Date(Date.parse(iso + "T00:00:00Z") + n * 864e5).toISOString().slice(0, 10), "addDays");
var isoWeekday2 = /* @__PURE__ */ __name((iso) => ((/* @__PURE__ */ new Date(iso + "T00:00:00Z")).getUTCDay() + 6) % 7 + 1, "isoWeekday");
var mondayOf2 = /* @__PURE__ */ __name((iso) => addDays2(iso, 1 - isoWeekday2(iso)), "mondayOf");
var bodyOf2 = /* @__PURE__ */ __name(async (request) => await request.clone().json().catch(() => null) || {}, "bodyOf");
function letterAt2(structure, ab, monday) {
  const breaks = [...(structure.modules || []).map((m) => m.vacation), ...structure.extra_breaks || []].filter((r) => r && r.length === 2);
  const school = /* @__PURE__ */ __name((mon) => [0, 1, 2, 3, 4].some((i) => {
    const d = addDays2(mon, i);
    return !breaks.some(([a, b]) => a <= d && d <= b);
  }), "school");
  let target = monday;
  for (let i = 0; i < 30 && !school(target); i++) target = addDays2(target, 7);
  const [from, to] = ab.ref <= target ? [ab.ref, target] : [target, ab.ref];
  let count = 0;
  for (let w = addDays2(from, 7), i = 0; w <= to && i < 200; w = addDays2(w, 7), i++) if (school(w)) count++;
  return count % 2 === 0 !== !!ab.flip ? "A" : "B";
}
__name(letterAt2, "letterAt");
async function manualAbsence(request, env, ctx, body) {
  const db = env.DB;
  const student = Number(body.student_id) || 0, subject = Number(body.subject_id) || 0;
  const last = (await db.prepare("SELECT COALESCE(max(id),0) AS n FROM absences WHERE student_id=?").bind(student).first()).n;
  const res = await fixes_default.fetch(request, env, ctx);
  if (!res.ok) return res;
  try {
    const row = await db.prepare("SELECT id, absence_date, year_id FROM absences WHERE student_id=? AND subject_id=? AND id>?").bind(student, subject, last).first();
    if (!row) return res;
    const date = row.absence_date, weekday = isoWeekday2(date);
    const year = await db.prepare("SELECT y.structure, s.config FROM school_years y LEFT JOIN owner_schedule s ON s.year_id=y.id AND s.class_id IS NULL WHERE y.id=?").bind(row.year_id).first();
    const ab = JSON.parse(year?.config || "{}").ab;
    if (!ab && weekday !== 7) return res;
    let slots;
    if (ab && letterAt2(JSON.parse(year.structure || "{}"), ab, mondayOf2(date)) !== ab.live) {
      slots = ab.other.filter((l) => l[0] === weekday && l[2] === subject).map((l) => l[1]);
    } else {
      slots = (await db.prepare("SELECT slot FROM timetable WHERE student_id=? AND year_id=? AND weekday=? AND subject_id=?").bind(student, row.year_id, weekday, subject).all()).results.map((l) => l.slot);
    }
    const used = (await db.prepare("SELECT slot FROM absences WHERE student_id=? AND absence_date=? AND id<>?").bind(student, date, row.id).all()).results.map((a) => a.slot);
    const slot = slots.sort((a, b) => a - b).find((s) => !used.includes(s)) ?? null;
    await db.batch([
      db.prepare("UPDATE absences SET slot=? WHERE id=?").bind(slot, row.id),
      db.prepare("UPDATE audit_log SET data=json_set(data,'$.slot',?) WHERE kind='absence' AND item_id=?").bind(slot, row.id)
    ]);
  } catch (err) {
    console.error("[absenta manuala]", err?.stack || String(err));
  }
  return res;
}
__name(manualAbsence, "manualAbsence");
async function subjectTeacher(request, env, ctx, id) {
  const db = env.DB;
  const read = /* @__PURE__ */ __name(() => db.prepare("SELECT teacher, owner_id FROM subjects WHERE id=?").bind(id).first(), "read");
  const before = await read();
  const res = await fixes_default.fetch(request, env, ctx);
  const after = res.ok ? await read() : null;
  if (!after || after.teacher === before?.teacher) return res;
  const { teacher, owner_id: owner } = after;
  if (teacher) await db.prepare("INSERT OR IGNORE INTO owner_teachers (owner_id, name) VALUES (?,?)").bind(owner, teacher).run();
  const current = "(SELECT id FROM school_years WHERE owner_id=?3 AND is_current=1)";
  await db.batch([
    db.prepare("UPDATE owner_class_timetable SET teacher_id=(SELECT id FROM owner_teachers WHERE owner_id=?3 AND name=?1) WHERE subject_id=?2 AND year_id IN " + current).bind(teacher, id, owner),
    db.prepare("UPDATE timetable SET teacher=?1 WHERE subject_id=?2 AND year_id IN " + current).bind(teacher, id, owner)
  ]);
  return res;
}
__name(subjectTeacher, "subjectTeacher");
async function students2(request, env, ctx) {
  const res = await fixes_default.fetch(request, env, ctx);
  if (!res.ok) return res;
  const { id } = await res.clone().json();
  await env.DB.prepare(
    "INSERT INTO timetable (student_id, weekday, slot, start_time, end_time, subject_id, teacher, year_id) SELECT m.student_id, c.weekday, c.slot, c.start_time, c.end_time, c.subject_id, t.name, c.year_id FROM owner_class_members m JOIN owner_class_timetable c ON c.class_id=m.class_id AND c.year_id=m.year_id LEFT JOIN owner_teachers t ON t.id=c.teacher_id WHERE m.student_id=?1 AND c.weekday>5 AND NOT EXISTS (SELECT 1 FROM timetable x WHERE x.student_id=m.student_id AND x.year_id=c.year_id AND x.weekday=c.weekday AND x.slot=c.slot)"
  ).bind(id).run();
  return res;
}
__name(students2, "students");
var skipTaken = /* @__PURE__ */ __name((db) => db.prepare(
  "INSERT OR IGNORE INTO absence_skips (student_id, subject_id, absence_date, slot) SELECT a.student_id, t.subject_id, a.absence_date, a.slot FROM absences a JOIN timetable t ON t.student_id=a.student_id AND t.year_id=a.year_id AND t.slot=a.slot WHERE a.absence_date=?1 AND t.weekday=?2 AND t.subject_id<>a.subject_id"
).bind(today3(), isoWeekday2(today3())).run(), "skipTaken");
var clean = /* @__PURE__ */ __name((db) => db.batch(["messages", "audit_log"].map((t) => db.prepare("DELETE FROM " + t + " WHERE owner_id>0 AND owner_id NOT IN (SELECT id FROM users)"))), "clean");
var extra_default = {
  async fetch(request, env, ctx) {
    const path = new URL(request.url).pathname.replace(/\/+$/, "");
    const { method } = request;
    let m;
    if (path === "/api/admin/absences" && method === "POST") {
      const body = await bodyOf2(request);
      if (body.slot == null) return manualAbsence(request, env, ctx, body);
    }
    if ((m = path.match(/^\/api\/admin\/subjects\/(\d+)$/)) && method === "PUT") return subjectTeacher(request, env, ctx, Number(m[1]));
    if (/^\/api\/admin\/students(\/\d+)?$/.test(path) && (method === "POST" || method === "PUT")) return students2(request, env, ctx);
    if (path === "/api/admin/run-cron" && method === "POST") await skipTaken(env.DB).catch((err) => console.error("[ore ocupate]", String(err)));
    const res = await fixes_default.fetch(request, env, ctx);
    if (res.ok && path === "/api/admin/account" && method === "DELETE") await clean(env.DB).catch((err) => console.error("[curatenie]", String(err)));
    if (res.ok && path === "/api/super/accounts" && method === "GET") {
      const gone = new Set((await env.DB.prepare("SELECT id FROM users WHERE deleted_kind='admin_done'").all()).results.map((u) => u.id));
      return new Response(JSON.stringify((await res.clone().json()).filter((a) => !gone.has(a.id))), res);
    }
    return res;
  },
  async scheduled(event, env, ctx) {
    const log = /* @__PURE__ */ __name((err) => console.error("[extra cron]", err?.stack || String(err)), "log");
    await skipTaken(env.DB).catch(log);
    await clean(env.DB).catch(log);
    return fixes_default.scheduled(event, env, ctx);
  }
};

// src/teach.js
var fail7 = /* @__PURE__ */ __name((error, status) => Response.json({ error }, { status }), "fail");
var teach_default = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const m = url.pathname.replace(/\/+$/, "").match(/^\/api\/admin\/teachers\/(\d+)$/);
    if (!m || request.method !== "DELETE") return extra_default.fetch(request, env, ctx);
    try {
      const me = await extra_default.fetch(new Request(new URL("/api/me", url), { headers: request.headers }), env, ctx);
      if (!me.ok) return me;
      const user = await me.json();
      const db = env.DB;
      const account = await db.prepare("SELECT blocked FROM users WHERE id=?").bind(user.id).first();
      if (user.role !== "admin" || account?.blocked) return fail7("Acces interzis.", 403);
      const teacher = await db.prepare("SELECT id, name FROM owner_teachers WHERE id=? AND owner_id=?").bind(Number(m[1]), user.id).first();
      if (!teacher) return fail7("Profesorul nu exist\u0103.", 404);
      await db.batch([
        db.prepare("UPDATE owner_class_timetable SET teacher_id=NULL WHERE teacher_id=?").bind(teacher.id),
        db.prepare("UPDATE timetable SET teacher=NULL WHERE teacher=?1 AND student_id IN (SELECT id FROM users WHERE owner_id=?2)").bind(teacher.name, user.id),
        db.prepare("UPDATE subjects SET teacher=NULL WHERE teacher=? AND owner_id=?").bind(teacher.name, user.id),
        db.prepare("DELETE FROM owner_teachers WHERE id=?").bind(teacher.id)
      ]);
      const res = Response.json({ ok: true });
      const token = me.headers.get("x-new-token");
      if (token) res.headers.set("x-new-token", token);
      return res;
    } catch (err) {
      console.error("[profesor]", err?.stack || String(err));
      return fail7("Eroare intern\u0103.", 500);
    }
  },
  scheduled: /* @__PURE__ */ __name((event, env, ctx) => extra_default.scheduled(event, env, ctx), "scheduled")
};
export {
  teach_default as default
};
