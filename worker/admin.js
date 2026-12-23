/**
 * Admin-Panel: Passwort pruefen und die Liste auf GitHub aendern.
 *
 * Geheime Variablen bei Cloudflare (nie im Code, setzt setup-admin.ps1):
 *   ADMIN_PASSWORD  das Passwort fuer das Panel (mindestens 10 Zeichen)
 *   GITHUB_TOKEN    darf trusted.json und reasons.json aendern
 *
 * Gruende stehen in einer eigenen Datei (reasons.json): Die Mod schreibt trusted.json bei jedem /trust
 * komplett neu und wuerde ein zusaetzliches Feld dort loeschen.
 *   { "name kleingeschrieben": { "status": "untrusted", "reason": "..." } }
 * Ein Grund gilt nur, solange der Status noch derselbe ist.
 *
 * Nach dem Login bekommt der Browser nur einen Ausweis mit Ablaufzeit, nie das Passwort oder den Token.
 */
const API = "https://api.github.com/repos/fabio4303/trustmod-list/contents/";
const LIST = "trusted.json", REASONS = "reasons.json";
const MAX_REASON = 200;
const JAVA_NAME = /^[A-Za-z0-9_]{1,16}$/;
const BEDROCK_NAME = /^[.*!+~-][\p{L}\p{N}_]{1,15}$/u;
const BY_NAME = /^[A-Za-z0-9_.\-]{1,32}$/;
const MIN_PASSWORD = 10;
const HOURS = 3600 * 1000;

const enc = new TextEncoder();
const secret = (v) => String(v || "").trim();
const hex = (buf) => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");

async function sign(env, text) {
  const raw = enc.encode(secret(env.GITHUB_TOKEN) + "\n" + secret(env.ADMIN_PASSWORD));
  const key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(text)));
}
/** Vergleich, der immer gleich lange dauert. */
function equal(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function makeSession(env, keep) {
  const until = Date.now() + (keep ? 30 * 24 : 12) * HOURS;
  return until + "." + await sign(env, "session:" + until);
}
async function validSession(env, session) {
  const [until, mac] = String(session || "").split(".");
  if (!/^\d+$/.test(until) || !mac || Number(until) < Date.now()) return false;
  return equal(mac, await sign(env, "session:" + until));
}

class GitHubError extends Error { constructor(status) { super("GitHub " + status); this.status = status; } }

async function github(env, file, init = {}) {
  const res = await fetch(API + file, {
    ...init,
    headers: {
      "Authorization": "Bearer " + secret(env.GITHUB_TOKEN),
      "Accept": "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "trustmod-admin",
      "Content-Type": "application/json",
    },
  });
  if (!res.ok) throw new GitHubError(res.status);
  return res.json();
}
async function read(env, file) {
  const o = await github(env, file);
  const bytes = Uint8Array.from(atob(o.content.replace(/\s/g, "")), c => c.charCodeAt(0));
  const data = JSON.parse(new TextDecoder().decode(bytes));
  // nie eine kaputte Datei ueberschreiben
  if (!data || typeof data !== "object" || Array.isArray(data) !== (file === LIST)) throw new Error(file + " is broken");
  return { data, sha: o.sha };
}
const readList = async (env) => (await read(env, LIST)).data;
const readReasons = async (env) => (await read(env, REASONS)).data;
const keyOf = (name) => String(name).toLowerCase();
const clean = (text) => String(text || "").replace(/[\p{Cc}\p{Cf}\s]+/gu, " ").trim();
/** Liste fuer das Panel: jeder Spieler mit seinem Grund. */
function merge(list, reasons) {
  return list.map(p => {
    const r = Object.hasOwn(reasons, keyOf(p.name)) ? reasons[keyOf(p.name)] : null;
    return r && r.status === p.status ? { ...p, reason: r.reason } : p;
  });
}
async function players(env) {
  const [list, reasons] = await Promise.all([readList(env), readReasons(env)]);
  return merge(list, reasons);
}
/** Immer zuerst die neuste Datei holen, dann aendern: so geht nichts verloren, was im Spiel gesetzt wurde. */
async function change(env, file, message, edit) {
  for (let attempt = 1; ; attempt++) {
    const { data, sha } = await read(env, file);
    const before = JSON.stringify(data);
    const next = edit(data);
    if (JSON.stringify(next) === before) return next; // nichts zu speichern
    let bin = "";
    enc.encode(JSON.stringify(next, null, 2) + "\n").forEach(b => { bin += String.fromCharCode(b); });
    try {
      await github(env, file, { method: "PUT", body: JSON.stringify({ message, content: btoa(bin), sha }) });
      return next;
    } catch (e) {
      if (!(e.status === 409 && attempt < 3)) throw e;
    }
  }
}

const changeList = (env, message, edit) => change(env, LIST, message,
  l => edit(l).sort((a, b) => keyOf(a.name) < keyOf(b.name) ? -1 : 1));
/** Grund setzen (value) oder loeschen (null). */
const changeReason = (env, message, name, edit) => change(env, REASONS, message, all => {
  const map = new Map(Object.entries(all)), value = edit(map.get(keyOf(name)));
  if (value) map.set(keyOf(name), value); else map.delete(keyOf(name));
  return Object.fromEntries([...map].sort(([a], [b]) => a < b ? -1 : 1));
});
/** Die Liste ist schon gespeichert: Klappt der Grund nicht, soll das Panel genau das sagen. */
async function withReason(env, list, save) {
  try { return { players: merge(list, await save()) }; }
  catch { return { players: merge(list, await readReasons(env).catch(() => ({}))), warning: "The player was saved, but the reason was not. Try again with the Reason button." }; }
}

export async function handleAdmin(path, data, request, env, json) {
  if (secret(env.ADMIN_PASSWORD).length < MIN_PASSWORD || !secret(env.GITHUB_TOKEN)) {
    return json({ error: "The admin panel is not set up yet." }, 503);
  }
  try {
    if (path === "/admin/login") {
      const ip = request.headers.get("CF-Connecting-IP") || "unknown";
      const { success } = await env.LOGIN_LIMIT.limit({ key: ip });
      if (!success) return json({ error: "Too many attempts. Wait a minute and try again." }, 429);
      const given = await sign(env, "password:" + secret(data.password));
      if (!equal(given, await sign(env, "password:" + secret(env.ADMIN_PASSWORD)))) {
        return json({ error: "Wrong password." }, 401);
      }
      return json({ session: await makeSession(env, data.keep === true), players: await players(env) });
    }

    if (!await validSession(env, data.session)) return json({ error: "Please sign in again." }, 401);
    if (path === "/admin/list") return json({ players: await players(env) });

    const name = String(data.name || "").trim();
    const same = (p) => String(p.name).toLowerCase() === name.toLowerCase();
    if (!JAVA_NAME.test(name) && !BEDROCK_NAME.test(name)) return json({ error: "This player name does not work." }, 400);

    const reason = clean(data.reason);
    if ([...reason].length > MAX_REASON) return json({ error: `The reason can have at most ${MAX_REASON} characters.` }, 400);

    if (path === "/admin/reason") {
      const list = await readList(env), p = list.find(same);
      if (!p) return json({ error: "This player is not on the list anymore." }, 404);
      const reasons = await changeReason(env, `reason ${p.name}`, p.name, () => reason ? { status: p.status, reason } : null);
      return json({ players: merge(list, reasons) });
    }
    if (path === "/admin/set") {
      const { status } = data, by = String(data.by || "").trim();
      if (status !== "trusted" && status !== "untrusted") return json({ error: "Invalid status." }, 400);
      if (!BY_NAME.test(by)) return json({ error: "“By” can only have letters, numbers, dots, - and _." }, 400);
      const list = await changeList(env, `${status} ${name} by ${by}`, l => [...l.filter(p => !same(p)), { name, status, by }]);
      // Ohne neuen Grund bleibt der alte, ausser der Status hat gewechselt
      return json(await withReason(env, list, () => changeReason(env, `reason ${name}`, name,
        old => reason ? { status, reason } : old && old.status === status ? old : null)));
    }
    if (path === "/admin/remove") {
      const list = await changeList(env, `remove ${name}`, l => l.filter(p => !same(p)));
      return json(await withReason(env, list, () => changeReason(env, `remove reason ${name}`, name, () => null)));
    }
    return json({ error: "Not found." }, 404);
  } catch (e) {
    const text = e.status === 401 ? "The GitHub token has expired. Run the setup again with a new token."
      : e.status === 403 || e.status === 404 ? "GitHub does not allow this change right now."
      : e.status === 409 || e.status === 422 ? "Someone else changed the list at the same moment. Try again."
      : "GitHub could not be reached. Try again later.";
    return json({ error: text }, 502);
  }
}
