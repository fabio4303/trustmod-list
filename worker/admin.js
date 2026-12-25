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
 * Zwei Arten von Login:
 *   owner   das Passwort oben. Darf alles.
 *   helper  eigenes Passwort pro Helfer, der Chef erstellt es im Panel. Darf Spieler nur mit Grund hinzufuegen
 *           und nur eigene Eintraege aendern, nichts entfernen, hoechstens HELPER_LIMIT Aenderungen pro Tag.
 *           Nichts davon kommt direkt auf die Liste: es wird eine Anfrage, die der Chef annimmt oder ablehnt.
 * Anfragen stehen in KV unter "admin:req:<helfer>:<spieler>", eine pro Helfer und Spieler. Nie auf GitHub: das ist oeffentlich.
 * Helfer (nur der Hash vom Passwort) und geschuetzte Spieler stehen in Cloudflare KV unter "admin:config".
 *
 * Nach dem Login bekommt der Browser nur einen Ausweis mit Ablaufzeit, nie das Passwort oder den Token.
 */
const API = "https://api.github.com/repos/fabio4303/trustmod-list/";
const LIST = "trusted.json", REASONS = "reasons.json";
const MAX_REASON = 200;
const OWNER = "Fabio4303";
const CONFIG = "admin:config", HELPER_LIMIT = 30, MAX_HELPERS = 20;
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
/** Ausweis: "Ablaufzeit.Unterschrift" (Chef) oder "Ablaufzeit.Helfer.Unterschrift". */
async function makeSession(env, keep, who = "") {
  const text = Date.now() + (keep ? 30 * 24 : 12) * HOURS + (who ? "." + who : "");
  return text + "." + await sign(env, "session:" + text);
}
const badge = (h) => h.id + "-" + h.hash.slice(0, 16); // neues Passwort -> alter Ausweis gilt nicht mehr
/** Wer ist das? { role: "owner" | "helper", name, id } oder null. */
async function whoIs(env, session, config) {
  const parts = String(session || "").split("."), mac = parts.pop(), [until, who] = parts;
  if (parts.length < 1 || parts.length > 2 || !/^\d+$/.test(until) || Number(until) < Date.now()) return null;
  if (!equal(mac, await sign(env, "session:" + parts.join(".")))) return null;
  if (parts.length === 1) return { role: "owner", name: OWNER };
  const h = config.helpers.find(x => badge(x) === who);
  return h && !config.paused ? { role: "helper", name: h.name, id: h.id } : null;
}

async function readConfig(env) {
  return { paused: false, helpers: [], locked: [], ...await env.APPLY_KV.get(CONFIG, "json") };
}
const saveConfig = (env, config) => env.APPLY_KV.put(CONFIG, JSON.stringify(config));
/** 20 zufaellige Zeichen ohne verwechselbare (0/o, 1/l): nicht zu erraten, darum reicht ein einfacher Hash. */
function newPassword() {
  const abc = "abcdefghijkmnpqrstuvwxyz23456789";
  const c = [...crypto.getRandomValues(new Uint8Array(20))].map(b => abc[b % 32]).join("");
  return c.match(/.{5}/g).join("-");
}
const hash = async (text) => hex(await crypto.subtle.digest("SHA-256", enc.encode(text)));

/** Nicht erlaubt oder nicht moeglich: der Text geht so ans Panel. */
class Denied extends Error { constructor(status, text) { super(text); this.status = status; } }

class GitHubError extends Error { constructor(status) { super("GitHub " + status); this.status = status; } }

async function github(env, path, init = {}) {
  const res = await fetch(API + path, {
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
async function read(env, file, ref = "") {
  const o = await github(env, "contents/" + file + (ref && "?ref=" + ref));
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
      await github(env, "contents/" + file, { method: "PUT", body: JSON.stringify({ message, content: btoa(bin), sha }) });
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

const REQ = "admin:req:";
/** Offene Anfragen, aelteste zuerst. Helfer sehen nur die eigenen. */
async function readRequests(env, me) {
  const { keys } = await env.APPLY_KV.list({ prefix: REQ + (me.role === "owner" ? "" : me.id + ":"), limit: 200 });
  const all = await Promise.all(keys.map(async k => ({ ...await env.APPLY_KV.get(k.name, "json"), key: k.name.slice(REQ.length) })));
  return all.filter(r => r.name).sort((a, b) => a.at - b.at); // ohne name: gerade geloescht
}
/** Annehmen, ablehnen (Chef) oder zuruecknehmen (Helfer, nur eigene). */
async function answerRequest(path, data, env, me) {
  const key = String(data.key || ""), owner = me.role === "owner";
  if (!/^[0-9a-f]{12}:.{1,40}$/u.test(key) || (!owner && !key.startsWith(me.id + ":"))) throw new Denied(404, "This request does not exist.");
  const r = await env.APPLY_KV.get(REQ + key, "json");
  const rest = async () => (await readRequests(env, me)).filter(x => x.key !== key);
  if (!r) return { requests: await rest(), warning: "This request is already gone." };
  let out = {};
  if (path === "/admin/request/approve") {
    // Der Chef nimmt genau das an, was er gesehen hat
    if (r.at !== data.at) throw new Denied(409, `${r.by} has just changed this request. Load again and check it.`);
    const { name, status, reason, by } = r, same = (p) => keyOf(p.name) === keyOf(name);
    let known = false; // stand schon genau so da: nur der Grund ist neu
    const list = await changeList(env, `${status} ${name} by ${by}`, l => {
      const p = l.find(same); known = !!p && p.status === status && p.by === by;
      return [...l.filter(x => !same(x)), { name, status, by }];
    });
    out = await withReason(env, list, () => changeReason(env, known ? `edit reason ${name} by ${by}` : `reason ${name}`, name, () => ({ status, reason })));
    if (out.warning) return { ...out, warning: "The player was saved, but the reason was not. Approve it once more." };
  }
  await env.APPLY_KV.delete(REQ + key);
  return { ...out, requests: await rest() };
}

/** Was das Panel zum Anzeigen braucht. Das Team sieht nur der Chef. */
function view(me, config) {
  const all = { role: me.role, name: me.name, locked: config.locked };
  return me.role !== "owner" ? all
    : { ...all, paused: config.paused, helpers: config.helpers.map(({ id, name, created }) => ({ id, name, created })) };
}

const CHANGE = /^(trusted|untrusted|remove|undo|edit reason) (\S+)(?: by (\S+))?$/;
/** Letzte Aenderungen aus der Git-Geschichte: so sind auch die aus dem Spiel dabei. */
async function activity(env) {
  const get = (file) => github(env, "commits?per_page=40&path=" + file);
  const all = (await Promise.all([get(LIST), get(REASONS)])).flat();
  return all.map(c => ({ sha: c.sha, at: c.commit.committer.date, m: CHANGE.exec(c.commit.message.split("\n")[0]) }))
    .filter(c => c.m).map(({ sha, at, m }) => ({ sha, at, action: m[1], name: m[2], by: m[3] || "" }))
    .sort((a, b) => a.at < b.at ? 1 : -1).slice(0, 40);
}
/** Eine Aenderung zuruecknehmen: der Spieler bekommt den Stand von davor, alle anderen bleiben, wie sie sind. */
async function undo(env, sha) {
  if (!/^[0-9a-f]{40}$/.test(sha)) throw new Denied(400, "This change does not exist.");
  const commit = await github(env, "commits/" + sha), parent = commit.parents?.[0]?.sha;
  const m = CHANGE.exec(commit.commit.message.split("\n")[0]);
  if (!m || m[1] === "edit reason" || !parent) throw new Denied(400, "This change cannot be undone.");
  const [before, after, reasons] = await Promise.all([
    read(env, LIST, parent), read(env, LIST, sha),
    read(env, REASONS, parent).catch(e => { if (e.status === 404) return { data: {} }; throw e; }), // damals gab es noch keine Gruende
  ]);
  const byKey = (list) => new Map(list.map(p => [keyOf(p.name), p]));
  const old = byKey(before.data), done = byKey(after.data), text = (p) => JSON.stringify(p) || "";
  const keys = [...new Set([...old.keys(), ...done.keys()])].filter(k => text(old.get(k)) !== text(done.get(k)));
  if (!keys.length || keys.length > 5) throw new Denied(400, "This change cannot be undone.");
  const list = await changeList(env, `undo ${m[2]} by ${OWNER}`, l => {
    const now = byKey(l);
    if (keys.some(k => text(now.get(k)) !== text(done.get(k)))) throw new Denied(409, `${m[2]} was changed again after that. Undo the newer change first.`);
    return [...l.filter(p => !keys.includes(keyOf(p.name))), ...keys.filter(k => old.has(k)).map(k => old.get(k))];
  });
  return withReason(env, list, async () => {
    let all;
    for (const k of keys) all = await changeReason(env, `reason ${m[2]}`, k, () => Object.hasOwn(reasons.data, k) ? reasons.data[k] : null);
    return all;
  });
}

/** Alles, was nur der Chef darf. */
async function ownerAction(path, data, env, config, me) {
  const answer = async (extra) => { await saveConfig(env, config); return { ...view(me, config), ...extra }; };
  const helper = () => config.helpers.find(h => h.id === data.id) || (() => { throw new Denied(404, "This helper does not exist anymore."); })();
  switch (path) {
    case "/admin/activity": return { activity: await activity(env) };
    case "/admin/undo": return undo(env, String(data.sha || ""));
    case "/admin/team/add": {
      const name = String(data.name || "").trim();
      if (!JAVA_NAME.test(name)) throw new Denied(400, "Enter a name for the login: letters, numbers and _.");
      if (keyOf(name) === keyOf(OWNER)) throw new Denied(400, "You are the owner and already have your own password.");
      if (config.helpers.some(h => keyOf(h.name) === keyOf(name))) throw new Denied(409, `${name} already has a login.`);
      if (config.helpers.length >= MAX_HELPERS) throw new Denied(400, `You can have at most ${MAX_HELPERS} helpers.`);
      // Eigenes Passwort vom Chef oder ein zufaelliges
      const own = secret(data.password), password = own || newPassword();
      if (own && (own.length < MIN_PASSWORD || own.length > 64)) throw new Denied(400, `The password needs ${MIN_PASSWORD} to 64 characters.`);
      if (own === secret(env.ADMIN_PASSWORD)) throw new Denied(400, "This is your own password. Choose a different one for the team.");
      if (own && keyOf(own).includes(keyOf(name)) && own.length < name.length + 8) throw new Denied(400, "This password is too easy to guess. Do not build it from the name.");
      const taken = await hash(password);
      if (config.helpers.some(h => h.hash === taken)) throw new Denied(409, "Another login already has this password. Choose a different one.");
      config.helpers.push({ id: hex(crypto.getRandomValues(new Uint8Array(6))), name, hash: taken, created: Date.now() });
      return answer({ password });
    }
    case "/admin/team/password": {
      const h = helper(), password = newPassword();
      h.hash = await hash(password);
      return answer({ password });
    }
    case "/admin/team/remove": { const h = helper(); config.helpers = config.helpers.filter(x => x !== h); return answer(); }
    case "/admin/team/pause": config.paused = data.paused === true; return answer();
  }
}

export async function handleAdmin(path, data, request, env, json) {
  if (secret(env.ADMIN_PASSWORD).length < MIN_PASSWORD || !secret(env.GITHUB_TOKEN)) {
    return json({ error: "The admin panel is not set up yet." }, 503);
  }
  try {
    const config = await readConfig(env);
    if (path === "/admin/login") {
      const ip = request.headers.get("CF-Connecting-IP") || "unknown";
      const { success } = await env.LOGIN_LIMIT.limit({ key: ip });
      if (!success) return json({ error: "Too many attempts. Wait a minute and try again." }, 429);
      const typed = secret(data.password), keep = data.keep === true;
      let me = null, who = "";
      if (equal(await sign(env, "password:" + typed), await sign(env, "password:" + secret(env.ADMIN_PASSWORD)))) me = { role: "owner", name: OWNER };
      else {
        const given = await hash(typed), h = config.helpers.find(x => equal(x.hash, given));
        if (!h) return json({ error: "Wrong password." }, 401);
        if (config.paused) return json({ error: "Fabio4303 has paused the team. Try again later." }, 403);
        me = { role: "helper", name: h.name, id: h.id }; who = badge(h);
      }
      const [list, reasons, requests] = await Promise.all([readList(env), readReasons(env), readRequests(env, me)]);
      return json({ session: await makeSession(env, keep, who), players: merge(list, reasons), requests, ...view(me, config) });
    }

    const me = await whoIs(env, data.session, config);
    if (!me) return json({ error: "Please sign in again." }, 401);
    const owner = me.role === "owner";
    if (path === "/admin/list") {
      const [list, reasons, requests] = await Promise.all([readList(env), readReasons(env), readRequests(env, me)]);
      return json({ players: merge(list, reasons), requests, ...view(me, config) });
    }
    // Ab hier wird geaendert. Helfer duerfen nur diese drei Sachen, alles andere ist fuer sie gesperrt.
    if (path === (owner ? "/admin/request/approve" : "/admin/request/cancel") || (owner && path === "/admin/request/decline")) return json(await answerRequest(path, data, env, me));
    if (!owner && path !== "/admin/set" && path !== "/admin/reason") return json({ error: "Only Fabio4303 can do this." }, 403);
    if (owner) {
      const out = await ownerAction(path, data, env, config, me);
      if (out) return json(out);
    }

    const name = String(data.name || "").trim();
    const same = (p) => keyOf(p.name) === keyOf(name);
    if (!JAVA_NAME.test(name) && !BEDROCK_NAME.test(name)) return json({ error: "This player name does not work." }, 400);
    const reason = clean(data.reason);
    if ([...reason].length > MAX_REASON) return json({ error: `The reason can have at most ${MAX_REASON} characters.` }, 400);

    // Helfer: nichts aendern, nur eine Anfrage an den Chef speichern. Dieser Teil endet immer mit return.
    if (!owner) {
      const counter = `admin:count:${me.id}:${new Date().toISOString().slice(0, 10)}`;
      if (keyOf(name) === keyOf(OWNER)) throw new Denied(403, "Nobody can change the Trust Boss.");
      if (config.locked.includes(keyOf(name))) throw new Denied(403, `Fabio4303 has protected ${name}.`);
      if (reason.length < 3) throw new Denied(400, "Write a reason.");
      const count = Number(await env.APPLY_KV.get(counter)) || 0;
      if (count >= HELPER_LIMIT) throw new Denied(429, `You have reached the limit of ${HELPER_LIMIT} requests for today.`);
      const p = (await readList(env)).find(same);
      if (p && keyOf(p.by || OWNER) !== keyOf(me.name)) throw new Denied(403, `${p.name} was set by ${p.by || OWNER}. Only Fabio4303 can change this.`);
      if (!p && path === "/admin/reason") throw new Denied(404, "This player is not on the list anymore.");
      const status = path === "/admin/reason" ? p.status : data.status;
      if (status !== "trusted" && status !== "untrusted") throw new Denied(400, "Invalid status.");
      const key = me.id + ":" + keyOf(name);
      const request = { name: p && path === "/admin/reason" ? p.name : name, status, reason, by: me.name, at: Date.now() }; // by: immer der eigene Name
      await env.APPLY_KV.put(REQ + key, JSON.stringify(request));
      await env.APPLY_KV.put(counter, String(count + 1), { expirationTtl: 2 * 24 * 3600 }).catch(() => {});
      // KV zeigt Neues manchmal erst nach ein paar Sekunden: die neue Anfrage selber dazulegen
      return json({ requests: [...(await readRequests(env, me)).filter(r => r.key !== key), { ...request, key }] });
    }

    if (path === "/admin/lock") {
      config.locked = config.locked.filter(k => k !== keyOf(name));
      if (data.locked === true) config.locked.push(keyOf(name));
      await saveConfig(env, config);
      return json(view(me, config));
    }
    if (path === "/admin/reason") {
      const list = await readList(env), p = list.find(same);
      if (!p) return json({ error: "This player is not on the list anymore." }, 404);
      const reasons = await changeReason(env, `edit reason ${p.name} by ${me.name}`, p.name, () => reason ? { status: p.status, reason } : null);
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
      const list = await changeList(env, `remove ${name} by ${me.name}`, l => l.filter(p => !same(p)));
      if (config.locked.includes(keyOf(name))) { config.locked = config.locked.filter(k => k !== keyOf(name)); await saveConfig(env, config).catch(() => {}); }
      return json({ ...view(me, config), ...await withReason(env, list, () => changeReason(env, `remove reason ${name}`, name, () => null)) });
    }
    return json({ error: "Not found." }, 404);
  } catch (e) {
    if (e instanceof Denied) return json({ error: e.message }, e.status);
    if (!(e instanceof GitHubError)) return json({ error: "That did not work. Wait a few seconds and try again." }, 502);
    const text = e.status === 401 ? "The GitHub token has expired. Run the setup again with a new token."
      : e.status === 403 || e.status === 404 ? "GitHub does not allow this change right now."
      : e.status === 409 || e.status === 422 ? "Someone else changed the list at the same moment. Try again."
      : "GitHub could not be reached. Try again later.";
    return json({ error: text }, 502);
  }
}
