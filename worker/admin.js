/**
 * Admin-Panel: Passwort pruefen und die Liste auf GitHub aendern.
 *
 * Geheime Variablen bei Cloudflare (nie im Code, setzt setup-admin.ps1):
 *   ADMIN_PASSWORD  das Passwort fuer das Panel (mindestens 10 Zeichen)
 *   GITHUB_TOKEN    darf trusted.json aendern
 *
 * Nach dem Login bekommt der Browser nur einen Ausweis mit Ablaufzeit, nie das Passwort oder den Token.
 */
const API = "https://api.github.com/repos/fabio4303/trustmod-list/contents/trusted.json";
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

async function github(env, init = {}) {
  const res = await fetch(API, {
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
async function readList(env) {
  const o = await github(env);
  const bytes = Uint8Array.from(atob(o.content.replace(/\s/g, "")), c => c.charCodeAt(0));
  const list = JSON.parse(new TextDecoder().decode(bytes));
  if (!Array.isArray(list)) throw new Error("trusted.json is not a list"); // nie eine kaputte Liste ueberschreiben
  return { list, sha: o.sha };
}
/** Immer zuerst die neuste Liste holen, dann aendern: so geht nichts verloren, was im Spiel gesetzt wurde. */
async function change(env, message, edit) {
  for (let attempt = 1; ; attempt++) {
    const { list, sha } = await readList(env);
    const next = edit(list).sort((a, b) => a.name.toLowerCase() < b.name.toLowerCase() ? -1 : 1);
    let bin = "";
    enc.encode(JSON.stringify(next, null, 2) + "\n").forEach(b => { bin += String.fromCharCode(b); });
    try {
      await github(env, { method: "PUT", body: JSON.stringify({ message, content: btoa(bin), sha }) });
      return next;
    } catch (e) {
      if (!(e.status === 409 && attempt < 3)) throw e;
    }
  }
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
      return json({ session: await makeSession(env, data.keep === true), players: (await readList(env)).list });
    }

    if (!await validSession(env, data.session)) return json({ error: "Please sign in again." }, 401);
    if (path === "/admin/list") return json({ players: (await readList(env)).list });

    const name = String(data.name || "").trim();
    const same = (p) => String(p.name).toLowerCase() === name.toLowerCase();
    if (!JAVA_NAME.test(name) && !BEDROCK_NAME.test(name)) return json({ error: "This player name does not work." }, 400);

    if (path === "/admin/set") {
      const { status } = data, by = String(data.by || "").trim();
      if (status !== "trusted" && status !== "untrusted") return json({ error: "Invalid status." }, 400);
      if (!BY_NAME.test(by)) return json({ error: "“By” can only have letters, numbers, dots, - and _." }, 400);
      return json({ players: await change(env, `${status} ${name} by ${by}`, l => [...l.filter(p => !same(p)), { name, status, by }]) });
    }
    if (path === "/admin/remove") {
      return json({ players: await change(env, `remove ${name}`, l => l.filter(p => !same(p))) });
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
