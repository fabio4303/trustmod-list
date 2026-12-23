/**
 * Trust Mod – Bewerbungs-Worker (Cloudflare)
 *
 * Webseite  ->  dieser Worker  ->  Discord-Webhook
 *
 * Der Webhook-Link steht NICHT hier, sondern als geheime Variable
 * DISCORD_WEBHOOK bei Cloudflare (wrangler secret put DISCORD_WEBHOOK).
 *
 * Spam-Schutz (gespeichert in Cloudflare KV, Binding APPLY_KV):
 *  - pro IP-Adresse hoechstens 1 Bewerbung pro Stunde
 *  - pro Minecraft-Name hoechstens 1 Bewerbung pro Tag
 *  - verstecktes "website"-Feld: Bots fuellen es aus -> wird still verworfen
 */

import { handleAdmin } from "./admin.js";

const ALLOWED_ORIGINS = [
  "https://fabio4303.github.io",
];
const IP_COOLDOWN_S = 60 * 60;        // 1 Stunde
const NAME_COOLDOWN_S = 24 * 60 * 60; // 1 Tag

// Java: Steve    Bedrock (Geyser/Floodgate): .Steve, manche Server nehmen ein anderes Zeichen als den Punkt
const JAVA_NAME = /^[A-Za-z0-9_]{3,16}$/;
const BEDROCK_NAME = /^[.*!+~-][\p{L}\p{N}_]{1,15}$/u;

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const cors = {
      "Access-Control-Allow-Origin": ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0],
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Max-Age": "86400",
      "Vary": "Origin",
    };
    const json = (body, status = 200) =>
      new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json; charset=utf-8" } });

    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (request.method !== "POST") return json({ error: "Only POST is allowed." }, 405);
    if (!ALLOWED_ORIGINS.includes(origin)) return json({ error: "Not allowed." }, 403);

    let data;
    try {
      const text = await request.text();
      if (text.length > 5000) return json({ error: "Too much text." }, 413);
      data = JSON.parse(text);
    } catch {
      return json({ error: "Invalid request." }, 400);
    }

    const path = new URL(request.url).pathname;
    if (path.startsWith("/admin/")) return handleAdmin(path, data || {}, request, env, json);

    if (!env.DISCORD_WEBHOOK) return json({ error: "The server is not set up yet." }, 500);

    // Honeypot: Menschen sehen dieses Feld nicht. Ist es gefuellt -> Bot. So tun, als waere alles ok.
    if (data.website) return json({ ok: true });

    const mc = String(data.mc || "").trim();
    const discord = String(data.discord || "").trim();
    const why = String(data.why || "").trim();

    const bedrock = BEDROCK_NAME.test(mc);
    if (!bedrock && !JAVA_NAME.test(mc)) return json({ error: "Invalid Minecraft name." }, 400);
    if (discord.length < 2 || discord.length > 40) return json({ error: "Invalid Discord name." }, 400);
    if (why.length < 20 || why.length > 1000) return json({ error: "Please write 20 to 1000 characters under “Why”." }, 400);

    // Spam-Schutz
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const ipKey = "ip:" + ip;
    const nameKey = "mc:" + mc.toLowerCase();
    const [ipHit, nameHit] = await Promise.all([env.APPLY_KV.get(ipKey), env.APPLY_KV.get(nameKey)]);
    if (ipHit || nameHit) {
      return json({ error: "You already applied recently. Please wait a while before trying again." }, 429);
    }

    // An Discord senden. allowed_mentions: niemand wird angepingt (kein @everyone-Missbrauch).
    const clean = (s) => s.replace(/@/g, "@\u200b");
    const payload = {
      username: "Trust Bewerbungen",
      allowed_mentions: { parse: [] },
      embeds: [{
        title: "Neue Bewerbung für Trusted",
        color: 0xffb627,
        thumbnail: { url: "https://mc-heads.net/avatar/" + encodeURIComponent(mc) + "/64" },
        fields: [
          { name: "Minecraft-Name", value: clean(mc), inline: true },
          { name: "Discord-Name", value: clean(discord), inline: true },
          { name: "Warum?", value: clean(why).slice(0, 1024) },
        ],
        footer: { text: bedrock
          ? "Bedrock-Spieler. Annehmen auf der Webseite: fabio4303.github.io/trustmod-list/admin.html"
          : "Annehmen im Spiel mit: /trust " + mc },
        timestamp: new Date().toISOString(),
      }],
    };

    const res = await fetch(env.DISCORD_WEBHOOK, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) return json({ error: "Could not send to Discord. Please try again later." }, 502);

    await Promise.all([
      env.APPLY_KV.put(ipKey, "1", { expirationTtl: IP_COOLDOWN_S }),
      env.APPLY_KV.put(nameKey, "1", { expirationTtl: NAME_COOLDOWN_S }),
    ]);
    return json({ ok: true });
  },
};
