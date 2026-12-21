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

const ALLOWED_ORIGINS = [
  "https://fabio4303.github.io",
];
const IP_COOLDOWN_S = 60 * 60;        // 1 Stunde
const NAME_COOLDOWN_S = 24 * 60 * 60; // 1 Tag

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
    if (request.method !== "POST") return json({ error: "Nur POST erlaubt." }, 405);
    if (!ALLOWED_ORIGINS.includes(origin)) return json({ error: "Nicht erlaubt." }, 403);
    if (!env.DISCORD_WEBHOOK) return json({ error: "Server ist noch nicht eingerichtet." }, 500);

    let data;
    try {
      const text = await request.text();
      if (text.length > 5000) return json({ error: "Zu viel Text." }, 413);
      data = JSON.parse(text);
    } catch {
      return json({ error: "Ungueltige Anfrage." }, 400);
    }

    // Honeypot: Menschen sehen dieses Feld nicht. Ist es gefuellt -> Bot. So tun, als waere alles ok.
    if (data.website) return json({ ok: true });

    const mc = String(data.mc || "").trim();
    const discord = String(data.discord || "").trim();
    const why = String(data.why || "").trim();

    if (!/^[A-Za-z0-9_]{3,16}$/.test(mc)) return json({ error: "Ungueltiger Minecraft-Name." }, 400);
    if (discord.length < 2 || discord.length > 40) return json({ error: "Ungueltiger Discord-Name." }, 400);
    if (why.length < 20 || why.length > 1000) return json({ error: "Bitte schreib bei „Warum“ 20 bis 1000 Zeichen." }, 400);
    if (data.cost !== true) return json({ error: "Bitte bestaetige die Kosten von 50 Mio." }, 400);

    // Spam-Schutz
    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    const ipKey = "ip:" + ip;
    const nameKey = "mc:" + mc.toLowerCase();
    const [ipHit, nameHit] = await Promise.all([env.APPLY_KV.get(ipKey), env.APPLY_KV.get(nameKey)]);
    if (ipHit || nameHit) {
      return json({ error: "Du hast dich vor Kurzem schon beworben. Bitte warte etwas, bevor du es nochmal versuchst." }, 429);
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
          { name: "Kosten bestätigt", value: "✅ weiss, dass der Rang 50 Mio. kostet" },
        ],
        footer: { text: "Annehmen im Spiel mit: /trust " + mc },
        timestamp: new Date().toISOString(),
      }],
    };

    const res = await fetch(env.DISCORD_WEBHOOK, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) return json({ error: "Senden an Discord fehlgeschlagen. Bitte spaeter nochmal versuchen." }, 502);

    await Promise.all([
      env.APPLY_KV.put(ipKey, "1", { expirationTtl: IP_COOLDOWN_S }),
      env.APPLY_KV.put(nameKey, "1", { expirationTtl: NAME_COOLDOWN_S }),
    ]);
    return json({ ok: true });
  },
};
