
const cors = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff"
};

const json = (d, s = 200, h = {}) =>
  new Response(JSON.stringify(d), {
    status: s,
    headers: { ...cors, ...h }
  });

const enc = new TextEncoder();

function b64(a) {
  return btoa(String.fromCharCode(...new Uint8Array(a)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function sign(p, k) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(k),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return b64(await crypto.subtle.sign("HMAC", key, enc.encode(p)));
}

async function validCookie(req, env) {
  const m = (req.headers.get("Cookie") || "")
    .match(/(?:^|;\s*)jgnest_admin=([^;]+)/);

  if (!m || !env.AUTH_SECRET) return false;

  const a = decodeURIComponent(m[1]).split(".");
  if (a.length !== 2 || !/^\d+$/.test(a[0])) return false;
  if (Number(a[0]) < Date.now()) return false;

  return (await sign(a[0], env.AUTH_SECRET)) === a[1];
}

const cookie = (v, n) =>
  `jgnest_admin=${encodeURIComponent(v)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${n}`;

async function body(r) {
  try {
    return await r.json();
  } catch {
    return {};
  }
}

const OWNER = "universej288-coder";
const REPO = "jgnest-website";
const BRANCH = "main";
const DIR = "assets";

const TYPES = [
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif"
];

function filename(n) {
  if (typeof n !== "string") return null;

  let x = n.trim().replace(/[^a-zA-Z0-9._-]/g, "-");

  return /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}\.(jpg|jpeg|png|webp|gif)$/i.test(x)
    ? x
    : null;
}

function gh(env) {
  return {
    "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28"
  };
}

async function github(env, path, opts = {}) {
  const r = await fetch("https://api.github.com" + path, {
    ...opts,
    headers: {
      ...gh(env),
      ...(opts.headers || {})
    }
  });

  const d = await r.json().catch(() => ({}));

  if (!r.ok) throw Error(d.message || `GitHub error ${r.status}`);

  return d;
}

async function shaFor(env, n) {
  try {
    return (
      await github(
        env,
        `/repos/${OWNER}/${REPO}/contents/${DIR}/${encodeURIComponent(n)}?ref=${BRANCH}`
      )
    ).sha;
  } catch (e) {
    if (String(e.message).includes("Not Found")) return null;
    throw e;
  }
}

async function photos(env) {
  const a = await github(
    env,
    `/repos/${OWNER}/${REPO}/contents/${DIR}?ref=${BRANCH}`
  );

  if (!Array.isArray(a)) throw Error("assets folder not found");

  return a
    .filter(x => x.type === "file" && /\.(jpg|jpeg|png|webp|gif)$/i.test(x.name))
    .map(x => ({
      name: x.name,
      size: x.size,
      url: x.download_url
    }));
}

export async function onRequest({ request, env }) {
  const u = new URL(request.url);
  const p = u.pathname.replace(/^\/api\/?/, "");

  if (!env.DB) {
    return json({ error: "Database is not configured." }, 503);
  }

  if (p === "login" && request.method === "POST") {
    const b = await body(request);

    if (!env.ADMIN_PASSWORD || !env.AUTH_SECRET) {
      return json({ error: "Admin secrets are not configured." }, 503);
    }

    if (typeof b.password !== "string" || b.password !== env.ADMIN_PASSWORD) {
      return json({ error: "Incorrect password." }, 401);
    }

    const exp = String(Date.now() + 28800000);

    return json(
      { ok: true },
      200,
      {
        "set-cookie": cookie(
          exp + "." + await sign(exp, env.AUTH_SECRET),
          28800
        )
      }
    );
  }

  if (p === "logout" && request.method === "POST") {
    return json({ ok: true }, 200, {
      "set-cookie": cookie("", 0)
    });
  }

  if (p === "verify" && request.method === "GET") {
    const s = (u.searchParams.get("id") || "").toUpperCase().trim();

    if (!/^JGN-FL-\d{6}$/.test(s)) {
      return json({ valid: false });
    }

    const r = await env.DB.prepare(
      "SELECT c.serial,c.status,c.issued_at,p.name AS product_name FROM certificates c JOIN products p ON p.id=c.product_id WHERE c.serial=?"
    ).bind(s).first();

    if (!r || r.status === "revoked") {
      return json({ valid: false });
    }

    return json({
      valid: true,
      serial: r.serial,
      status: r.status,
      productName: r.product_name,
      issuedAt: r.issued_at || null,
      brand: "JGNEST"
    });
  }

  const admin = p.startsWith("admin/");

  if (admin && !(await validCookie(request, env))) {
    return json({ error: "Unauthorized" }, 401);
  }

  // PHOTO MANAGER: LIST PHOTOS
  if (p === "admin/photos" && request.method === "GET") {
    if (!env.GITHUB_TOKEN) {
      return json({ error: "GITHUB_TOKEN secret missing" }, 503);
    }

    try {
      return json(await photos(env));
    } catch (e) {
      return json({ error: e.message }, 502);
    }
  }

  // PHOTO MANAGER: UPLOAD OR REPLACE PHOTO
  if (p === "admin/photo" && request.method === "POST") {
    if (!env.GITHUB_TOKEN) {
      return json({ error: "GITHUB_TOKEN secret missing" }, 503);
    }

    const b = await body(request);
    const n = filename(b.filename);

    if (!n) {
      return json({ error: "Use a JPG, PNG, WEBP or GIF filename." }, 400);
    }

    if (!TYPES.includes(b.contentType)) {
      return json({ error: "Unsupported image type." }, 400);
    }

    if (
      typeof b.content !== "string" ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(b.content)
    ) {
      return json({ error: "Invalid image data." }, 400);
    }

    if (Math.floor(b.content.length * 3 / 4) > 5 * 1024 * 1024) {
      return json({ error: "Image must be 5 MB or smaller." }, 413);
    }

    try {
      const sha = await shaFor(env, n);

      const v = {
        message: `JGNEST Photo Manager: ${sha ? "replace" : "upload"} ${n}`,
        content: b.content,
        branch: BRANCH
      };

      if (sha) v.sha = sha;

      const r = await github(
        env,
        `/repos/${OWNER}/${REPO}/contents/${DIR}/${encodeURIComponent(n)}`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(v)
        }
      );

      return json({
        ok: true,
        name: n,
        replaced: !!sha,
        url: r.content?.download_url || null
      }, 201);

    } catch (e) {
      return json({ error: e.message }, 502);
    }
  }

  // PHOTO MANAGER: DELETE PHOTO
  if (p === "admin/photo" && request.method === "DELETE") {
    if (!env.GITHUB_TOKEN) {
      return json({ error: "GITHUB_TOKEN secret missing" }, 503);
    }

    const b = await body(request);
    const n = filename(b.filename);

    if (!n) {
      return json({ error: "Invalid filename." }, 400);
    }

    try {
      const sha = await shaFor(env, n);

      if (!sha) {
        return json({ error: "Image not found." }, 404);
      }

      await github(
        env,
        `/repos/${OWNER}/${REPO}/contents/${DIR}/${encodeURIComponent(n)}`,
        {
          method: "DELETE",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            message: `JGNEST Photo Manager: delete ${n}`,
            sha,
            branch: BRANCH
          })
        }
      );

      return json({ ok: true });

    } catch (e) {
      return json({ error: e.message }, 502);
    }
  }

  if (p === "admin/me" && request.method === "GET") {
    return json({ ok: true });
  }

  if (p === "admin/products" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT * FROM products ORDER BY id DESC"
    ).all();

    return json(results);
  }

  if (p === "admin/products" && request.method === "POST") {
    const b = await body(request);

    if (!b.name || typeof b.name !== "string") {
      return json({ error: "Product name required" }, 400);
    }

    const r = await env.DB.prepare(
      "INSERT INTO products(name,description,price,image,whatsapp_number) VALUES(?,?,?,?,?)"
    ).bind(
      b.name.slice(0, 100),
      String(b.description || "").slice(0, 1000),
      String(b.price || "").slice(0, 40),
      String(b.image || "assets/silver-fluorite-locket.jpg").slice(0, 300),
      "9395928830"
    ).run();

    return json({ ok: true, id: r.meta.last_row_id }, 201);
  }

  if (p === "admin/cards" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT c.serial,c.status,c.issued_at,p.name AS product_name FROM certificates c JOIN products p ON p.id=c.product_id ORDER BY c.id DESC LIMIT 2000"
    ).all();

    return json(results);
  }

  if (p === "admin/generate" && request.method === "POST") {
    const b = await body(request);
    const id = Number(b.productId || 1);

    const prod = await env.DB.prepare(
      "SELECT id FROM products WHERE id=? AND active=1"
    ).bind(id).first();

    if (!prod) {
      return json({ error: "Choose a valid product" }, 400);
    }

    const r = await env.DB.prepare(
      "UPDATE settings SET value=CAST(value AS INTEGER)+1 WHERE key='next_serial' RETURNING CAST(value AS INTEGER)-1 AS n"
    ).first();

    if (!r) {
      return json({ error: "Serial counter missing." }, 500);
    }

    const s = `JGN-FL-${String(r.n).padStart(6, "0")}`;

    await env.DB.prepare(
      "INSERT INTO certificates(serial,product_id,status) VALUES(?,?,'available')"
    ).bind(s, id).run();

    return json({ ok: true, serial: s }, 201);
  }

  if (p.startsWith("admin/card/") && request.method === "POST") {
    const s = p.slice("admin/card/".length).toUpperCase();
    const b = await body(request);

    const st = ["available", "issued", "revoked"].includes(b.status)
      ? b.status
      : null;

    if (!st) {
      return json({ error: "Invalid status" }, 400);
    }

    const r = await env.DB.prepare(
      "UPDATE certificates SET status=?, customer_name=?, issued_at=CASE WHEN ?='issued' AND issued_at='' THEN datetime('now') ELSE issued_at END WHERE serial=?"
    ).bind(
      st,
      String(b.customerName || "").slice(0, 100),
      st,
      s
    ).run();

    return json({ ok: r.meta.changes > 0 });
  }

  return json({ error: "Not found" }, 404);
}
