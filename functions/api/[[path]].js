const cors = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff"
};
const json = (data, status=200, headers={}) =>
  new Response(JSON.stringify(data), {status, headers:{...cors,...headers}});
const enc = new TextEncoder();
function b64(bytes){ return btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }
async function sign(payload, secret){
  const key=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  return b64(await crypto.subtle.sign("HMAC",key,enc.encode(payload)));
}
async function validCookie(request, env){
  const raw=request.headers.get("Cookie")||"";
  const m=raw.match(/(?:^|;\s*)jgnest_admin=([^;]+)/);
  if(!m || !env.AUTH_SECRET) return false;
  const parts=decodeURIComponent(m[1]).split(".");
  if(parts.length!==2) return false;
  const [exp,sig]=parts;
  if(!/^\d+$/.test(exp) || Number(exp)<Date.now()) return false;
  return (await sign(exp,env.AUTH_SECRET))===sig;
}
const cookie=(value,maxAge)=>`jgnest_admin=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
async function body(req){ try{return await req.json()}catch{return {}} }
export async function onRequest({request,env}){
  const url=new URL(request.url), path=url.pathname.replace(/^\/api\/?/,'');
  if(!env.DB) return json({error:"Database is not configured. Follow DEPLOY-GUIDE.txt."},503);
  if(path==="login" && request.method==="POST"){
    const b=await body(request);
    if(!env.ADMIN_PASSWORD || !env.AUTH_SECRET) return json({error:"Admin secrets are not configured."},503);
    if(typeof b.password!=="string" || b.password!==env.ADMIN_PASSWORD) return json({error:"Incorrect password."},401);
    const exp=String(Date.now()+8*60*60*1000), sig=await sign(exp,env.AUTH_SECRET);
    return json({ok:true},200,{"set-cookie":cookie(exp+"."+sig,28800)});
  }
  if(path==="logout" && request.method==="POST") return json({ok:true},200,{"set-cookie":cookie("",0)});
  if(path==="verify" && request.method==="GET"){
    const serial=(url.searchParams.get("id")||"").toUpperCase().trim();
    if(!/^JGN-FL-\d{6}$/.test(serial)) return json({valid:false});
    const row=await env.DB.prepare(`SELECT c.serial,c.status,c.issued_at,p.name AS product_name FROM certificates c JOIN products p ON p.id=c.product_id WHERE c.serial=?`).bind(serial).first();
    if(!row || row.status==="revoked") return json({valid:false});
    return json({valid:true,serial:row.serial,status:row.status,productName:row.product_name,issuedAt:row.issued_at||null,brand:"JGNEST"});
  }
  const admin=path.startsWith("admin/");
  if(admin && !(await validCookie(request,env))) return json({error:"Unauthorized"},401);
  if(path==="admin/me" && request.method==="GET") return json({ok:true});
  if(path==="admin/products" && request.method==="GET"){
    const {results}=await env.DB.prepare("SELECT * FROM products ORDER BY id DESC").all(); return json(results);
  }
  if(path==="admin/products" && request.method==="POST"){
    const b=await body(request);
    if(!b.name || typeof b.name!=="string") return json({error:"Product name required"},400);
    const r=await env.DB.prepare("INSERT INTO products(name,description,price,image,whatsapp_number) VALUES(?,?,?,?,?)")
      .bind(b.name.slice(0,100),String(b.description||"").slice(0,1000),String(b.price||"").slice(0,40),String(b.image||"assets/silver-fluorite-locket.jpg").slice(0,300), "9395928830").run();
    return json({ok:true,id:r.meta.last_row_id},201);
  }
  if(path==="admin/cards" && request.method==="GET"){
    const {results}=await env.DB.prepare(`SELECT c.serial,c.status,c.issued_at,p.name AS product_name FROM certificates c JOIN products p ON p.id=c.product_id ORDER BY c.id DESC LIMIT 2000`).all();
    return json(results);
  }
  if(path==="admin/generate" && request.method==="POST"){
    const b=await body(request), productId=Number(b.productId||1);
    const p=await env.DB.prepare("SELECT id FROM products WHERE id=? AND active=1").bind(productId).first();
    if(!p) return json({error:"Choose a valid product"},400);
    // D1 serial counter update is atomic via a single-row update returning value.
    const row=await env.DB.prepare("UPDATE settings SET value=CAST(value AS INTEGER)+1 WHERE key='next_serial' RETURNING CAST(value AS INTEGER)-1 AS n").first();
    if(!row) return json({error:"Serial counter missing. Re-run schema.sql."},500);
    const serial=`JGN-FL-${String(row.n).padStart(6,"0")}`;
    await env.DB.prepare("INSERT INTO certificates(serial,product_id,status) VALUES(?,?,'available')").bind(serial,productId).run();
    return json({ok:true,serial},201);
  }
  if(path.startsWith("admin/card/") && request.method==="POST"){
    const serial=path.slice("admin/card/".length).toUpperCase();
    const b=await body(request);
    const status=["available","issued","revoked"].includes(b.status)?b.status:null;
    if(!status) return json({error:"Invalid status"},400);
    const r=await env.DB.prepare("UPDATE certificates SET status=?, customer_name=?, issued_at=CASE WHEN ?='issued' AND issued_at='' THEN datetime('now') ELSE issued_at END WHERE serial=?")
      .bind(status,String(b.customerName||"").slice(0,100),status,serial).run();
    return json({ok:r.meta.changes>0});
  }
  return json({error:"Not found"},404);
}
