const json = (data, status=200, extra={}) => new Response(JSON.stringify(data), {
  status, headers: { "Content-Type":"application/json; charset=utf-8", "Cache-Control":"no-store", ...extra }
});
const cookie = value => `ac_session=${value}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`;
async function sign(secret, value) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}
async function validSession(req, env) {
  const raw=(req.headers.get("Cookie")||"").split(";").map(v=>v.trim()).find(v=>v.startsWith("ac_session="))?.slice(11);
  if(!raw) return false;
  const [exp,sig]=raw.split(".");
  if(!exp || !sig || Number(exp)<Date.now()) return false;
  return (await sign(env.SESSION_SECRET,exp))===sig;
}
const parse = async req => { try { return await req.json(); } catch { return {}; } };
async function ensureTables(db) {
  await db.prepare(`CREATE TABLE IF NOT EXISTS ac_categorias (id INTEGER PRIMARY KEY AUTOINCREMENT,nome TEXT NOT NULL UNIQUE,descricao TEXT,ativa INTEGER DEFAULT 1,criada_em TEXT DEFAULT CURRENT_TIMESTAMP)`).run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS ac_produtos (id INTEGER PRIMARY KEY AUTOINCREMENT,nome TEXT NOT NULL,descricao TEXT,categoria_id INTEGER,marca TEXT,preco REAL NOT NULL,preco_promocional REAL,custo REAL,imagem_principal TEXT,ativo INTEGER DEFAULT 1,destaque INTEGER DEFAULT 0,criado_em TEXT DEFAULT CURRENT_TIMESTAMP,atualizado_em TEXT DEFAULT CURRENT_TIMESTAMP)`).run();
  await db.prepare(`CREATE TABLE IF NOT EXISTS ac_variacoes_produto (id INTEGER PRIMARY KEY AUTOINCREMENT,produto_id INTEGER NOT NULL,tamanho TEXT,cor TEXT,sku TEXT,quantidade INTEGER DEFAULT 0,quantidade_minima INTEGER DEFAULT 1,ativa INTEGER DEFAULT 1,criada_em TEXT DEFAULT CURRENT_TIMESTAMP,atualizado_em TEXT DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(produto_id) REFERENCES ac_produtos(id) ON DELETE CASCADE)`).run();
}
async function productList(db, activeOnly=true) {
  const where=activeOnly ? "WHERE p.ativo=1" : "";
  const q=`SELECT p.id,p.nome,p.descricao,p.marca,p.preco,p.preco_promocional,p.imagem_principal,p.ativo,
    c.nome categoria,v.id variacao_id,v.tamanho,v.cor,v.quantidade,v.quantidade_minima minimo
    FROM ac_produtos p LEFT JOIN ac_categorias c ON c.id=p.categoria_id
    LEFT JOIN ac_variacoes_produto v ON v.produto_id=p.id AND v.ativa=1 ${where} ORDER BY p.id DESC`;
  const result=await db.prepare(q).all(); return result.results||[];
}
export default {
 async fetch(request,env) {
  const url=new URL(request.url), path=url.pathname;
  if(!env.ASSETS) return new Response("Static Assets binding ASSETS não configurado.",{status:503});
  if(path==="/api/login" && request.method==="POST") {
    if(!env.DB || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) return json({error:"Faltam DB, ADMIN_PASSWORD ou SESSION_SECRET."},503);
    const b=await parse(request);
    if(b.password!==env.ADMIN_PASSWORD) return json({error:"Senha incorreta."},401);
    const exp=String(Date.now()+8*60*60*1000), token=exp+"."+await sign(env.SESSION_SECRET,exp);
    return json({ok:true},200,{"Set-Cookie":cookie(token)});
  }
  if(path==="/api/logout" && request.method==="POST") return json({ok:true},200,{"Set-Cookie":"ac_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0"});
  if(path==="/api/store-products" && request.method==="GET") {
    if(!env.DB) return json({error:"Banco D1 não conectado."},503);
    try { await ensureTables(env.DB); return json({products:(await productList(env.DB)).filter(p=>Number(p.quantidade||0)>0)}); }
    catch(e){ return json({error:"Falha ao consultar catálogo."},500); }
  }
  if(path.startsWith("/api/")) {
    if(!env.DB || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) return json({error:"Configure DB, ADMIN_PASSWORD e SESSION_SECRET."},503);
    if(!await validSession(request,env)) return json({error:"Sessão expirada. Entre novamente."},401);
    try {
      await ensureTables(env.DB);
      if(path==="/api/products" && request.method==="GET") return json({products:await productList(env.DB,false)});
      if(path==="/api/products" && request.method==="POST") {
        const b=await parse(request);
        if(!b.nome || !Number.isFinite(Number(b.preco)) || Number(b.preco)<0) return json({error:"Nome e preço válido são obrigatórios."},400);
        let cat=null;
        if(b.categoria){await env.DB.prepare("INSERT OR IGNORE INTO ac_categorias(nome) VALUES(?)").bind(b.categoria).run();cat=(await env.DB.prepare("SELECT id FROM ac_categorias WHERE nome=?").bind(b.categoria).first()).id;}
        const ins=await env.DB.prepare("INSERT INTO ac_produtos(nome,descricao,categoria_id,marca,preco,preco_promocional,imagem_principal) VALUES(?,?,?,?,?,?,?)").bind(b.nome,b.descricao||"",cat,b.marca||"",Number(b.preco),b.preco_promocional===""?null:b.preco_promocional,b.imagem_principal||"").run();
        await env.DB.prepare("INSERT INTO ac_variacoes_produto(produto_id,tamanho,cor,quantidade,quantidade_minima) VALUES(?,?,?,?,?)").bind(ins.meta.last_row_id,b.tamanho||"",b.cor||"",Math.max(0,Number(b.quantidade)||0),Math.max(0,Number(b.quantidade_minima)||1)).run();
        return json({ok:true,id:ins.meta.last_row_id},201);
      }
      const match=path.match(/^\/api\/products\/(\d+)$/);
      if(match) {
        const id=Number(match[1]);
        if(request.method==="GET") {
          const p=(await productList(env.DB,false)).find(x=>x.id===id);
          return p?json({product:p}):json({error:"Produto não encontrado."},404);
        }
        if(request.method==="PUT") {
          const b=await parse(request);
          if(!b.nome || !Number.isFinite(Number(b.preco)) || Number(b.preco)<0) return json({error:"Nome e preço válido são obrigatórios."},400);
          let cat=null;
          if(b.categoria){await env.DB.prepare("INSERT OR IGNORE INTO ac_categorias(nome) VALUES(?)").bind(b.categoria).run();cat=(await env.DB.prepare("SELECT id FROM ac_categorias WHERE nome=?").bind(b.categoria).first()).id;}
          await env.DB.prepare("UPDATE ac_produtos SET nome=?,descricao=?,categoria_id=?,marca=?,preco=?,preco_promocional=?,imagem_principal=?,atualizado_em=CURRENT_TIMESTAMP WHERE id=?").bind(b.nome,b.descricao||"",cat,b.marca||"",Number(b.preco),b.preco_promocional===""?null:b.preco_promocional,b.imagem_principal||"",id).run();
          const v=await env.DB.prepare("SELECT id FROM ac_variacoes_produto WHERE produto_id=? AND ativa=1 ORDER BY id LIMIT 1").bind(id).first();
          if(v) await env.DB.prepare("UPDATE ac_variacoes_produto SET tamanho=?,cor=?,quantidade=?,quantidade_minima=?,atualizado_em=CURRENT_TIMESTAMP WHERE id=?").bind(b.tamanho||"",b.cor||"",Math.max(0,Number(b.quantidade)||0),Math.max(0,Number(b.quantidade_minima)||1),v.id).run();
          else await env.DB.prepare("INSERT INTO ac_variacoes_produto(produto_id,tamanho,cor,quantidade,quantidade_minima) VALUES(?,?,?,?,?)").bind(id,b.tamanho||"",b.cor||"",Math.max(0,Number(b.quantidade)||0),Math.max(0,Number(b.quantidade_minima)||1)).run();
          return json({ok:true});
        }
        if(request.method==="DELETE"){await env.DB.prepare("UPDATE ac_produtos SET ativo=0,atualizado_em=CURRENT_TIMESTAMP WHERE id=?").bind(id).run();return json({ok:true});}
      }
      return json({error:"Rota não encontrada."},404);
    } catch(e) { return json({error:"Erro no banco: "+e.message},500); }
  }
  if(path==="/admin") return env.ASSETS.fetch(new Request(new URL("/admin.html",url),request));
  return env.ASSETS.fetch(request);
 }
};
