// Aton: сервер без зависимостей. Нужен Node.js 18+.
// Запуск:  ANTHROPIC_API_KEY=sk-ant-... node server.js   (ключ нужен только для ИИ ystonAI)
// Переменные: PORT (3000), DATA_DIR (./data: база и загрузки), AI_MODEL (claude-sonnet-5-5).
// ВАЖНО: звонки и микрофон работают только по HTTPS (или на localhost). Размещайте за HTTPS (Render, Railway, Fly, VPS + Caddy).
// Защита: пароли (хеши) не отдаются клиентам, вход проверяет сервер (/api/pwcheck, лимит попыток),
// чужие аккаунты нельзя перезаписать или удалить. Полной авторизации по сессиям нет.
// ВНИМАНИЕ: это прототип без серверной проверки прав: любой клиент может читать и писать всю базу.
const http=require("http"),fs=require("fs"),path=require("path"),crypto=require("crypto");
const PORT=process.env.PORT||3000,DIR=process.env.DATA_DIR||path.join(__dirname,"data"),KEY=process.env.ANTHROPIC_API_KEY,MODEL=process.env.AI_MODEL||"claude-sonnet-5-5";
fs.mkdirSync(path.join(DIR,"uploads"),{recursive:true});
const DBF=path.join(DIR,"db.json");let DB={};try{DB=JSON.parse(fs.readFileSync(DBF,"utf8"))}catch(e){}
let st=null;const save=()=>{clearTimeout(st);st=setTimeout(()=>fs.writeFile(DBF,JSON.stringify(DB),()=>{}),300)};
const clean=(col,d)=>{if(col==="users"&&d&&typeof d==="object"){const r=Object.assign({},d);delete r.pw;return r}return d};
const locks={},clients={},BAD=["__proto__","constructor","prototype"];
const P=p=>{const a=String(p).split("/");if(a.length!==2||!a[0]||!a[1]||a.some(x=>BAD.includes(x)))throw new Error("bad_path");return a};
const match=(d,w)=>w.every(([f,op,v])=>{const x=d[f];return op==="=="?x===v:op==="!="?x!==v:op==="array-contains"?Array.isArray(x)&&x.includes(v):op==="in"?Array.isArray(v)&&v.includes(x):false});
function query(q){
  if(BAD.includes(q.col))return [];
  let r=Object.entries(DB[q.col]||{}).filter(([,d])=>match(d,q.w||[])).map(([id,d])=>({id,d}));
  if(q.o&&q.o[0]){const f=q.o[0],s=q.o[1]==="desc"?-1:1;r.sort((a,b)=>((a.d[f]>b.d[f])-(a.d[f]<b.d[f]))*s);if(q.l&&s===1)return r.slice(-q.l)}
  return q.l?r.slice(0,q.l):r;
}
function push(c,sid,s){
  if(!c.res)return;
  let docs;if(s.path){const [col,id]=P(s.path);docs={d:clean(col,(DB[col]||{})[id]??null)}}else docs=query(s).map(x=>({id:x.id,d:clean(s.col,x.d)}));
  c.res.write("data: "+JSON.stringify({sid,docs})+"\n\n");
}
function touch(col,id){for(const c of Object.values(clients))for(const [sid,s] of Object.entries(c.subs))if(s.path?s.path===col+"/"+id:s.col===col)push(c,sid,s)}
const J=(res,o,c=200)=>{res.writeHead(c,{"content-type":"application/json"});res.end(JSON.stringify(o))};
const body=(req,max)=>new Promise((ok,no)=>{const a=[];let n=0;req.on("data",d=>{n+=d.length;if(n>max){no(new Error("too_big"));req.destroy()}else a.push(d)});req.on("end",()=>ok(Buffer.concat(a)));req.on("error",no)});
const SAFE=/^(image|video|audio)\/[\w.+-]+$|^application\/pdf$|^text\/plain$/;
function blob(req,res,id){
  const f=path.join(DIR,"uploads",id);let meta,size;
  try{meta=JSON.parse(fs.readFileSync(f+".json"));size=fs.statSync(f).size}catch(e){res.writeHead(404);return res.end()}
  let s=0,e=size-1;const r=/bytes=(\d*)-(\d*)/.exec(req.headers.range||"");
  const h={"content-type":meta.type,"accept-ranges":"bytes","cache-control":"public,max-age=31536000,immutable","x-content-type-options":"nosniff","content-security-policy":"sandbox; default-src 'none'"};
  if(r){if(r[1])s=+r[1];if(r[2])e=Math.min(+r[2],size-1);if(!r[1]&&r[2]){s=Math.max(0,size-+r[2]);e=size-1}
    if(s>e||s>=size){res.writeHead(416,{"content-range":"bytes */"+size});return res.end()}
    h["content-range"]=`bytes ${s}-${e}/${size}`;h["content-length"]=e-s+1;res.writeHead(206,h)}
  else{h["content-length"]=size;res.writeHead(200,h)}
  fs.createReadStream(f,{start:s,end:e}).pipe(res);
}
const rate={};
async function ai(req,res){
  if(!KEY)return J(res,{error:"no_api_key"},503);
  const ip=req.socket.remoteAddress,m=Math.floor(Date.now()/6e4),k=ip+m;rate[k]=(rate[k]||0)+1;if(rate[k]>20)return J(res,{error:"rate_limited"},429);
  const {prompt}=JSON.parse((await body(req,2e5)).toString());
  const r=await fetch("https://api.anthropic.com/v1/messages",{method:"POST",headers:{"content-type":"application/json","x-api-key":KEY,"anthropic-version":"2023-06-01"},body:JSON.stringify({model:MODEL,max_tokens:2000,messages:[{role:"user",content:String(prompt).slice(0,40000)}]})});
  const j=await r.json();if(!r.ok)return J(res,{error:"ai_"+r.status},502);
  J(res,{text:(j.content||[]).map(x=>x.text||"").join("")});
}
http.createServer(async(req,res)=>{
  try{
    const u=new URL(req.url,"http://x"),p=u.pathname;
    if(req.method==="GET"&&(p==="/"||p==="/index.html")){res.writeHead(200,{"content-type":"text/html; charset=utf-8"});return fs.createReadStream(path.join(__dirname,"index.html")).pipe(res)}
    if(req.method==="GET"&&p.startsWith("/_blob/")){const id=p.slice(7);if(!/^[0-9a-f]{32}$/.test(id)){res.writeHead(404);return res.end()}return blob(req,res,id)}
    if(req.method==="GET"&&p==="/api/stream"){
      const cid=u.searchParams.get("cid")||"";if(!cid)return J(res,{error:"cid"},400);
      res.writeHead(200,{"content-type":"text/event-stream","cache-control":"no-cache","connection":"keep-alive","x-accel-buffering":"no"});
      const c=clients[cid]||(clients[cid]={subs:{}});c.res=res;res.write("retry: 2000\n\n");
      const ka=setInterval(()=>res.write(": ka\n\n"),25000);
      req.on("close",()=>{clearInterval(ka);if(c.res===res){c.res=null;c.gone=Date.now()}});
      for(const [sid,s] of Object.entries(c.subs))push(c,sid,s);return;
    }
    if(req.method!=="POST")return J(res,{error:"not_found"},404);
    if(p==="/api/upload"){
      const buf=await body(req,25e6);let t=String(req.headers["x-type"]||"").split(";")[0];if(!SAFE.test(t))t="application/octet-stream";
      const id=crypto.randomBytes(16).toString("hex"),f=path.join(DIR,"uploads",id);
      fs.writeFileSync(f,buf);fs.writeFileSync(f+".json",JSON.stringify({type:t}));
      return J(res,{id,url:"/_blob/"+id,sizeBytes:buf.length,contentType:t});
    }
    if(p==="/api/ai")return await ai(req,res);
    const b=JSON.parse((await body(req,2e6)).toString()||"{}");
    if(p==="/api/sub"){const c=clients[b.cid]||(clients[b.cid]={subs:{}});const s=b.path?{path:b.path}:{col:String(b.col),w:Array.isArray(b.w)?b.w:[],o:b.o,l:+b.l||0};if(s.path)P(s.path);c.subs[b.sid]=s;push(c,b.sid,s);return J(res,{ok:1})}
    if(p==="/api/unsub"){if(clients[b.cid])delete clients[b.cid].subs[b.sid];return J(res,{ok:1})}
    const [col,id]=P(b.path);
    if(p==="/api/pwcheck"){const ip=req.socket.remoteAddress,k="pw"+ip+Math.floor(Date.now()/6e4);rate[k]=(rate[k]||0)+1;if(rate[k]>10)return J(res,{error:"rate_limited"},429);const u=(DB[col]||{})[id];return J(res,{ok:col==="users"&&!!u&&typeof b.pw==="string"&&u.pw===b.pw})}
    const prot=col==="users"||col==="usernames";
    if(p==="/api/get")return J(res,{data:clean(col,(DB[col]||{})[id]??null)});
    if(p==="/api/set"){if(prot&&(DB[col]||{})[id])return J(res,{error:"exists"},409);(DB[col]=DB[col]||{})[id]=b.data||{};save();touch(col,id);return J(res,{ok:1})}
    if(p==="/api/update"){if(col==="users"&&b.data&&"pw"in b.data)return J(res,{error:"forbidden"},403);const d=(DB[col]||{})[id];if(!d)return J(res,{error:"not_found"},404);Object.assign(d,b.data||{});save();touch(col,id);return J(res,{ok:1})}
    if(p==="/api/delete"){if(prot)return J(res,{error:"forbidden"},403);if(DB[col])delete DB[col][id];save();touch(col,id);return J(res,{ok:1})}
    if(p==="/api/acquire"){const l=locks[b.path],now=Date.now();if(l&&l.exp>now&&l.h!==b.holder)return J(res,{acquired:false});locks[b.path]={h:b.holder,exp:now+Math.min(+b.ttlMs||5000,6e4)};return J(res,{acquired:true})}
    J(res,{error:"not_found"},404);
  }catch(e){try{J(res,{error:String(e.message||e)},400)}catch(x){}}
}).listen(PORT,()=>console.log("Aton: http://localhost:"+PORT));
setInterval(()=>{for(const [k,c] of Object.entries(clients))if(!c.res&&Date.now()-(c.gone||0)>6e5)delete clients[k]},6e4);
