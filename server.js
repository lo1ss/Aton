// Aton v2: сервер. Node.js 18+. Зависимость одна и необязательная: web-push (для push-уведомлений).
// Запуск: ANTHROPIC_API_KEY=sk-ant-... node server.js
// Переменные: PORT, DATA_DIR, AI_MODEL, GOOGLE_CLIENT_ID, APPLE_CLIENT_ID, VAPID_SUBJECT (mailto:вы@почта),
//             VAPID_PUBLIC и VAPID_PRIVATE (необязательно, иначе ключи создаются и хранятся в DATA_DIR/vapid.json).
// ВНИМАНИЕ: это прототип. Вход проверяет сервер (пароль, 2FA, Google/Apple), но прав доступа к чатам по сессиям нет:
// любой клиент может читать и писать базу. Секреты (пароль, 2FA, push) клиентам не отдаются.
const http=require("http"),fs=require("fs"),path=require("path"),crypto=require("crypto");
let wp=null;try{wp=require("web-push")}catch(e){}
const PORT=process.env.PORT||3000,DIR=process.env.DATA_DIR||path.join(__dirname,"data"),KEY=process.env.ANTHROPIC_API_KEY,MODEL=process.env.AI_MODEL||"claude-sonnet-5-5";
const GID=process.env.GOOGLE_CLIENT_ID||"",AID=process.env.APPLE_CLIENT_ID||"";
const GJWKS=process.env.GOOGLE_JWKS_URL||"https://www.googleapis.com/oauth2/v3/certs",AJWKS=process.env.APPLE_JWKS_URL||"https://appleid.apple.com/auth/keys";
const IDX=path.join(__dirname,"index.html");
fs.mkdirSync(path.join(DIR,"uploads"),{recursive:true});
const DBF=path.join(DIR,"db.json");let DB={};try{DB=JSON.parse(fs.readFileSync(DBF,"utf8"))}catch(e){}
let st=null;const save=()=>{clearTimeout(st);st=setTimeout(()=>fs.writeFile(DBF,JSON.stringify(DB),()=>{}),300)};
// Секреты хранятся отдельно от базы и не доступны через /api/get: 2FA и push-подписки.
const SECF=path.join(DIR,"sec.json");let SEC={tfa:{},push:{}};try{SEC=Object.assign(SEC,JSON.parse(fs.readFileSync(SECF,"utf8")))}catch(e){}
let st2=null;const saveSec=()=>{clearTimeout(st2);st2=setTimeout(()=>fs.writeFile(SECF,JSON.stringify(SEC),()=>{}),300)};
let VAPID=null;
if(wp){
  const vf=path.join(DIR,"vapid.json");
  if(process.env.VAPID_PUBLIC&&process.env.VAPID_PRIVATE)VAPID={publicKey:process.env.VAPID_PUBLIC,privateKey:process.env.VAPID_PRIVATE};
  else{try{VAPID=JSON.parse(fs.readFileSync(vf,"utf8"))}catch(e){}}
  if(!VAPID){VAPID=wp.generateVAPIDKeys();try{fs.writeFileSync(vf,JSON.stringify(VAPID))}catch(e){}}
  wp.setVapidDetails(process.env.VAPID_SUBJECT||"mailto:admin@example.com",VAPID.publicKey,VAPID.privateKey);
}
const HIDE=["pw","em"];
const clean=(col,d)=>{if(col==="users"&&d&&typeof d==="object"){const r=Object.assign({},d);HIDE.forEach(k=>delete r[k]);return r}return d};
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
const J=(res,o,c=200)=>{res.writeHead(c,{"content-type":"application/json","cache-control":"no-store"});res.end(JSON.stringify(o))};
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
const limit=(k,n)=>{const m=k+Math.floor(Date.now()/6e4);rate[m]=(rate[m]||0)+1;return rate[m]>n};
async function ai(req,res){
  if(!KEY)return J(res,{error:"no_api_key"},503);
  if(limit("ai"+req.socket.remoteAddress,20))return J(res,{error:"rate_limited"},429);
  const {prompt}=JSON.parse((await body(req,2e5)).toString());
  const r=await fetch("https://api.anthropic.com/v1/messages",{method:"POST",headers:{"content-type":"application/json","x-api-key":KEY,"anthropic-version":"2023-06-01"},body:JSON.stringify({model:MODEL,max_tokens:2000,messages:[{role:"user",content:String(prompt).slice(0,40000)}]})});
  const j=await r.json();if(!r.ok)return J(res,{error:"ai_"+r.status},502);
  J(res,{text:(j.content||[]).map(x=>x.text||"").join("")});
}
// ---------- 2FA (TOTP, RFC 6238) ----------
const B32="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32(buf){let bits=0,v=0,o="";for(const x of buf){v=(v<<8)|x;bits+=8;while(bits>=5){o+=B32[(v>>>(bits-5))&31];bits-=5}}if(bits>0)o+=B32[(v<<(5-bits))&31];return o}
function unb32(s){let bits=0,v=0;const o=[];for(const c of s){const i=B32.indexOf(c);if(i<0)continue;v=(v<<5)|i;bits+=5;if(bits>=8){o.push((v>>>(bits-8))&255);bits-=8}}return Buffer.from(o)}
function hotp(sec,c){const b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(c));const h=crypto.createHmac("sha1",unb32(sec)).update(b).digest(),o=h[19]&15;return String((((h[o]&127)<<24)|(h[o+1]<<16)|(h[o+2]<<8)|h[o+3])%1e6).padStart(6,"0")}
function totpOk(t,code,burn){code=String(code||"").replace(/\s/g,"");if(!t||!/^\d{6}$/.test(code))return false;const c=Math.floor(Date.now()/3e4);
  for(let d=-1;d<=1;d++){const s=c+d;if(hotp(t.s,s)===code){if(burn){if(s<=(t.last||0))return false;t.last=s;saveSec()}return true}}return false}
// ---------- Google / Apple (проверка ID-токена, RS256) ----------
const jw={};
async function jkeys(url){const c=jw[url];if(c&&Date.now()-c.t<36e5)return c.k;const j=await(await fetch(url)).json();jw[url]={t:Date.now(),k:j.keys||[]};return jw[url].k}
async function vjwt(tok,url,iss,aud){
  const [h,p,s]=tok.split(".");if(!s)throw new Error("jwt");
  const hd=JSON.parse(Buffer.from(h,"base64url")),pl=JSON.parse(Buffer.from(p,"base64url"));
  if(hd.alg!=="RS256")throw new Error("alg");
  const k=(await jkeys(url)).find(x=>x.kid===hd.kid);if(!k)throw new Error("kid");
  const ok=crypto.verify("RSA-SHA256",Buffer.from(h+"."+p),crypto.createPublicKey({key:k,format:"jwk"}),Buffer.from(s,"base64url"));
  if(!ok||!iss.includes(pl.iss)||pl.aud!==aud||!pl.sub||pl.exp*1e3<Date.now())throw new Error("claims");
  return pl;
}
const tickets={};
const COLS=["#5e5ce6","#ff2d9a","#30b45a","#ff9f0a","#ff6a3d","#32ade6"];
// ---------- Push ----------
function sendPush(uid,pl){
  if(!wp)return;const l=SEC.push[uid];if(!l||!l.length)return;
  for(const x of l.slice()){
    const data=JSON.stringify(x.prv?pl:Object.assign({},pl,{body:"Новое сообщение"}));
    wp.sendNotification(x.s,data,{TTL:3600,urgency:"high"}).catch(e=>{if(e&&(e.statusCode===404||e.statusCode===410)){SEC.push[uid]=(SEC.push[uid]||[]).filter(y=>y!==x);saveSec()}});
  }
}
const SW=`self.addEventListener("install",()=>self.skipWaiting());
self.addEventListener("activate",e=>e.waitUntil(self.clients.claim()));
self.addEventListener("push",e=>{let d={};try{d=e.data.json()}catch(x){d={title:"Aton",body:"Новое сообщение"}}
 e.waitUntil(self.clients.matchAll({type:"window",includeUncontrolled:true}).then(l=>{const vis=l.some(c=>c.visibilityState==="visible");
  return self.registration.showNotification(d.title||"Aton",{body:d.body||"",tag:d.tag||"aton",renotify:true,icon:"/icon.png",badge:"/icon.png",data:{c:d.c},silent:vis}).then(()=>vis?new Promise(r=>setTimeout(r,1200)).then(()=>self.registration.getNotifications({tag:d.tag||"aton"})).then(n=>n.forEach(x=>x.close())):0)}))});
self.addEventListener("notificationclick",e=>{e.notification.close();const c=e.notification.data&&e.notification.data.c;
 e.waitUntil(self.clients.matchAll({type:"window",includeUncontrolled:true}).then(l=>{if(l.length){l[0].focus();l[0].postMessage({open:c});return}return self.clients.openWindow("/"+(c?"?c="+encodeURIComponent(c):""))}))});`;
let VER={m:0,v:""};
function ver(){try{const m=fs.statSync(IDX).mtimeMs;if(m!==VER.m)VER={m,v:crypto.createHash("sha1").update(fs.readFileSync(IDX)).digest("hex").slice(0,12)}}catch(e){}return VER.v}
let ICON=null;try{const m=/rel="apple-touch-icon" href="data:image\/png;base64,([^"]+)"/.exec(fs.readFileSync(IDX,"utf8"));if(m)ICON=Buffer.from(m[1],"base64")}catch(e){}
const MANIFEST=JSON.stringify({name:"Aton",short_name:"Aton",start_url:"/",scope:"/",display:"standalone",background_color:"#0b0c12",theme_color:"#0b0c12",icons:[{src:"/icon.png",sizes:"180x180",type:"image/png",purpose:"any"}]});
http.createServer(async(req,res)=>{
  try{
    const u=new URL(req.url,"http://x"),p=u.pathname;
    if(req.method==="GET"&&(p==="/"||p==="/index.html")){res.writeHead(200,{"content-type":"text/html; charset=utf-8","cache-control":"no-cache"});return fs.createReadStream(IDX).pipe(res)}
    if(req.method==="GET"&&p==="/sw.js"){res.writeHead(200,{"content-type":"application/javascript","cache-control":"no-cache","service-worker-allowed":"/"});return res.end(SW)}
    if(req.method==="GET"&&p==="/manifest.webmanifest"){res.writeHead(200,{"content-type":"application/manifest+json","cache-control":"no-cache"});return res.end(MANIFEST)}
    if(req.method==="GET"&&p==="/icon.png"){if(!ICON){res.writeHead(404);return res.end()}res.writeHead(200,{"content-type":"image/png","cache-control":"public,max-age=86400"});return res.end(ICON)}
    if(req.method==="GET"&&p==="/.well-known/apple-developer-domain-association.txt"){try{const t=fs.readFileSync(path.join(__dirname,"apple-developer-domain-association.txt"));res.writeHead(200,{"content-type":"text/plain"});return res.end(t)}catch(e){res.writeHead(404);return res.end()}}
    if(req.method==="GET"&&p==="/api/version")return J(res,{v:ver()});
    if(req.method==="GET"&&p==="/api/config")return J(res,{google:GID||null,apple:AID||null,vapid:VAPID?VAPID.publicKey:null});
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
    // --- вход через Google / Apple ---
    if(p==="/api/oauth"){
      if(limit("oa"+req.socket.remoteAddress,20))return J(res,{error:"rate_limited"},429);
      const prov=b.provider,tok=String(b.token||"");let pl;
      try{
        if(prov==="google"){if(!GID)throw 0;pl=await vjwt(tok,GJWKS,["https://accounts.google.com","accounts.google.com"],GID);if(pl.email_verified!==true&&pl.email_verified!=="true")throw 0}
        else if(prov==="apple"){if(!AID)throw 0;pl=await vjwt(tok,AJWKS,["https://appleid.apple.com"],AID)}
        else throw 0;
      }catch(e){return J(res,{error:"bad_token"},401)}
      const uid="o"+crypto.createHash("sha256").update(prov+":"+pl.sub).digest("hex").slice(0,29),us=(DB.users||{})[uid];
      if(us){
        const t=SEC.tfa[uid];
        if(t&&t.on){if(!b.code)return J(res,{need2fa:true});if(!totpOk(t,b.code,true))return J(res,{bad2fa:true})}
        return J(res,{ok:true,id:uid,user:clean("users",us),pwh:us.pw});
      }
      const tk=crypto.randomBytes(16).toString("hex");tickets[tk]={uid,prov,exp:Date.now()+6e5};
      return J(res,{ticket:tk,name:String(b.name||pl.name||"").slice(0,24)});
    }
    if(p==="/api/oauth/register"){
      const t=tickets[b.ticket];if(!t||t.exp<Date.now())return J(res,{error:"ticket"},400);
      const un=String(b.un||"").toLowerCase(),nm=String(b.name||"").trim().slice(0,24);
      if(!/^[a-z0-9_]{3,20}$/.test(un)||!nm)return J(res,{error:"bad_input"},400);
      if((DB.usernames||{})[un])return J(res,{error:"taken"},409);
      if((DB.users||{})[t.uid])return J(res,{error:"exists"},409);
      const pw=crypto.randomBytes(32).toString("hex"),doc={name:nm,un,color:COLS[crypto.randomInt(COLS.length)],bd:String(b.bd||"").slice(0,10),pw,ts:Date.now(),prov:t.prov};
      (DB.usernames=DB.usernames||{})[un]={uid:t.uid};(DB.users=DB.users||{})[t.uid]=doc;delete tickets[b.ticket];save();touch("users",t.uid);touch("usernames",un);
      return J(res,{ok:true,id:t.uid,user:clean("users",doc),pwh:pw});
    }
    // --- push-подписка ---
    if(p==="/api/pushsub"){
      const us=(DB.users||{})[String(b.uid)];
      if(!us||us.pw!==b.pw||!b.sub||!/^https:\/\//.test(String(b.sub.endpoint)))return J(res,{error:"forbidden"},403);
      const l=(SEC.push[b.uid]||[]).filter(x=>x.s.endpoint!==b.sub.endpoint);
      if(b.on!==false)l.push({s:b.sub,prv:b.prv!==false});
      SEC.push[b.uid]=l.slice(-5);saveSec();return J(res,{ok:1,push:!!wp});
    }
    const [col,id]=P(b.path);
    if(p==="/api/pwcheck"){
      if(limit("pw"+req.socket.remoteAddress,10)||limit("pu"+id,15))return J(res,{error:"rate_limited"},429);
      const us=(DB.users||{})[id];
      if(!(col==="users"&&!!us&&typeof b.pw==="string"&&us.pw===b.pw))return J(res,{ok:false});
      const t=SEC.tfa[id];
      if(t&&t.on){if(!b.code)return J(res,{ok:false,need2fa:true});if(!totpOk(t,b.code,true))return J(res,{ok:false,bad2fa:true})}
      return J(res,{ok:true});
    }
    if(p==="/api/totp"){
      if(limit("tp"+id,20))return J(res,{error:"rate_limited"},429);
      const us=(DB.users||{})[id];if(!(col==="users"&&us&&typeof b.pw==="string"&&us.pw===b.pw))return J(res,{ok:false});
      const t=SEC.tfa[id];
      if(b.op==="status")return J(res,{ok:true,on:!!(t&&t.on)});
      if(b.op==="new"){if(t&&t.on)return J(res,{ok:false,error:"already_on"});const s=b32(crypto.randomBytes(20));SEC.tfa[id]={s,on:false};saveSec();return J(res,{ok:true,secret:s,uri:"otpauth://totp/Aton:"+encodeURIComponent(us.un||id)+"?secret="+s+"&issuer=Aton"})}
      if(b.op==="on"){if(t&&!t.on&&totpOk(t,b.code,false)){t.on=true;saveSec();return J(res,{ok:true})}return J(res,{ok:false})}
      if(b.op==="off"){if(t&&t.on&&totpOk(t,b.code,true)){delete SEC.tfa[id];saveSec();return J(res,{ok:true})}return J(res,{ok:false})}
      return J(res,{ok:false});
    }
    const prot=col==="users"||col==="usernames";
    if(p==="/api/get")return J(res,{data:clean(col,(DB[col]||{})[id]??null)});
    if(p==="/api/set"){
      if(prot&&(DB[col]||{})[id])return J(res,{error:"exists"},409);
      (DB[col]=DB[col]||{})[id]=b.data||{};save();touch(col,id);
      const d=b.data||{};
      if(col==="calls"&&d.st==="ring"&&d.to){const f=(DB.users||{})[d.from];sendPush(d.to,{title:"📞 Входящий звонок",body:f?f.name:"Aton",tag:"call-"+id,c:id})}
      return J(res,{ok:1});
    }
    if(p==="/api/update"){
      if(col==="users"&&b.data&&("pw" in b.data||"em" in b.data||"prov" in b.data))return J(res,{error:"forbidden"},403);
      const d=(DB[col]||{})[id];if(!d)return J(res,{error:"not_found"},404);
      Object.assign(d,b.data||{});save();touch(col,id);
      const lm=b.data&&b.data.lm;
      if(col==="chats"&&lm&&typeof lm==="object"&&Array.isArray(d.m)){
        const title=d.k==="dm"?lm.n:(d.name||"Чат")+" · "+lm.n;
        d.m.forEach(uid=>{if(uid!==lm.u)sendPush(uid,{title,body:String(lm.t||"Новое сообщение").slice(0,140),tag:id,c:id})});
      }
      return J(res,{ok:1});
    }
    if(p==="/api/delete"){if(prot)return J(res,{error:"forbidden"},403);if(DB[col])delete DB[col][id];save();touch(col,id);return J(res,{ok:1})}
    if(p==="/api/acquire"){const l=locks[b.path],now=Date.now();if(l&&l.exp>now&&l.h!==b.holder)return J(res,{acquired:false});locks[b.path]={h:b.holder,exp:now+Math.min(+b.ttlMs||5000,6e4)};return J(res,{acquired:true})}
    J(res,{error:"not_found"},404);
  }catch(e){try{J(res,{error:String(e.message||e)},400)}catch(x){}}
}).listen(PORT,()=>console.log("Aton: http://localhost:"+PORT+(wp?" (push включён)":" (push выключен: npm install)")));
setInterval(()=>{for(const [k,c] of Object.entries(clients))if(!c.res&&Date.now()-(c.gone||0)>6e5)delete clients[k];for(const k of Object.keys(rate))if(+k.slice(-8)<Math.floor(Date.now()/6e4)-2)delete rate[k];for(const [k,t] of Object.entries(tickets))if(t.exp<Date.now())delete tickets[k]},6e4);
