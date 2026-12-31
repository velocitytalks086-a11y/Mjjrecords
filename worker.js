// MJJ RECORDS API on Cloudflare Workers + D1 (+ R2 for files)
const ADMIN_EMAIL='admin@mjjrecords.com',MOD_EMAIL='mod@mjjrecords.com';
const CORS={'access-control-allow-origin':'*','access-control-allow-headers':'authorization,content-type,range','access-control-allow-methods':'GET,POST,PUT,HEAD,OPTIONS','access-control-expose-headers':'content-length,content-range,accept-ranges,etag'};
const enc=new TextEncoder(),dec=new TextDecoder();
const b64u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const ub64u=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const hmac=async(k,d)=>crypto.subtle.sign('HMAC',await crypto.subtle.importKey('raw',enc.encode(k),{name:'HMAC',hash:'SHA-256'},false,['sign']),enc.encode(d));
const signJwt=async(env,p)=>{const h=b64u(enc.encode('{"alg":"HS256","typ":"JWT"}')),b=b64u(enc.encode(JSON.stringify(p)));return h+'.'+b+'.'+b64u(await hmac(env.JWT_SECRET,h+'.'+b))};
const verifyJwt=async(env,t)=>{try{const [h,b,s]=t.split('.');if(b64u(await hmac(env.JWT_SECRET,h+'.'+b))!==s)return null;const p=JSON.parse(dec.decode(ub64u(b)));return p.exp>Date.now()/1000?p:null}catch(e){return null}};
const sha=async s=>[...new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(s)))].map(x=>x.toString(16).padStart(2,'0')).join('');
const same=async(a,b)=>!!b&&(await sha(String(a||'')))===(await sha(String(b)));
const pbk=async(pw,salt,it)=>new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt,iterations:it},await crypto.subtle.importKey('raw',enc.encode(pw),'PBKDF2',false,['deriveBits']),256));
const hashPw=async pw=>{const s=crypto.getRandomValues(new Uint8Array(16));return 'pbkdf2$10000$'+b64u(s)+'$'+b64u(await pbk(pw,s,10000))};
const checkPw=async(pw,h)=>{const p=String(h).split('$');return p[0]==='pbkdf2'&&b64u(await pbk(pw,ub64u(p[2]),+p[1]))===p[3]};
const json=(d,s=200)=>new Response(JSON.stringify(d),{status:s,headers:{...CORS,'content-type':'application/json','cache-control':'no-store'}});
const err=(m,s=400)=>json({error:{message:m}},s);
const uid=()=>crypto.randomUUID(),now=()=>new Date().toISOString(),today=()=>now().slice(0,10),ago=s=>new Date(Date.now()-s*1000).toISOString();
const D=s=>String(s||'').slice(0,80),N=(v,d)=>(v===undefined||v===null||v==='')?d:(parseInt(v)||0);
const all=async(env,sql,...a)=>(await env.DB.prepare(sql).bind(...a.map(x=>x===undefined?null:x)).all()).results||[];
const one=async(env,sql,...a)=>(await all(env,sql,...a))[0]||null;
const run=(env,sql,...a)=>env.DB.prepare(sql).bind(...a.map(x=>x===undefined?null:x)).run();
const cfgAll=async env=>Object.fromEntries((await all(env,'select key,value from site')).map(r=>[r.key,r.value]));
const DISC=/^[A-Za-z0-9_.#]{2,40}$/;

/* ---------- tables, columns and who may touch them ---------- */
const TB={site:['key','value'],news:['id','title','body','image','media','created_at'],shows:['id','title','description','cover','media','playlist','playlist_id','pos','created_at'],photos:['id','url','caption','folder','thumb','created_at'],respects:['id','name','message','created_at'],
 codes:['id','code','message','link','image','max_claims','claim_count','active','created_at'],claims:['id','code_id','device','discord','created_at'],advent_days:['day','title','message','image','link','kind','qr_text'],
 advent_accounts:['id','discord','device','created_at'],advent_claims:['id','day','account_id','device','created_at'],suggestions:['id','discord','body','status','device','created_at','closed_at'],
 bucks_ledger:['id','account_id','kind','amount','ref','note','created_at'],bucks_items:['id','title','description','image','price','stock','per_user','kind','message','link','qr_text','active','sort','created_at'],
 bucks_orders:['id','account_id','item_id','title','price','reward','created_at'],bucks_balances:['id','discord','created_at','balance']};
const PK={site:'key',advent_days:'day'},BOOL=['active'],JS=['reward'];
const REL={advent_claims:{advent_accounts:'account_id'},bucks_orders:{advent_accounts:'account_id'}};
const MAP={news:'news',shows:'shows',photos:'photos',respects:'respects',codes:'codes',claims:'codes',advent_days:'advent',advent_claims:'advent',bucks_items:'bucks'};
function can(role,mods,t,op){const PUB=['site','news','shows','photos','respects'];if(op==='select'&&PUB.includes(t))return true;if(role==='admin')return t!=='bucks_balances'||op==='select';
 if(t==='respects'&&op==='insert')return true;const M=role==='mod',m=k=>M&&mods.includes(k);
 if(MAP[t])return m(MAP[t]);if(t==='suggestions')return M&&(op==='select'||op==='update');
 if(t==='advent_accounts')return op==='select'&&(m('advent')||m('bucks'));if(['bucks_orders','bucks_ledger','bucks_balances'].includes(t))return op==='select'&&m('bucks');return false}
const fix=(t,r)=>{for(const c of BOOL)if(c in r)r[c]=!!r[c];for(const c of JS)if(c in r&&typeof r[c]==='string'){try{r[c]=JSON.parse(r[c])}catch(e){}}return r};
const toDb=v=>v===true?1:v===false?0:(v&&typeof v==='object')?JSON.stringify(v):v;

async function table(env,b,auth){const t=b.table,cols=TB[t];if(!cols)return err('Unknown table');const op=b.op,op2=op==='upsert'?'insert':op;
 if(!['select','insert','upsert','update','delete'].includes(op))return err('Bad operation');
 if(!can(auth.role,auth.mods,t,op2))return err('permission denied for table '+t,403);
 const where=[],args=[];for(const f of b.filters||[]){if(!cols.includes(f.c))return err('Bad filter');const o=f.o;
  if(o==='in'){const v=Array.isArray(f.v)?f.v:[];if(!v.length){where.push('0');continue}where.push(`${f.c} IN (${v.map(()=>'?').join(',')})`);args.push(...v.map(toDb))}
  else if(o==='is'){where.push(`${f.c} IS ${f.v===null?'NULL':'NOT NULL'}`)}
  else{const m={eq:'=',neq:'<>',gt:'>',gte:'>=',lt:'<',lte:'<='}[o];if(!m)return err('Bad filter');where.push(`${f.c} ${m} ?`);args.push(toDb(f.v))}}
 const W=where.length?' WHERE '+where.join(' AND '):'';
 const sel=async()=>{let sc='*',rels=[];if(b.columns&&b.columns!=='*'){const parts=[];let d=0,cur='';for(const ch of b.columns){if(ch==='(')d++;if(ch===')')d--;if(ch===','&&!d){parts.push(cur);cur=''}else cur+=ch}parts.push(cur);const own=[];for(let p of parts){p=p.trim();const m=/^(\w+)\((.*)\)$/.exec(p);if(m){if(REL[t]&&REL[t][m[1]])rels.push([m[1],m[2].split(',').map(x=>x.trim())])}else if(p==='*')own.push(...cols);else if(cols.includes(p))own.push(p)}sc=[...new Set(own.length?own:cols)].join(',')}else sc=cols.join(',');
  let sql=`SELECT ${sc} FROM ${t}${W}`;const ord=(b.order||[]).filter(o=>cols.includes(o.c));if(ord.length)sql+=' ORDER BY '+ord.map(o=>o.c+(o.asc===false?' DESC':' ASC')).join(',');
  if(b.limit)sql+=' LIMIT '+Math.min(1000,Math.max(1,parseInt(b.limit)||1000));let rows=(await all(env,sql,...args)).map(r=>fix(t,r));
  for(const [rel,rc] of rels){const fk=REL[t][rel],ids=[...new Set(rows.map(r=>r[fk]).filter(Boolean))];let map={};if(ids.length){const ac=['id',...rc.filter(c=>TB[rel].includes(c)&&c!=='id')];for(const x of await all(env,`SELECT ${ac.join(',')} FROM ${rel} WHERE id IN (${ids.map(()=>'?').join(',')})`,...ids))map[x.id]=x}for(const r of rows){const x=map[r[fk]];if(x){const o={};for(const c of rc)if(c in x)o[c]=x[c];r[rel]=o}else r[rel]=null}}return rows};
 if(op==='select')return json({data:await sel()});
 if(op==='delete'){if(!where.length)return err('A filter is required');const rows=b.returning?await sel():null;await run(env,`DELETE FROM ${t}${W}`,...args);return json({data:rows})}
 if(op==='update'){if(!where.length)return err('A filter is required');let v=b.values||{};const ok=t==='suggestions'?['status','closed_at']:cols.filter(c=>c!==(PK[t]||'id'));const sets=Object.keys(v).filter(c=>ok.includes(c));if(!sets.length)return err('Nothing to update');
  await run(env,`UPDATE ${t} SET ${sets.map(c=>c+'=?').join(',')}${W}`,...sets.map(c=>toDb(v[c])),...args);return json({data:b.returning?await sel():null})}
 // insert / upsert
 let rows=Array.isArray(b.values)?b.values:[b.values||{}],out=[],pk=PK[t]||'id';
 for(let v of rows){const r={};for(const c of cols)if(v[c]!==undefined)r[c]=toDb(v[c]);
  if(t==='respects'&&auth.role!=='admin'){r.message=String(r.message||'').trim().slice(0,280);r.name=String(r.name||'').trim().slice(0,40);if(!r.message)return err('Write a message first')}
  if(pk==='id'&&!r.id)r.id=uid();if(cols.includes('created_at')&&!r.created_at)r.created_at=now();if(t==='respects'&&auth.role!=='admin')r.created_at=now();
  const ks=Object.keys(r);let sql=`INSERT INTO ${t}(${ks.join(',')}) VALUES(${ks.map(()=>'?').join(',')})`;
  if(op==='upsert'){const up=ks.filter(k=>k!==pk);sql+=up.length?` ON CONFLICT(${pk}) DO UPDATE SET ${up.map(k=>k+'=excluded.'+k).join(',')}`:` ON CONFLICT(${pk}) DO NOTHING`}
  try{await run(env,sql,...ks.map(k=>r[k]))}catch(e){return err(String(e.message).includes('UNIQUE')?'duplicate key value violates unique constraint':e.message)}out.push(r[pk])}
 return json({data:b.returning?await all(env,`SELECT ${cols.join(',')} FROM ${t} WHERE ${pk} IN (${out.map(()=>'?').join(',')})`,...out).then(x=>x.map(r=>fix(t,r))):null})}

/* ---------- MJ Bucks helpers ---------- */
const DEF={start:100,daily:5,suggest:20,tribute:10,watch:10,advent:15,redeem:10};
async function accOf(env,tok){if(!tok)return null;return one(env,'select id,discord from advent_accounts where token_hash=?',await sha(String(tok)))}
async function credit(env,c,acc,kind,ref){if(!acc||c.bk_on!=='1')return 0;const amt=N(c['bk_'+kind],DEF[kind]||0);if(amt<=0)return 0;
 if(await one(env,'select 1 x from bucks_ledger where account_id=? and kind=? and ref=?',acc,kind,ref))return 0;let give=amt;
 if(kind!=='start'){const cap=N(c.bk_cap,0);if(cap>0){const s=await one(env,"select coalesce(sum(amount),0) s from bucks_ledger where account_id=? and kind in ('daily','suggest','tribute','watch','advent','redeem') and substr(created_at,1,10)=?",acc,today());give=Math.min(amt,cap-s.s);if(give<=0)return 0}}
 try{await run(env,'insert into bucks_ledger(id,account_id,kind,amount,ref,created_at) values(?,?,?,?,?,?)',uid(),acc,kind,give,ref,now())}catch(e){return 0}return give}
const balOf=async(env,acc)=>(await one(env,'select coalesce(sum(amount),0) s from bucks_ledger where account_id=?',acc)).s;

/* ---------- RPC functions ---------- */
const RPC={
async redeem_code(env,a){const dev=D(a.p_device),disc=String(a.p_discord||'').trim().replace(/^@/,'');if(dev.length<8)return {ok:false,error:'device'};if(!DISC.test(disc))return {ok:false,error:'discord'};
 if((await one(env,'select count(*) n from redeem_log where device=? and ok=0 and ts>?',dev,ago(600))).n>=8)return {ok:false,error:'too_many'};
 const c=await one(env,'select * from codes where lower(code)=lower(?)',String(a.p_code||'').trim());
 if(!c||!c.active){await run(env,'insert into redeem_log(device,ok) values(?,0)',dev);return {ok:false,error:'invalid'}}
 if(await one(env,'select 1 x from claims where code_id=? and device=?',c.id,dev))return {ok:false,error:'already'};
 if(await one(env,'select 1 x from claims where code_id=? and lower(discord)=lower(?)',c.id,disc))return {ok:false,error:'discord_used'};
 const r=await run(env,'update codes set claim_count=claim_count+1 where id=? and (max_claims is null or claim_count<max_claims)',c.id);if(!r.meta.changes)return {ok:false,error:'ended'};
 try{await run(env,'insert into claims(id,code_id,device,discord,created_at) values(?,?,?,?,?)',uid(),c.id,dev,disc,now())}catch(e){await run(env,'update codes set claim_count=claim_count-1 where id=?',c.id);return {ok:false,error:'already'}}
 await run(env,'insert into redeem_log(device,ok) values(?,1)',dev);return {ok:true,message:c.message,link:c.link,image:c.image}},
async premiere_publish(env){const c=await cfgAll(env),url=c.pm_url||'',dt=c.cd_date||'';if(c.pm_on!=='1'||!url||!dt||c.pm_published===url+'|'+dt)return false;const t=Date.parse(dt);if(isNaN(t))return false;
 const img=/\.(png|jpe?g|gif|webp|avif|bmp|svg)(\?|$)/i.test(url);let secs=parseInt(c.pm_len)||0;if(secs<=0)secs=img?15:7200;if(Date.now()<t+(secs+5)*1000)return false;
 const r=await run(env,"insert into site(key,value) values('pm_published',?) on conflict(key) do update set value=excluded.value where site.value<>excluded.value",url+'|'+dt);if(!r.meta.changes)return false;
 await run(env,'insert into news(id,title,body,image,media,created_at) values(?,?,?,?,?,?)',uid(),c.pm_title||'Premiere','Missed the premiere? Watch it here.',img?url:'',img?'':url,now());return true},
async submit_suggestion(env,a){const disc=String(a.p_discord||'').trim().replace(/^@/,''),txt=String(a.p_text||'').trim(),dev=D(a.p_device);if(dev.length<8)return {ok:false,error:'device'};if(!DISC.test(disc))return {ok:false,error:'discord'};if(txt.length<5||txt.length>1000)return {ok:false,error:'text'};
 if((await one(env,'select count(*) n from suggestions where device=? and created_at>?',dev,ago(3600))).n>=3)return {ok:false,error:'too_many'};
 const id=uid();await run(env,'insert into suggestions(id,discord,body,device,created_at) values(?,?,?,?,?)',id,disc,txt,dev,now());
 const acc=await accOf(env,a.p_token);return {ok:true,earned:acc?await credit(env,await cfgAll(env),acc.id,'suggest',id):0}},
async adv_register(env,a){const disc=String(a.p_discord||'').trim().replace(/^@/,''),dev=D(a.p_device),pw=String(a.p_pass||'');if(dev.length<8)return {ok:false,error:'device'};if(!DISC.test(disc))return {ok:false,error:'discord'};if(pw.length<4||pw.length>64)return {ok:false,error:'pass'};
 if(await one(env,'select 1 x from advent_accounts where device=?',dev))return {ok:false,error:'has_account'};if(await one(env,'select 1 x from advent_accounts where lower(discord)=lower(?)',disc))return {ok:false,error:'taken'};
 const tok=(uid()+uid()).replace(/-/g,''),id=uid();await run(env,'insert into advent_accounts(id,discord,pass_hash,token_hash,device,created_at) values(?,?,?,?,?,?)',id,disc,await hashPw(pw),await sha(tok),dev,now());
 await run(env,'update advent_claims set account_id=? where device=? and account_id is null',id,dev);await credit(env,await cfgAll(env),id,'start','start');return {ok:true,token:tok,discord:disc}},
async adv_signin(env,a){const disc=String(a.p_discord||'').trim().replace(/^@/,''),dev=D(a.p_device);if(dev.length<8)return {ok:false,error:'device'};
 if((await one(env,'select count(*) n from redeem_log where device=? and ok=0 and ts>?',dev,ago(600))).n>=8)return {ok:false,error:'too_many'};
 const x=await one(env,'select * from advent_accounts where lower(discord)=lower(?)',disc);if(!x||!(await checkPw(String(a.p_pass||''),x.pass_hash))){await run(env,'insert into redeem_log(device,ok) values(?,0)',dev);return {ok:false,error:'invalid'}}
 const tok=(uid()+uid()).replace(/-/g,'');await run(env,'update advent_accounts set token_hash=?,device=? where id=?',await sha(tok),dev,x.id);return {ok:true,token:tok,discord:x.discord}},
async adv_state(env,a){const dev=D(a.p_device),acc=await accOf(env,a.p_token);
 const rows=await all(env,'select c.day,c.created_at at,d.title,d.message,d.image,d.link,d.kind,d.qr_text from advent_claims c left join advent_days d on d.day=c.day where c.device=? or (? is not null and c.account_id=?) order by c.day',dev,acc?acc.id:null,acc?acc.id:null);
 return {account:acc?acc.discord:null,opened:rows.map(r=>({day:r.day,at:r.at,prize:{title:r.title,message:r.message,image:r.image,link:r.link,kind:r.kind,qr_text:r.qr_text}}))}},
async adv_open(env,a){const dev=D(a.p_device),day=parseInt(a.p_day),acc=await accOf(env,a.p_token),c=await cfgAll(env);if(dev.length<8||!(day>=1&&day<=25))return {ok:false,error:'invalid'};if(c.adv_on!=='1')return {ok:false,error:'off'};
 const d=await one(env,'select * from advent_days where day=?',day);if(!d||!(d.title||d.message||d.image||d.link||d.qr_text))return {ok:false,error:'empty'};
 const prize={day:d.day,title:d.title,message:d.message,image:d.image,link:d.link,kind:d.kind,qr_text:d.qr_text},aid=acc?acc.id:null;
 if(await one(env,'select 1 x from advent_claims where day=? and (device=? or (? is not null and account_id=?))',day,dev,aid,aid))return {ok:true,already:true,prize};
 if(c.adv_need==='1'&&!acc)return {ok:false,error:'need_account'};
 const m=/^(\d{4})-(\d{2})-(\d{2})/.exec(c.adv_start||''),yr=new Date().getUTCFullYear(),sd=m?Date.UTC(+m[1],+m[2]-1,+m[3]):Date.UTC(yr,11,1),dd=Date.UTC(...today().split('-').map((x,i)=>i===1?x-1:+x));
 if(c.adv_lock!=='0'&&dd<sd+(day-1)*86400000)return {ok:false,error:'locked',date:new Date(sd+(day-1)*86400000).toISOString().slice(0,10)};
 const per=N(c.adv_perday,1),tot=N(c.adv_total,0),own='(device=? or (? is not null and account_id=?))';
 if(per>0&&(await one(env,`select count(*) n from advent_claims where ${own} and substr(created_at,1,10)=?`,dev,aid,aid,today())).n>=per)return {ok:false,error:'limit_day'};
 if(tot>0&&(await one(env,`select count(*) n from advent_claims where ${own}`,dev,aid,aid)).n>=tot)return {ok:false,error:'limit_total'};
 try{await run(env,'insert into advent_claims(id,day,account_id,device,created_at) values(?,?,?,?,?)',uid(),day,aid,dev,now())}catch(e){return {ok:true,already:true,prize}}
 return {ok:true,prize,earned:await credit(env,c,aid,'advent',String(day))}},
async bk_state(env,a){const acc=await accOf(env,a.p_token),c=await cfgAll(env);let bal=0;if(acc){await credit(env,c,acc.id,'start','start');bal=await balOf(env,acc.id)}
 const items=(await all(env,'select * from bucks_items where active=1 order by sort,price,created_at')),out=[];
 for(const i of items){const sold=(await one(env,'select count(*) n from bucks_orders where item_id=?',i.id)).n,mine=acc?(await one(env,'select count(*) n from bucks_orders where item_id=? and account_id=?',i.id,acc.id)).n:0;
  out.push({id:i.id,title:i.title,description:i.description,image:i.image,price:i.price,stock_left:i.stock==null?null:Math.max(i.stock-sold,0),per_user:i.per_user,owned:mine})}
 const orders=acc?(await all(env,'select id,title,price,created_at at,reward from bucks_orders where account_id=? order by created_at desc',acc.id)).map(o=>({...o,reward:JSON.parse(o.reward||'null')})):[];
 const history=acc?await all(env,'select kind,amount,created_at from bucks_ledger where account_id=? order by created_at desc limit 15',acc.id):[];
 return {on:c.bk_on==='1',account:acc?acc.discord:null,balance:bal,items:out,orders,history}},
async bk_buy(env,a){const c=await cfgAll(env),acc=await accOf(env,a.p_token);if(c.bk_on!=='1')return {ok:false,error:'off'};if(!acc)return {ok:false,error:'need_account'};
 const it=await one(env,'select * from bucks_items where id=? and active=1',String(a.p_item||''));if(!it)return {ok:false,error:'invalid'};const bal=await balOf(env,acc.id);if(bal<it.price)return {ok:false,error:'poor'};
 const sold=(await one(env,'select count(*) n from bucks_orders where item_id=?',it.id)).n;if(it.stock!=null&&sold>=it.stock)return {ok:false,error:'soldout'};
 const mine=(await one(env,'select count(*) n from bucks_orders where item_id=? and account_id=?',it.id,acc.id)).n;if(it.per_user>0&&mine>=it.per_user)return {ok:false,error:'limit'};
 const rw={title:it.title,message:it.message,image:it.image,link:it.link,kind:it.kind,qr_text:it.qr_text},oid=uid();
 await env.DB.batch([env.DB.prepare('insert into bucks_orders(id,account_id,item_id,title,price,reward,created_at) values(?,?,?,?,?,?,?)').bind(oid,acc.id,it.id,it.title,it.price,JSON.stringify(rw),now()),env.DB.prepare("insert into bucks_ledger(id,account_id,kind,amount,ref,created_at) values(?,?,'purchase',?,?,?)").bind(uid(),acc.id,-it.price,oid,now())]);
 return {ok:true,balance:bal-it.price,reward:rw}},
async bk_earn(env,a){const acc=await accOf(env,a.p_token),k=String(a.p_kind||''),c=await cfgAll(env);let r=String(a.p_ref||'').slice(0,80);if(!acc)return {ok:false,error:'need_account'};if(!['watch','daily','redeem','tribute'].includes(k))return {ok:false,error:'invalid'};
 if(k==='daily')r=today();else if(!r)return {ok:false,error:'invalid'};
 if(k==='tribute'&&!(await one(env,'select 1 x from respects where id=? and created_at>?',r,ago(900))))return {ok:false,error:'invalid'};
 if(k==='watch'&&!(await one(env,'select 1 x from shows where id=?',r)))return {ok:false,error:'invalid'};
 if(k==='redeem'&&!(await one(env,'select 1 x from claims c join codes cd on cd.id=c.code_id where lower(cd.code)=lower(?) and lower(c.discord)=lower(?)',r,acc.discord)))return {ok:false,error:'invalid'};
 const earned=await credit(env,c,acc.id,k,r);return {ok:true,earned,balance:await balOf(env,acc.id)}}};

/* ---------- files: Cloudflare R2 when it is switched on, otherwise Workers KV (free, no card needed) ---------- */
const PART=20*1048576,pk=(k,i)=>'p:'+k+':'+i,mk=k=>'m:'+k;
const staffUp=(auth,mods)=>auth.role==='admin'||(auth.role==='mod'&&['news','shows','photos','codes','advent','bucks'].some(k=>mods.includes(k)));
const kvManifest=(env,key)=>env.FILES.get(mk(key),'json');
async function kvPurge(env,key){let c;do{const r=await env.FILES.list({prefix:'p:'+key+':',cursor:c});for(const k of r.keys)await env.FILES.delete(k.name);c=r.list_complete?undefined:r.cursor}while(c)}
async function kvDelete(env,key){await kvPurge(env,key);await env.FILES.delete(mk(key))}
async function kvPutSmall(env,key,buf,ct){await env.FILES.put(pk(key,0),buf);await env.FILES.put(mk(key),JSON.stringify({ct,size:buf.byteLength,parts:1}),{metadata:{size:buf.byteLength}})}
async function kvFromStream(env,key,stream,ct){const rd=stream.getReader(),buf=new Uint8Array(PART);let fill=0,i=0,total=0;const flush=async()=>{await env.FILES.put(pk(key,i),buf.slice(0,fill));total+=fill;i++;fill=0};
 for(;;){const {done,value}=await rd.read();if(done)break;let off=0;while(off<value.length){const take=Math.min(PART-fill,value.length-off);buf.set(value.subarray(off,off+take),fill);fill+=take;off+=take;if(fill===PART)await flush()}}
 if(fill||!i)await flush();await env.FILES.put(mk(key),JSON.stringify({ct,size:total,parts:i}),{metadata:{size:total}})}
async function mediaR2(req,env,key){if(!env.MEDIA)return new Response('File storage is not switched on yet',{status:503,headers:CORS});
 const meta=await env.MEDIA.head(key);if(!meta)return new Response('Not found',{status:404,headers:CORS});const size=meta.size,h=new Headers(CORS);meta.writeHttpMetadata(h);h.set('etag',meta.httpEtag);h.set('accept-ranges','bytes');h.set('cache-control','public, max-age=31536000, immutable');
 let st=200,opts={},m=/bytes=(\d*)-(\d*)/.exec(req.headers.get('range')||'');
 if(m&&(m[1]||m[2])){let s=m[1]===''?Math.max(size-(+m[2]),0):+m[1],e=(m[2]===''||m[1]==='')?size-1:Math.min(+m[2],size-1);if(s>e||s>=size)return new Response('Bad range',{status:416,headers:{...CORS,'content-range':'bytes */'+size}});opts={range:{offset:s,length:e-s+1}};st=206;h.set('content-range',`bytes ${s}-${e}/${size}`);h.set('content-length',String(e-s+1))}else h.set('content-length',String(size));
 if(req.method==='HEAD')return new Response(null,{status:st,headers:h});const o=await env.MEDIA.get(key,opts);return new Response(o.body,{status:st,headers:h})}

async function media(req,env,ctx,key){if(env.MEDIA)return mediaR2(req,env,key);if(!env.FILES)return new Response('File storage is not switched on yet',{status:503,headers:CORS});
 const m=await kvManifest(env,key);if(!m)return new Response('Not found',{status:404,headers:CORS});
 const h=new Headers(CORS);h.set('content-type',m.ct||'application/octet-stream');h.set('cache-control','public, max-age=31536000, immutable');h.set('accept-ranges','bytes');
 const size=m.size,rng=/bytes=(\d*)-(\d*)/.exec(req.headers.get('range')||'');
 if(rng&&(rng[1]||rng[2])){const s0=rng[1]===''?Math.max(size-(+rng[2]),0):+rng[1];if(s0>=size)return new Response('Bad range',{status:416,headers:{...CORS,'content-range':'bytes */'+size}});
  const i=Math.floor(s0/PART),buf=new Uint8Array(await env.FILES.get(pk(key,i),'arrayBuffer')),off=s0-i*PART;let e=(rng[2]===''||rng[1]==='')?size-1:Math.min(+rng[2],size-1);e=Math.min(e,i*PART+buf.length-1);
  h.set('content-range',`bytes ${s0}-${e}/${size}`);h.set('content-length',String(e-s0+1));return new Response(req.method==='HEAD'?null:buf.slice(off,off+(e-s0+1)),{status:206,headers:h})}
 h.set('content-length',String(size));if(req.method==='HEAD')return new Response(null,{headers:h});
 const cache=typeof caches!=='undefined'?caches.default:null,u=new URL(req.url),ck=new Request(u.origin+u.pathname),small=size<=5242880;
 if(cache&&small){const hit=await cache.match(ck);if(hit)return hit}
 if(m.parts===1){const r=new Response(await env.FILES.get(pk(key,0),'arrayBuffer'),{headers:h});if(cache&&small)ctx.waitUntil(cache.put(ck,r.clone()));return r}
 const {readable,writable}=new TransformStream();ctx.waitUntil((async()=>{try{for(let i=0;i<m.parts;i++){const st=await env.FILES.get(pk(key,i),'stream');await st.pipeTo(writable,{preventClose:true})}await writable.getWriter().close()}catch(e){try{await writable.abort(e)}catch(_){}}})());return new Response(readable,{headers:h})}

export default{async fetch(req,env,ctx){try{const url=new URL(req.url),p=url.pathname;if(req.method==='OPTIONS')return new Response(null,{status:204,headers:CORS});
 if(p.startsWith('/m/'))return media(req,env,ctx,decodeURIComponent(p.slice(3)));
 if(p==='/'||p==='/api/health')return json({ok:true,name:'MJJ RECORDS API',files:!!(env.MEDIA||env.FILES)});
 let auth={role:'',mods:[]};const ah=req.headers.get('authorization')||'';if(ah.startsWith('Bearer ')){const j=await verifyJwt(env,ah.slice(7));if(j&&(j.role==='admin'||j.role==='mod')){auth.role=j.role;if(j.role==='mod'){const mt=await one(env,"select value from site where key='mod_tabs'");auth.mods=String(mt?mt.value:'').split(',').map(x=>x.trim())}}}
 if(p==='/api/auth/login'&&req.method==='POST'){const b=await req.json(),ip=req.headers.get('cf-connecting-ip')||'x';if((await one(env,'select count(*) n from login_log where ip=? and ts>?',ip,ago(600))).n>=16)return err('Too many tries. Wait a few minutes.',429);
  let role='';if(b.email===ADMIN_EMAIL&&await same(b.password,env.ADMIN_PASSWORD))role='admin';else if(b.email===MOD_EMAIL&&await same(b.password,env.MOD_CODE))role='mod';
  if(!role){await run(env,'insert into login_log(ip) values(?)',ip);return err('Invalid login credentials',400)}
  return json({token:await signJwt(env,{role,email:b.email,exp:Math.floor(Date.now()/1000)+30*86400}),user:{email:b.email}})}
 if(p==='/api/q'&&req.method==='POST')return table(env,await req.json(),auth);
 if(p.startsWith('/api/rpc/')&&req.method==='POST'){const f=RPC[p.slice(9)];if(!f)return err('Unknown function',404);return json({data:await f(env,await req.json())})}
 if(p.startsWith('/api/storage/')||p==='/api/import'){if(!staffUp(auth,auth.mods))return err('Staff only',403);const FS=env.MEDIA?1:env.FILES?2:0;if(p!=='/api/import'&&!FS)return err('File storage is not switched on yet',503);
  if(p==='/api/storage/object'&&req.method==='PUT'){const key=url.searchParams.get('key');if(!key)return err('key');const ct=req.headers.get('content-type')||'application/octet-stream';
   if(FS===1)await env.MEDIA.put(key,req.body,{httpMetadata:{contentType:ct,cacheControl:'public, max-age=31536000'}});else{const buf=await req.arrayBuffer();if(buf.byteLength>PART)return err('Files over 20 MB must be sent in pieces');await kvDelete(env,key);await kvPutSmall(env,key,buf,ct)}return json({data:{key}})}
  if(p==='/api/storage/mpu'&&req.method==='POST'){const b=await req.json();
   if(FS===1){if(b.action==='create'){const u=await env.MEDIA.createMultipartUpload(b.key,{httpMetadata:{contentType:b.contentType||'application/octet-stream',cacheControl:'public, max-age=31536000'}});return json({data:{uploadId:u.uploadId}})}
    const u=env.MEDIA.resumeMultipartUpload(b.key,b.uploadId);if(b.action==='complete'){await u.complete(b.parts);return json({data:{key:b.key}})}await u.abort();return json({data:true})}
   if(b.action==='create'){await kvDelete(env,b.key);const id=uid();await env.FILES.put('t:'+id,b.contentType||'application/octet-stream',{expirationTtl:86400});return json({data:{uploadId:id}})}
   if(b.action==='complete'){const ps=(b.parts||[]).sort((x,y)=>x.partNumber-y.partNumber),size=ps.reduce((a,x)=>a+(+x.etag||0),0),ct=(await env.FILES.get('t:'+b.uploadId))||'application/octet-stream';await env.FILES.put(mk(b.key),JSON.stringify({ct,size,parts:ps.length}),{metadata:{size}});await env.FILES.delete('t:'+b.uploadId);return json({data:{key:b.key}})}
   await kvPurge(env,b.key);return json({data:true})}
  if(p==='/api/storage/part'&&req.method==='PUT'){const key=url.searchParams.get('key'),n=+url.searchParams.get('n');
   if(FS===1){const u=env.MEDIA.resumeMultipartUpload(key,url.searchParams.get('uploadId')),part=await u.uploadPart(n,req.body);return json({data:{partNumber:part.partNumber,etag:part.etag}})}
   const buf=await req.arrayBuffer();if(buf.byteLength>PART)return err('Piece too large');await env.FILES.put(pk(key,n-1),buf);return json({data:{partNumber:n,etag:String(buf.byteLength)}})}
  if(p==='/api/storage/remove'&&req.method==='POST'){const b=await req.json();const ks=(b.paths||[]).filter(x=>typeof x==='string'&&x);if(FS===1){if(ks.length)await env.MEDIA.delete(ks)}else for(const k of ks)await kvDelete(env,k);return json({data:true})}
  if(p==='/api/storage/list'){const pre=url.searchParams.get('prefix')||'';
   if(FS===1){const l=await env.MEDIA.list({prefix:pre,delimiter:'/',limit:1000});return json({data:[...l.delimitedPrefixes.map(x=>({name:x.slice(pre.length).replace(/\/$/,''),id:null})),...l.objects.map(o=>({name:o.key.slice(pre.length),id:o.key,metadata:{size:o.size}}))]})}
   const names=[];let c;do{const r=await env.FILES.list({prefix:mk(pre),cursor:c});for(const k of r.keys)names.push({key:k.name.slice(2),size:(k.metadata&&k.metadata.size)||0});c=r.list_complete?undefined:r.cursor}while(c);
   const dirs=new Set(),objs=[];for(const o of names){const rest=o.key.slice(pre.length),i=rest.indexOf('/');if(i>=0)dirs.add(rest.slice(0,i));else objs.push({name:rest,id:o.key,metadata:{size:o.size}})}
   return json({data:[...[...dirs].map(d=>({name:d,id:null})),...objs]})}
  if(auth.role!=='admin')return err('Admin only',403);
  if(p==='/api/storage/fetch'&&req.method==='POST'){const b=await req.json();const r=await fetch(b.url);if(!r.ok)return err('Could not download: '+r.status);const ct=r.headers.get('content-type')||'application/octet-stream';
   if(FS===1)await env.MEDIA.put(b.key,r.body,{httpMetadata:{contentType:ct,cacheControl:'public, max-age=31536000'}});else{await kvDelete(env,b.key);await kvFromStream(env,b.key,r.body,ct)}return json({data:{key:b.key}})}
  if(p==='/api/import'&&req.method==='POST'){const b=await req.json(),extra={advent_accounts:['pass_hash','token_hash']},cols=[...(TB[b.table]||[]),...(extra[b.table]||[])];if(!TB[b.table]||b.table==='bucks_balances')return err('Unknown table');let n=0;
   for(const r of b.rows||[]){const ks=cols.filter(c=>r[c]!==undefined);if(!ks.length)continue;await run(env,`INSERT OR REPLACE INTO ${b.table}(${ks.join(',')}) VALUES(${ks.map(()=>'?').join(',')})`,...ks.map(k=>toDb(r[k])));n++}return json({data:{imported:n}})}}
  return err('Not found',404)}catch(e){return err(String(e&&e.message||e),500)}}};
