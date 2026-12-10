const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT=__dirname, PUB=path.join(ROOT,'public');
const PORT=Number(process.env.PORT||3713), SESSION_TTL=7*24*60*60*1000;
const SESSION_SECRET=process.env.SESSION_SECRET||'local-development-secret-change-me';
const DB_SCHEMA=(process.env.DB_SCHEMA||'propertiesphere').replace(/[^a-zA-Z0-9_]/g,'');
const RESOURCE_KEYS=['properties','tenants','brokers','applications','leases','payments','maintenance','inquiries','documents','activities'];
const sessions=new Map();
const mime={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.json':'application/json'};
let pgPool=null, redisClient=null, storeReady=false;
const localUsers=new Map(), localWorkspaces=new Map();
function emptyWorkspace(){return Object.fromEntries(RESOURCE_KEYS.map(k=>[k,[]]));}
function send(res,code,obj,headers={}){res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',...headers});res.end(JSON.stringify(obj));}
function parseBody(req){return new Promise((resolve,reject)=>{let raw='';req.on('data',chunk=>{raw+=chunk;if(raw.length>1e6)reject(new Error('Request too large'));});req.on('end',()=>{try{resolve(raw?JSON.parse(raw):{});}catch{reject(new Error('Invalid JSON'));}});req.on('error',reject);});}
function cookies(req){return Object.fromEntries((req.headers.cookie||'').split(';').map(x=>x.trim()).filter(Boolean).map(x=>{const i=x.indexOf('=');return [x.slice(0,i),decodeURIComponent(x.slice(i+1))];}));}
function hashPassword(password,salt){return crypto.scryptSync(password,salt,64).toString('hex');}
function tokenHash(token){return crypto.createHmac('sha256',SESSION_SECRET).update(token).digest('hex');}
function safeUser(u){return {id:u.id,name:u.name,email:u.email,createdAt:u.createdAt};}
function validEmail(s){return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s);}
function safeEqualPassword(password,user){const candidate=Buffer.from(hashPassword(password,user.salt),'hex');const actual=Buffer.from(user.passwordHash,'hex');return candidate.length===actual.length&&crypto.timingSafeEqual(candidate,actual);}
async function initStore(){
 if(process.env.NODE_ENV==='production'&&(!process.env.SESSION_SECRET||process.env.SESSION_SECRET.length<32))throw new Error('SESSION_SECRET must be set to at least 32 characters in production.');
 if(process.env.NODE_ENV==='production'&&!process.env.DATABASE_URL)throw new Error('DATABASE_URL must be configured in production; refusing to start with ephemeral storage.');
 if(process.env.NODE_ENV==='production'&&!process.env.REDIS_URL)throw new Error('REDIS_URL must be configured in production; refusing to start without the namespaced Redis session store.');
 if(process.env.DATABASE_URL){
  const {Pool}=require('pg');pgPool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.NODE_ENV==='production'?{rejectUnauthorized:false}:undefined,max:5});
  await pgPool.query(`CREATE SCHEMA IF NOT EXISTS "${DB_SCHEMA}"`);
  await pgPool.query(`CREATE TABLE IF NOT EXISTS "${DB_SCHEMA}".users (id UUID PRIMARY KEY,name TEXT NOT NULL,email TEXT NOT NULL UNIQUE,salt TEXT NOT NULL,password_hash TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pgPool.query(`CREATE TABLE IF NOT EXISTS "${DB_SCHEMA}".sessions (token_hash TEXT PRIMARY KEY,user_id UUID NOT NULL REFERENCES "${DB_SCHEMA}".users(id) ON DELETE CASCADE,expires_at TIMESTAMPTZ NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
  await pgPool.query(`CREATE INDEX IF NOT EXISTS sessions_user_idx ON "${DB_SCHEMA}".sessions(user_id)`);
  await pgPool.query(`CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON "${DB_SCHEMA}".sessions(expires_at)`);
  await pgPool.query(`CREATE TABLE IF NOT EXISTS "${DB_SCHEMA}".records (user_id UUID NOT NULL REFERENCES "${DB_SCHEMA}".users(id) ON DELETE CASCADE,resource TEXT NOT NULL CHECK(resource IN ('properties','tenants','brokers','applications','leases','payments','maintenance','inquiries','documents','activities')),record_id TEXT NOT NULL,data JSONB NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),PRIMARY KEY(user_id,resource,record_id))`);
  await pgPool.query(`CREATE INDEX IF NOT EXISTS records_user_resource_idx ON "${DB_SCHEMA}".records(user_id,resource)`);
 } else {
  console.log('DATABASE_URL not set: using ephemeral local in-memory store.');
 }
 if(process.env.REDIS_URL){
  const {createClient}=require('redis');redisClient=createClient({url:process.env.REDIS_URL,socket:{connectTimeout:5000,reconnectStrategy:false}});
  redisClient.on('error',err=>console.error('Redis error:',err.message));
  await redisClient.connect();
 }
 storeReady=true;
}
async function findUserByEmail(email){
 if(pgPool){const r=await pgPool.query(`SELECT id,name,email,salt,password_hash AS "passwordHash",created_at AS "createdAt" FROM "${DB_SCHEMA}".users WHERE email=$1`,[email]);return r.rows[0]||null;}
 return [...localUsers.values()].find(x=>x.email===email)||null;
}
async function createUser(user){
 if(pgPool){await pgPool.query(`INSERT INTO "${DB_SCHEMA}".users(id,name,email,salt,password_hash,created_at) VALUES($1,$2,$3,$4,$5,$6)`,[user.id,user.name,user.email,user.salt,user.passwordHash,user.createdAt]);return;}
 if([...localUsers.values()].some(x=>x.email===user.email)){const e=new Error('Account already exists');e.code='23505';throw e;}localUsers.set(user.id,user);
}
async function getUserById(id){
 if(pgPool){const r=await pgPool.query(`SELECT id,name,email,salt,password_hash AS "passwordHash",created_at AS "createdAt" FROM "${DB_SCHEMA}".users WHERE id=$1`,[id]);return r.rows[0]||null;}
 return localUsers.get(id)||null;
}
async function createSession(user,token){const expires=new Date(Date.now()+SESSION_TTL);if(pgPool)await pgPool.query(`INSERT INTO "${DB_SCHEMA}".sessions(token_hash,user_id,expires_at) VALUES($1,$2,$3)`,[tokenHash(token),user.id,expires]);else sessions.set(token,{userId:user.id,expires:expires.getTime()});if(redisClient)await redisClient.set(`${process.env.REDIS_KEY_PREFIX||'propertiesphere:'}session:${tokenHash(token)}`,user.id,{EX:Math.floor(SESSION_TTL/1000)});}
async function getSessionUser(req){const token=cookies(req).ps_session;if(!token)return null;const h=tokenHash(token);let userId=null;
 if(pgPool){const r=await pgPool.query(`SELECT user_id FROM "${DB_SCHEMA}".sessions WHERE token_hash=$1 AND expires_at>NOW()`,[h]);userId=r.rows[0]?.user_id||null;}
 else {const s=sessions.get(token);if(s&&s.expires>Date.now())userId=s.userId;else sessions.delete(token);}
 if(!userId&&redisClient){userId=await redisClient.get(`${process.env.REDIS_KEY_PREFIX||'propertiesphere:'}session:${h}`);}
 return userId?getUserById(userId):null;
}
async function deleteSession(req){const token=cookies(req).ps_session;if(!token)return;const h=tokenHash(token);if(pgPool)await pgPool.query(`DELETE FROM "${DB_SCHEMA}".sessions WHERE token_hash=$1`,[h]);else sessions.delete(token);if(redisClient)await redisClient.del(`${process.env.REDIS_KEY_PREFIX||'propertiesphere:'}session:${h}`);}
function setSessionCookie(res,token){const secure=process.env.NODE_ENV==='production'?'; Secure':'';res.setHeader('Set-Cookie',`ps_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL/1000}${secure}`);}
function clearSessionCookie(res){const secure=process.env.NODE_ENV==='production'?'; Secure':'';res.setHeader('Set-Cookie',`ps_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`);}
async function getWorkspace(user){const out=emptyWorkspace();if(pgPool){const r=await pgPool.query(`SELECT resource,record_id,data FROM "${DB_SCHEMA}".records WHERE user_id=$1 ORDER BY created_at ASC`,[user.id]);for(const row of r.rows){if(out[row.resource])out[row.resource].push({...row.data,id:row.record_id});}return out;}return localWorkspaces.get(user.id)||out;}
async function writeRecord(user,resource,item){if(pgPool){await pgPool.query(`INSERT INTO "${DB_SCHEMA}".records(user_id,resource,record_id,data,updated_at) VALUES($1,$2,$3,$4,NOW()) ON CONFLICT(user_id,resource,record_id) DO UPDATE SET data=EXCLUDED.data,updated_at=NOW()`,[user.id,resource,item.id,item]);return;}const ws=localWorkspaces.get(user.id)||emptyWorkspace();const i=ws[resource].findIndex(x=>x.id===item.id);if(i<0)ws[resource].unshift(item);else ws[resource][i]=item;localWorkspaces.set(user.id,ws);}
async function removeRecord(user,resource,id){if(pgPool){const r=await pgPool.query(`DELETE FROM "${DB_SCHEMA}".records WHERE user_id=$1 AND resource=$2 AND record_id=$3`,[user.id,resource,id]);return r.rowCount>0;}const ws=localWorkspaces.get(user.id)||emptyWorkspace(),n=ws[resource].length;ws[resource]=ws[resource].filter(x=>x.id!==id);localWorkspaces.set(user.id,ws);return ws[resource].length<n;}
async function handler(req,res){const u=new URL(req.url,'http://localhost'),p=u.pathname;
 if(req.method==='OPTIONS'){res.writeHead(204,{'Access-Control-Allow-Methods':'GET,POST,PUT,DELETE,OPTIONS','Access-Control-Allow-Headers':'Content-Type'});return res.end();}
 if(p==='/api/health'){return send(res,storeReady?200:503,{ok:storeReady,service:'PropertySphere',database:pgPool?'connected':'local-fallback',redis:redisClient?'connected':'not-configured'});}
 if(!p.startsWith('/api/')){let file=path.resolve(PUB,p==='/'?'index.html':decodeURIComponent(p.slice(1)));if(!file.startsWith(PUB+path.sep)&&file!==path.join(PUB,'index.html')){res.writeHead(403);return res.end('Forbidden');}return fs.readFile(file,(e,b)=>{if(e){res.writeHead(404);return res.end('Not found');}res.writeHead(200,{'Content-Type':mime[path.extname(file)]||'application/octet-stream','Cache-Control':'no-cache'});res.end(b);});}
 if(!storeReady)return send(res,503,{error:'Storage is not ready.'});
 try{
  if(p==='/api/auth/register'&&req.method==='POST'){
   const b=await parseBody(req),name=String(b.name||'').trim(),email=String(b.email||'').trim().toLowerCase(),password=String(b.password||'');
   if(name.length<2)return send(res,400,{error:'Enter your full name (at least 2 characters).'});if(!validEmail(email))return send(res,400,{error:'Enter a valid email address.'});if(password.length<8)return send(res,400,{error:'Password must contain at least 8 characters.'});
   if(await findUserByEmail(email))return send(res,409,{error:'An account with this email already exists. Sign in instead.'});
   const salt=crypto.randomBytes(16).toString('hex'),user={id:crypto.randomUUID(),name,email,salt,passwordHash:hashPassword(password,salt),createdAt:new Date().toISOString()};
   await createUser(user);const token=crypto.randomBytes(32).toString('hex');await createSession(user,token);setSessionCookie(res,token);return send(res,201,{user:safeUser(user)});
  }
  if(p==='/api/auth/login'&&req.method==='POST'){
   const b=await parseBody(req),email=String(b.email||'').trim().toLowerCase(),password=String(b.password||''),user=await findUserByEmail(email);
   if(!user||!safeEqualPassword(password,user))return send(res,401,{error:'Email or password is incorrect.'});const token=crypto.randomBytes(32).toString('hex');await createSession(user,token);setSessionCookie(res,token);return send(res,200,{user:safeUser(user)});
  }
  if(p==='/api/auth/me'&&req.method==='GET'){const user=await getSessionUser(req);return user?send(res,200,{user:safeUser(user)}):send(res,401,{error:'Please sign in.'});}
  if(p==='/api/auth/logout'&&req.method==='POST'){await deleteSession(req);clearSessionCookie(res);return send(res,200,{ok:true});}
  const user=await getSessionUser(req);if(!user)return send(res,401,{error:'Your session has expired. Please sign in again.'});
  if(p==='/api/data'&&req.method==='GET')return send(res,200,await getWorkspace(user));
  const parts=p.split('/').filter(Boolean),resource=parts[1],id=parts[2];if(!RESOURCE_KEYS.includes(resource))return send(res,404,{error:'Unknown resource'});
  if(req.method==='GET')return send(res,200,(await getWorkspace(user))[resource]);
  if(req.method==='POST'){const item=await parseBody(req);if(!item||typeof item!=='object'||Array.isArray(item))return send(res,400,{error:'Invalid record'});if(!item.id)item.id=resource.slice(0,3).toUpperCase()+'-'+crypto.randomBytes(4).toString('hex').toUpperCase();await writeRecord(user,resource,item);return send(res,201,item);}
  if(req.method==='PUT'){const item=await parseBody(req),ws=await getWorkspace(user),current=ws[resource].find(x=>x.id===id);if(!current)return send(res,404,{error:'Record not found'});const updated={...current,...item,id};await writeRecord(user,resource,updated);return send(res,200,updated);}
  if(req.method==='DELETE'){const ok=await removeRecord(user,resource,id);return ok?send(res,200,{ok:true}):send(res,404,{error:'Record not found'});}
  return send(res,405,{error:'Method not allowed'});
 }catch(e){console.error('Request error:',e);if(e.code==='23505')return send(res,409,{error:'An account with this email already exists.'});return send(res,500,{error:'The request could not be completed.'});}
}
const server=http.createServer((req,res)=>{handler(req,res).catch(err=>{console.error(err);send(res,500,{error:'Internal server error'});});});
initStore().then(()=>server.listen(PORT,'0.0.0.0',()=>console.log(`PropertySphere listening on ${PORT}; schema=${DB_SCHEMA}; postgres=${!!pgPool}; redis=${!!redisClient}`))).catch(err=>{console.error('Failed to initialise storage:',err);process.exit(1);});
