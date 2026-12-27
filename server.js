// DumbPhone backend: Node 22.13+, без внешних зависимостей
const http=require('node:http'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {promisify}=require('node:util'),{DatabaseSync}=require('node:sqlite');
const scrypt=promisify(crypto.scrypt);
const PORT=process.env.PORT||3000,TTL=30*864e5,MAX=256*1024;
const db=new DatabaseSync(process.env.DB||path.join(__dirname,'data.db'));
db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,login TEXT UNIQUE NOT NULL,salt BLOB NOT NULL,hash BLOB NOT NULL,rev INTEGER NOT NULL DEFAULT 0,data TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires INTEGER NOT NULL);`);
const q=s=>db.prepare(s);
const sha=t=>crypto.createHash('sha256').update(t).digest('hex');
class Fail extends Error{constructor(code,msg){super(msg);this.code=code}}

const hits=new Map();
function limit(key,n){
 const now=Date.now(),h=hits.get(key);
 if(!h||now>h.until)return void hits.set(key,{n:1,until:now+60000});
 if(++h.n>n)throw new Fail(429,'Слишком много попыток, подожди минуту');
}
setInterval(()=>{const now=Date.now();hits.forEach((h,k)=>now>h.until&&hits.delete(k));q('DELETE FROM sessions WHERE expires<?').run(now)},60000).unref();

async function body(req){
 if(!String(req.headers['content-type']).startsWith('application/json'))throw new Fail(415,'Нужен JSON');
 const chunks=[];let size=0;
 for await(const c of req){size+=c.length;if(size>MAX)throw new Fail(413,'Слишком много данных');chunks.push(c)}
 try{const v=JSON.parse(Buffer.concat(chunks));if(v&&typeof v==='object')return v}catch{}
 throw new Fail(400,'Неверный JSON');
}
function session(userId){
 const token=crypto.randomBytes(32).toString('hex');
 q('INSERT INTO sessions VALUES(?,?,?)').run(sha(token),userId,Date.now()+TTL);
 return {token};
}
function auth(req){
 const token=String(req.headers.authorization||'').replace(/^Bearer /,'');
 const u=q('SELECT u.id,u.rev,u.data FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?').get(sha(token),Date.now());
 if(!u)throw new Fail(401,'Войди заново');
 return {...u,token};
}
function creds({login,password}){
 if(typeof login!=='string'||!/^[a-z0-9_]{3,24}$/i.test(login))throw new Fail(400,'Логин: 3–24 латинских буквы, цифры или _');
 if(typeof password!=='string'||password.length<8||password.length>128)throw new Fail(400,'Пароль: от 8 до 128 символов');
 return {login:login.toLowerCase(),password};
}
const routes={
 'POST /api/register':async req=>{
  limit('a'+req.socket.remoteAddress,10);
  const {login,password}=creds(await body(req)),salt=crypto.randomBytes(16),hash=await scrypt(password,salt,64);
  try{return session(q('INSERT INTO users(login,salt,hash) VALUES(?,?,?)').run(login,salt,hash).lastInsertRowid)}
  catch(e){if(String(e.message).includes('UNIQUE'))throw new Fail(409,'Логин занят');throw e}
 },
 'POST /api/login':async req=>{
  limit('a'+req.socket.remoteAddress,10);
  const {login,password}=creds(await body(req)),u=q('SELECT * FROM users WHERE login=?').get(login);
  const hash=await scrypt(password,u?u.salt:Buffer.alloc(16),64);
  if(!u||!crypto.timingSafeEqual(hash,u.hash))throw new Fail(401,'Неверный логин или пароль');
  return session(u.id);
 },
 'POST /api/logout':async req=>{q('DELETE FROM sessions WHERE token=?').run(sha(auth(req).token));return {ok:true}},
 'GET /api/state':async req=>{const u=auth(req);return {rev:u.rev,data:JSON.parse(u.data)}},
 'PUT /api/state':async req=>{
  const u=auth(req),{rev,data}=await body(req);
  if(!Number.isInteger(rev)||!data||typeof data!=='object')throw new Fail(400,'Неверные данные');
  const r=q('UPDATE users SET data=?,rev=rev+1 WHERE id=? AND rev=?').run(JSON.stringify(data),u.id,rev);
  if(!r.changes)throw new Fail(409,'Данные изменены на другом устройстве');
  return {rev:rev+1};
 }
};
const server=http.createServer(async(req,res)=>{
 const send=(code,type,out)=>{res.writeHead(code,{'Content-Type':type,'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer'});res.end(out)};
 try{
  const url=req.url.split('?')[0],route=routes[req.method+' '+url];
  if(route)return send(200,'application/json',JSON.stringify(await route(req)));
  if(req.method==='GET'&&url==='/')return send(200,'text/html; charset=utf-8',fs.readFileSync(path.join(__dirname,'public/index.html')));
  throw new Fail(404,'Не найдено');
 }catch(e){
  if(!(e instanceof Fail))console.error(e);
  send(e instanceof Fail?e.code:500,'application/json',JSON.stringify({error:e instanceof Fail?e.message:'Ошибка сервера'}));
 }
});
server.requestTimeout=15000;
server.listen(PORT,()=>console.log('http://localhost:'+PORT));
