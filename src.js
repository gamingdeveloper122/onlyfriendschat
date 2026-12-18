import express from 'express';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import pg from 'pg';
import { WebSocketServer, WebSocket } from 'ws';
import { createServer } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { normalizeNumber, username, displayName, password, uuid } from './validation.js';

const { DATABASE_URL, JWT_SECRET, ADMIN_USERNAME, ADMIN_PASSWORD_HASH } = process.env;
if (!DATABASE_URL || !JWT_SECRET || Buffer.byteLength(JWT_SECRET) < 32) throw new Error('DATABASE_URL and JWT_SECRET (at least 32 bytes) are required');
if (!ADMIN_USERNAME || !ADMIN_PASSWORD_HASH || !/^\$2[aby]\$/.test(ADMIN_PASSWORD_HASH)) throw new Error('ADMIN_USERNAME and a bcrypt ADMIN_PASSWORD_HASH are required');
const pool = new pg.Pool({ connectionString: DATABASE_URL });
const app = express();
app.disable('x-powered-by');
// Set TRUST_PROXY=1 only when the API is behind a trusted reverse proxy.
if (process.env.TRUST_PROXY === '1') app.set('trust proxy', 1);
app.use(express.json({ limit: '32kb' }));
app.use(rateLimit({windowMs: 60_000, limit: 180, standardHeaders: 'draft-7', legacyHeaders: false}));
const authLimit=rateLimit({windowMs: 15*60_000, limit: 20, standardHeaders: 'draft-7', legacyHeaders: false});
const asyncRoute=fn=>(req,res,next)=>Promise.resolve(fn(req,res)).catch(next);
const tokenFor=id=>jwt.sign({sub:id},JWT_SECRET,{expiresIn:'7d',algorithm:'HS256'});
function verify(token){const p=jwt.verify(token,JWT_SECRET,{algorithms:['HS256']}); if(!uuid(p.sub)) throw Error('invalid'); return p.sub;}
function auth(req,res,next){try{const m=/^Bearer (.+)$/.exec(req.headers.authorization||''); req.user=verify(m?.[1]); next();}catch{res.status(401).json({error:'Authentication required'});}}
const publicUser='id, number, username, display_name';
app.get('/health',asyncRoute(async(req,res)=>{await pool.query('SELECT 1');res.json({ok:true});}));
// Public registration is disabled. Only the administrator may create users.
app.post('/auth/register', (_req,res)=>res.status(403).json({error:'Only the administrator can create accounts.'}));
app.post('/admin/login',authLimit,asyncRoute(async(req,res)=>{
 const suppliedUser=typeof req.body.username==='string'?req.body.username:'';
 const suppliedPassword=typeof req.body.password==='string'?req.body.password:'';
 const matches=await bcrypt.compare(suppliedPassword,ADMIN_PASSWORD_HASH);
 if(suppliedUser!==ADMIN_USERNAME || !matches)return res.status(401).json({error:'Invalid administrator credentials'});
 const token=jwt.sign({role:'admin'},JWT_SECRET,{subject:'admin',expiresIn:'30m',algorithm:'HS256',audience:'admin'});
 res.json({token});
}));
function adminAuth(req,res,next){try{const m=/^Bearer (.+)$/.exec(req.headers.authorization||'');const p=jwt.verify(m?.[1],JWT_SECRET,{algorithms:['HS256'],audience:'admin'});if(p.sub!=='admin'||p.role!=='admin')throw Error();next();}catch{res.status(401).json({error:'Administrator authentication required'});}}
app.get('/admin/users',adminAuth,asyncRoute(async(_req,res)=>{const r=await pool.query(`SELECT ${publicUser},created_at FROM users ORDER BY created_at DESC LIMIT 500`);res.json(r.rows);}));
app.post('/admin/users',adminAuth,asyncRoute(async(req,res)=>{
 const n=normalizeNumber(req.body.number), u=username(req.body.username), d=displayName(req.body.displayName);
 if(!n||!u||!d||!password(req.body.password))return res.status(400).json({error:'Use + and 7–15 digits, a lowercase username (3–30 characters), a name, and a password of at least 12 characters (maximum 72 bytes).'});
 try{const hash=await bcrypt.hash(req.body.password,12);const r=await pool.query(`INSERT INTO users(id,number,username,display_name,password_hash) VALUES($1,$2,$3,$4,$5) RETURNING ${publicUser}`,[randomUUID(),n,u,d,hash]);res.status(201).json(r.rows[0]);}
 catch(e){if(e.code==='23505')return res.status(409).json({error:'Number or username already in use'});throw e;}
}));
app.post('/auth/login',authLimit,asyncRoute(async(req,res)=>{
 const identity=typeof req.body.identity==='string'?req.body.identity.trim():'';
 const n=normalizeNumber(identity);const r=await pool.query('SELECT * FROM users WHERE username=$1 OR number=$2',[identity,n]);
 // Always perform a hash comparison to reduce account enumeration via timing.
 const valid=await bcrypt.compare(typeof req.body.password==='string'?req.body.password:'',r.rows[0]?.password_hash||'$2a$12$C6UzMDM.H6dfI/f/IKcEe.5nQKGh99j0l1QjJr8tWv1gMqkR2z4yW');
 if(!r.rows[0]||!valid) return res.status(401).json({error:'Invalid credentials'});
 const {id,number,username,display_name}=r.rows[0];res.json({token:tokenFor(id),user:{id,number,username,display_name}});
}));
app.use('/api',auth);
app.get('/api/me',asyncRoute(async(req,res)=>{const r=await pool.query(`SELECT ${publicUser} FROM users WHERE id=$1`,[req.user]);if(!r.rowCount)return res.status(401).json({error:'Account not found'});res.json(r.rows[0]);}));
app.patch('/api/me',asyncRoute(async(req,res)=>{const d=displayName(req.body.displayName);if(!d)return res.status(400).json({error:'Invalid display name'});const r=await pool.query(`UPDATE users SET display_name=$1 WHERE id=$2 RETURNING ${publicUser}`,[d,req.user]);res.json(r.rows[0]);}));
app.get('/api/search',asyncRoute(async(req,res)=>{const q=String(req.query.q||'').trim();if(q.length<3)return res.json([]);const n=normalizeNumber(q);const r=await pool.query(`SELECT ${publicUser} FROM users WHERE id<>$1 AND (username=$2 OR number=$3) LIMIT 1`,[req.user,q,n]);res.json(r.rows);}));
app.get('/api/contacts',asyncRoute(async(req,res)=>{const r=await pool.query('SELECT u.id,u.number,u.username,u.display_name,c.nickname FROM contacts c JOIN users u ON u.id=c.contact_id WHERE c.owner_id=$1 ORDER BY u.display_name',[req.user]);res.json(r.rows);}));
app.put('/api/contacts/:id',asyncRoute(async(req,res)=>{if(!uuid(req.params.id)||req.params.id===req.user)return res.status(400).json({error:'Invalid contact'});const nick=typeof req.body.nickname==='string'?req.body.nickname.trim():'';if(nick.length>80)return res.status(400).json({error:'Nickname too long'});const r=await pool.query('INSERT INTO contacts(owner_id,contact_id,nickname) SELECT $1,id,$3 FROM users WHERE id=$2 ON CONFLICT(owner_id,contact_id) DO UPDATE SET nickname=EXCLUDED.nickname RETURNING contact_id',[req.user,req.params.id,nick]);if(!r.rowCount)return res.status(404).json({error:'User not found'});res.json({ok:true});}));
app.delete('/api/contacts/:id',asyncRoute(async(req,res)=>{if(!uuid(req.params.id))return res.status(400).json({error:'Invalid contact'});await pool.query('DELETE FROM contacts WHERE owner_id=$1 AND contact_id=$2',[req.user,req.params.id]);res.json({ok:true});}));
app.get('/api/conversations',asyncRoute(async(req,res)=>{const r=await pool.query(`SELECT c.id,c.kind,c.name,c.created_at, COALESCE(json_agg(json_build_object('id',u.id,'display_name',u.display_name,'username',u.username)) FILTER (WHERE u.id IS NOT NULL),'[]') AS members FROM conversations c JOIN members mine ON mine.conversation_id=c.id AND mine.user_id=$1 JOIN members m ON m.conversation_id=c.id JOIN users u ON u.id=m.user_id GROUP BY c.id ORDER BY c.created_at DESC`,[req.user]);res.json(r.rows);}));
app.post('/api/conversations/direct',asyncRoute(async(req,res)=>{const other=req.body.userId;if(!uuid(other)||other===req.user)return res.status(400).json({error:'Invalid user'});const exists=await pool.query('SELECT id FROM users WHERE id=$1',[other]);if(!exists.rowCount)return res.status(404).json({error:'User not found'});const key=[req.user,other].sort().join(':');const client=await pool.connect();try{await client.query('BEGIN');const r=await client.query(`INSERT INTO conversations(id,kind,direct_key) VALUES($1,'direct',$2) ON CONFLICT(direct_key) DO UPDATE SET direct_key=EXCLUDED.direct_key RETURNING id`,[randomUUID(),key]);const id=r.rows[0].id;await client.query('INSERT INTO members(conversation_id,user_id) VALUES($1,$2),($1,$3) ON CONFLICT DO NOTHING',[id,req.user,other]);await client.query('COMMIT');res.json({id});}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}}));
app.post('/api/conversations/group',asyncRoute(async(req,res)=>{const name=displayName(req.body.name), ids=req.body.userIds;if(!name||!Array.isArray(ids)||ids.length<1||ids.length>49||ids.some(x=>!uuid(x)))return res.status(400).json({error:'Invalid group'});const all=[...new Set([req.user,...ids])];if(all.length<2)return res.status(400).json({error:'Choose at least one other member'});const client=await pool.connect();try{await client.query('BEGIN');const found=await client.query('SELECT id FROM users WHERE id=ANY($1::uuid[])',[all]);if(found.rowCount!==all.length){await client.query('ROLLBACK');return res.status(400).json({error:'Unknown member'});}const id=randomUUID();await client.query(`INSERT INTO conversations(id,kind,name) VALUES($1,'group',$2)`,[id,name]);await client.query('INSERT INTO members(conversation_id,user_id) SELECT $1,unnest($2::uuid[])',[id,all]);await client.query('COMMIT');res.status(201).json({id});}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}}));
async function isMember(id,user){if(!uuid(id))return false;return (await pool.query('SELECT 1 FROM members WHERE conversation_id=$1 AND user_id=$2',[id,user])).rowCount>0;}
app.get('/api/conversations/:id/messages',asyncRoute(async(req,res)=>{if(!await isMember(req.params.id,req.user))return res.status(404).json({error:'Conversation not found'});const r=await pool.query(`SELECT id,conversation_id,sender_id,CASE WHEN deleted_at IS NULL THEN body ELSE '' END AS body,created_at,deleted_at FROM messages WHERE conversation_id=$1 ORDER BY created_at DESC,id DESC LIMIT 200`,[req.params.id]);res.json(r.rows.reverse());}));
const sockets=new Map();
async function broadcast(conversationId, event){const r=await pool.query('SELECT user_id FROM members WHERE conversation_id=$1',[conversationId]);for(const row of r.rows)for(const ws of sockets.get(row.user_id)||[])if(ws.readyState===WebSocket.OPEN)ws.send(JSON.stringify(event));}
app.post('/api/conversations/:id/messages',asyncRoute(async(req,res)=>{const conversation=req.params.id,{id,body}=req.body;if(!uuid(id)||typeof body!=='string'||!body.trim()||body.length>10000)return res.status(400).json({error:'Invalid message'});if(!await isMember(conversation,req.user))return res.status(404).json({error:'Conversation not found'});const r=await pool.query(`INSERT INTO messages(id,conversation_id,sender_id,body) VALUES($1,$2,$3,$4) ON CONFLICT(id) DO NOTHING RETURNING id,conversation_id,sender_id,body,created_at,deleted_at`,[id,conversation,req.user,body]);if(!r.rowCount){const old=await pool.query('SELECT id,conversation_id,sender_id,body,created_at,deleted_at FROM messages WHERE id=$1 AND sender_id=$2 AND conversation_id=$3',[id,req.user,conversation]);if(!old.rowCount||old.rows[0].body!==body)return res.status(409).json({error:'Message ID already used'});return res.json(old.rows[0]);}await broadcast(conversation,{type:'message',message:r.rows[0]});res.status(201).json(r.rows[0]);}));
app.delete('/api/messages/:id',asyncRoute(async(req,res)=>{if(!uuid(req.params.id))return res.status(400).json({error:'Invalid message'});const r=await pool.query(`UPDATE messages SET deleted_at=now(),body='' WHERE id=$1 AND sender_id=$2 AND deleted_at IS NULL RETURNING id,conversation_id`,[req.params.id,req.user]);if(!r.rowCount)return res.status(404).json({error:'Message not found'});await broadcast(r.rows[0].conversation_id,{type:'deleted',...r.rows[0]});res.json({ok:true});}));
app.use(express.static(path.join(path.dirname(fileURLToPath(import.meta.url)),'public'),{index:'index.html'}));
app.use((err,req,res,next)=>{console.error(err);if(!res.headersSent)res.status(500).json({error:'Server error'});});
const server=createServer(app), wss=new WebSocketServer({noServer:true,maxPayload:1024});
server.on('upgrade',(req,socket,head)=>{if(req.url!=='/ws'){socket.destroy();return;}wss.handleUpgrade(req,socket,head,ws=>wss.emit('connection',ws));});
wss.on('connection',ws=>{let user;const timer=setTimeout(()=>ws.close(1008,'Authentication timeout'),5000);ws.on('message',data=>{if(user)return;try{const msg=JSON.parse(data.toString());if(msg.type!=='auth')throw Error();user=verify(msg.token);clearTimeout(timer);if(!sockets.has(user))sockets.set(user,new Set());sockets.get(user).add(ws);ws.send(JSON.stringify({type:'authenticated'}));}catch{ws.close(1008,'Authentication failed');}});ws.on('close',()=>{clearTimeout(timer);if(user){sockets.get(user)?.delete(ws);if(!sockets.get(user)?.size)sockets.delete(user);}});ws.on('error',()=>{});});
const port=Number(process.env.PORT||3000);server.listen(port,'0.0.0.0',()=>console.log(`Messenger API listening on ${port}`));
