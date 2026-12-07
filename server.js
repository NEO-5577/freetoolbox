'use strict';
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const argon2 = require('argon2');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;
const SITE_ORIGIN = process.env.SITE_ORIGIN || 'https://freetoolbox.onrender.com';
if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required');
const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 5, ssl: { rejectUnauthorized: true } });

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' }, contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"], scriptSrc: ["'self'"], imgSrc: ["'self'", 'data:', 'https:'], connectSrc: ["'self'", SITE_ORIGIN] } } }));
app.use(cors({ origin: SITE_ORIGIN, credentials: true, methods: ['GET','POST','PUT','DELETE','OPTIONS'], allowedHeaders: ['Content-Type','X-CSRF-Token','X-Setup-Token'] }));
app.use(express.json({ limit: '256kb' }));

const authLimiter = rateLimit({ windowMs: 15*60*1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const setupLimiter = rateLimit({ windowMs: 60*60*1000, limit: 3, standardHeaders: true, legacyHeaders: false });
const randomToken = () => crypto.randomBytes(32).toString('base64url');
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const safeEqual = (a,b) => { const x=Buffer.from(String(a||'')), y=Buffer.from(String(b||'')); return x.length===y.length && crypto.timingSafeEqual(x,y); };
const cookieName = 'ftb_admin';
function setSessionCookie(res, token) {
  res.cookie(cookieName, token, { httpOnly:true, secure:true, sameSite:'lax', path:'/', maxAge: 8*60*60*1000 });
}
function clearSessionCookie(res) { res.clearCookie(cookieName,{httpOnly:true,secure:true,sameSite:'lax',path:'/'}); }
async function session(req) {
  const token=req.cookies?.[cookieName];
  if (!token) return null;
  const q=await pool.query('SELECT s.id,s.csrf_token,s.expires_at,u.id AS admin_id,u.username FROM admin_sessions s JOIN admin_users u ON u.id=s.admin_id WHERE s.id=$1 AND s.expires_at>now()', [sha(token)]);
  return q.rows[0] || null;
}
const cookieParser = (req,res,next) => {
  const raw=req.headers.cookie||'';
  const m=raw.match(/(?:^|; )ftb_admin=([^;]+)/);
  req.cookies={...(req.cookies||{}),[cookieName]:m?decodeURIComponent(m[1]):undefined};
  next();
};
app.use(cookieParser);
async function requireAdmin(req,res,next) {
  try {
    const s=await session(req);
    if (!s) return res.status(401).json({error:'Authentication required'});
    if (!['GET','HEAD','OPTIONS'].includes(req.method)) {
      const origin=req.get('origin');
      if (origin!==SITE_ORIGIN) return res.status(403).json({error:'Invalid origin'});
      if (!safeEqual(req.get('x-csrf-token'),s.csrf_token)) return res.status(403).json({error:'Invalid CSRF token'});
    }
    req.admin=s; next();
  } catch(e) { next(e); }
}
app.get('/ready', async (req,res) => {
  try { await pool.query('SELECT 1'); res.json({ok:true}); } catch(e) { res.status(503).json({ok:false}); }
});
app.get('/api/setup-status', async (req,res) => {
  try { const q=await pool.query('SELECT EXISTS(SELECT 1 FROM admin_users) AS configured'); res.json({configured:q.rows[0].configured}); } catch(e) { res.status(503).json({error:'Database unavailable'}); }
});
app.post('/api/setup', setupLimiter, async (req,res,next) => {
  try {
    if (req.get('origin')!==SITE_ORIGIN || !process.env.ADMIN_SETUP_TOKEN || !safeEqual(req.get('x-setup-token'),process.env.ADMIN_SETUP_TOKEN)) return res.status(403).json({error:'Invalid setup authorization'});
    const {username,password}=req.body||{};
    if (typeof username!=='string' || !/^[a-zA-Z0-9_.-]{3,40}$/.test(username)) return res.status(400).json({error:'Username must be 3–40 safe characters'});
    if (typeof password!=='string' || password.length<12 || password.length>128) return res.status(400).json({error:'Password must be 12–128 characters'});
    const existing=await pool.query('SELECT 1 FROM admin_users LIMIT 1');
    if (existing.rowCount) return res.status(403).json({error:'Initial setup is already closed'});
    const hash=await argon2.hash(password,{type:argon2.argon2id,memoryCost:19456,timeCost:2,parallelism:1});
    const result=await pool.query('INSERT INTO admin_users(username,password_hash) VALUES($1,$2) RETURNING id,username',[username,hash]);
    const token=randomToken(), csrf=randomToken();
    await pool.query('INSERT INTO admin_sessions(id,admin_id,csrf_token,expires_at) VALUES($1,$2,$3,now()+interval \'8 hours\')',[sha(token),result.rows[0].id,csrf]);
    setSessionCookie(res,token); res.status(201).json({admin:result.rows[0],csrfToken:csrf});
  } catch(e) { if(e.code==='23505') return res.status(409).json({error:'Administrator already exists'}); next(e); }
});
app.post('/api/login', authLimiter, async (req,res,next) => {
  try {
    const {username,password}=req.body||{};
    const q=await pool.query('SELECT id,username,password_hash FROM admin_users WHERE username=$1',[String(username||'')]);
    const user=q.rows[0];
    if (!user || typeof password!=='string' || !(await argon2.verify(user.password_hash,password))) return res.status(401).json({error:'Invalid username or password'});
    const token=randomToken(), csrf=randomToken();
    await pool.query('INSERT INTO admin_sessions(id,admin_id,csrf_token,expires_at) VALUES($1,$2,$3,now()+interval \'8 hours\')',[sha(token),user.id,csrf]);
    setSessionCookie(res,token); res.json({admin:{id:user.id,username:user.username},csrfToken:csrf});
  } catch(e) { next(e); }
});
app.get('/api/me', requireAdmin, (req,res)=>res.json({admin:{id:req.admin.admin_id,username:req.admin.username},csrfToken:req.admin.csrf_token}));
app.post('/api/logout', requireAdmin, async (req,res,next)=>{try{await pool.query('DELETE FROM admin_sessions WHERE id=$1',[req.admin.id]);clearSessionCookie(res);res.json({ok:true});}catch(e){next(e);}});
app.get('/api/content', requireAdmin, async (req,res,next)=>{try{const q=await pool.query('SELECT content_key,content_value,updated_at FROM site_content ORDER BY content_key');res.json({items:q.rows});}catch(e){next(e);}});
app.put('/api/content/:key', requireAdmin, async (req,res,next)=>{
  try { const key=String(req.params.key); if(!/^[a-zA-Z0-9_.:-]{1,100}$/.test(key)) return res.status(400).json({error:'Invalid content key'}); const value=req.body?.value; if(value===undefined) return res.status(400).json({error:'value is required'}); const q=await pool.query('INSERT INTO site_content(content_key,content_value) VALUES($1,$2::jsonb) ON CONFLICT(content_key) DO UPDATE SET content_value=EXCLUDED.content_value,updated_at=now() RETURNING content_key,content_value,updated_at',[key,JSON.stringify(value)]);res.json(q.rows[0]); } catch(e){next(e);}
});
app.delete('/api/content/:key', requireAdmin, async (req,res,next)=>{try{await pool.query('DELETE FROM site_content WHERE content_key=$1',[req.params.key]);res.json({ok:true});}catch(e){next(e);}});
app.get('/api/settings', requireAdmin, async (req,res,next)=>{try{const q=await pool.query('SELECT setting_key,setting_value,updated_at FROM site_settings ORDER BY setting_key');res.json({items:q.rows});}catch(e){next(e);}});
app.put('/api/settings/:key', requireAdmin, async (req,res,next)=>{try{const key=String(req.params.key);if(!/^[a-zA-Z0-9_.:-]{1,100}$/.test(key))return res.status(400).json({error:'Invalid setting key'});const value=req.body?.value;if(value===undefined)return res.status(400).json({error:'value is required'});const q=await pool.query('INSERT INTO site_settings(setting_key,setting_value) VALUES($1,$2::jsonb) ON CONFLICT(setting_key) DO UPDATE SET setting_value=EXCLUDED.setting_value,updated_at=now() RETURNING setting_key,setting_value,updated_at',[key,JSON.stringify(value)]);res.json(q.rows[0]);}catch(e){next(e);}});
app.get('/api/stats', requireAdmin, async (req,res,next)=>{try{const q=await pool.query("SELECT count(*)::int AS total_views,count(*) FILTER(WHERE created_at>=now()-interval '7 days')::int AS views_7d,count(*) FILTER(WHERE created_at>=date_trunc('day',now()))::int AS views_today FROM page_views");res.json(q.rows[0]);}catch(e){next(e);}});
app.post('/api/track', async (req,res,next)=>{try{const path=String(req.body?.path||'/').slice(0,300);if(!path.startsWith('/')||path.startsWith('//'))return res.status(400).end();const ref=req.get('referer');let host=null;try{host=ref?new URL(ref).hostname:null}catch{};const ua=req.get('user-agent')||'';const family=/Android|iPhone|Mobile/i.test(ua)?'mobile':/iPad|Tablet/i.test(ua)?'tablet':'desktop';await pool.query('INSERT INTO page_views(path,referrer_host,user_agent_family) VALUES($1,$2,$3)',[path,host,family]);res.status(204).end();}catch(e){next(e);}});
app.use((err,req,res,next)=>{console.error('request failed:',err.message);res.status(500).json({error:'Internal server error'});});
app.listen(PORT,()=>console.log('FreeToolBox admin API listening on '+PORT));
process.on('SIGTERM',async()=>{await pool.end();process.exit(0);});
