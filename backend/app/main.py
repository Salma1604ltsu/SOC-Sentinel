import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional, Literal

from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, func
from sqlalchemy.orm import declarative_base, sessionmaker, Session

BASE_DIR = Path(__file__).resolve().parent
DB_URL = os.getenv("DATABASE_URL", "sqlite:///./soc_sentinel.db")
if DB_URL.startswith("postgres://"):
    DB_URL = DB_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif DB_URL.startswith("postgresql://"):
    DB_URL = DB_URL.replace("postgresql://", "postgresql+psycopg://", 1)
if DB_URL.startswith("sqlite"):
    engine = create_engine(DB_URL, connect_args={"check_same_thread": False})
else:
    engine = create_engine(DB_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()
SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-me")
ALGORITHM = "HS256"
pwd = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String(160), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(30), default="analyst")

class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True)
    source_ip = Column(String(64), nullable=False)
    event_type = Column(String(80), nullable=False)
    action = Column(String(80), default="unknown")
    status = Column(String(40), default="unknown")
    message = Column(Text, default="")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True)
    severity = Column(String(20), nullable=False)
    category = Column(String(80), nullable=False)
    title = Column(String(200), nullable=False)
    source_ip = Column(String(64), nullable=False)
    status = Column(String(30), default="open")
    evidence = Column(Text, default="")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

Base.metadata.create_all(engine)

app = FastAPI(title="SOC Sentinel", version="1.0.0")
cors_origins = [origin.strip() for origin in os.getenv(
    "CORS_ORIGINS",
    "https://salma1604ltsu.github.io,http://localhost:8000,http://127.0.0.1:8000"
).split(",") if origin.strip()]
app.add_middleware(CORSMiddleware, allow_origins=cors_origins, allow_credentials=False, allow_methods=["*"], allow_headers=["*"])

class Login(BaseModel):
    email: str
    password: str

class EventIn(BaseModel):
    source_ip: str
    event_type: str
    action: str = "unknown"
    status: str = "unknown"
    message: str = ""

class AlertStatus(BaseModel):
    status: Literal["open", "investigating", "resolved"]

def db():
    s=SessionLocal()
    try: yield s
    finally: s.close()

def seed(s: Session):
    demo_email = os.getenv("DEMO_ADMIN_EMAIL", "analyst@soc.local").strip().lower()
    demo_password = os.getenv("DEMO_ADMIN_PASSWORD", "ChangeMe123!")
    if not s.query(User).filter_by(email=demo_email).first():
        s.add(User(email=demo_email, password_hash=pwd.hash(demo_password), role="analyst"))
        s.commit()

def token(user: User):
    exp=datetime.now(timezone.utc)+timedelta(minutes=int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES","60")))
    return jwt.encode({"sub":str(user.id),"email":user.email,"role":user.role,"exp":exp}, SECRET_KEY, algorithm=ALGORITHM)

def current_user(request: Request, s: Session=Depends(db)):
    h=request.headers.get("authorization","")
    if not h.startswith("Bearer "):
        raise HTTPException(401,"Authentication required")
    try:
        p=jwt.decode(h[7:],SECRET_KEY,algorithms=[ALGORITHM])
        u=s.get(User,int(p["sub"]))
        if not u: raise HTTPException(401,"Invalid token")
        return u
    except (JWTError, ValueError, KeyError):
        raise HTTPException(401,"Invalid token")

def detect(e: EventIn, s: Session):
    msg=(e.message+" "+e.action+" "+e.event_type).lower()
    severity=None; category=None; title=None
    if any(x in msg for x in ["union select","<script","../","etc/passwd","xp_cmdshell"]):
        severity,category,title="critical","web_attack","Suspicious web attack pattern"
    elif any(x in msg for x in ["nmap","masscan","port scan","syn scan"]):
        severity,category,title="medium","reconnaissance","Port scan indicator detected"
    elif any(x in msg for x in ["sudo","admin privilege","privilege escalation","setuid"]):
        severity,category,title="high","privilege_escalation","Privilege escalation indicator"
    elif e.status.lower()=="failed":
        recent=s.query(Event).filter(Event.source_ip==e.source_ip, Event.status=="failed").order_by(Event.created_at.desc()).limit(4).count()
        if recent>=4:
            severity,category,title="high","authentication","Possible brute-force activity"
    if severity:
        a=Alert(severity=severity,category=category,title=title,source_ip=e.source_ip,status="open",evidence=e.message or e.action)
        s.add(a); s.commit()
        return a

@app.on_event("startup")
def startup():
    s=SessionLocal()
    seed(s)
    s.close()

@app.get("/health")
def health(): return {"status":"ok","service":"SOC Sentinel"}

@app.get("/", response_class=HTMLResponse)
def home():
    return HTML

@app.post("/api/auth/login")
def login(data: Login, s: Session=Depends(db)):
    u=s.query(User).filter_by(email=data.email).first()
    if not u or not pwd.verify(data.password,u.password_hash):
        raise HTTPException(401,"Invalid email or password")
    return {"access_token":token(u),"user":{"email":u.email,"role":u.role}}

@app.get("/api/dashboard")
def dashboard(_: User=Depends(current_user), s: Session=Depends(db)):
    return {
      "events":s.query(Event).count(),
      "open_alerts":s.query(Alert).filter(Alert.status=="open").count(),
      "critical":s.query(Alert).filter(Alert.severity=="critical",Alert.status=="open").count(),
      "high":s.query(Alert).filter(Alert.severity=="high",Alert.status=="open").count()
    }

@app.get("/api/alerts")
def alerts(_: User=Depends(current_user), s: Session=Depends(db)):
    rows=s.query(Alert).order_by(Alert.id.desc()).limit(100).all()
    return [{"id":a.id,"severity":a.severity,"category":a.category,"title":a.title,"source_ip":a.source_ip,"status":a.status,"evidence":a.evidence,"created_at":a.created_at.isoformat()} for a in rows]

@app.post("/api/alerts/{alert_id}/status")
def alert_status(alert_id:int, data:AlertStatus, _:User=Depends(current_user), s:Session=Depends(db)):
    a=s.get(Alert,alert_id)
    if not a: raise HTTPException(404,"Alert not found")
    a.status=data.status; s.commit()
    return {"ok":True,"status":a.status}

@app.post("/api/events")
def create_event(data:EventIn, _:User=Depends(current_user), s:Session=Depends(db)):
    e=Event(**data.model_dump()); s.add(e); s.commit(); s.refresh(e)
    a=detect(data,s)
    return {"event_id":e.id,"alert_id":a.id if a else None,"detected":bool(a)}

@app.get("/api/events")
def events(_:User=Depends(current_user), s:Session=Depends(db)):
    rows=s.query(Event).order_by(Event.id.desc()).limit(100).all()
    return [{"id":e.id,"source_ip":e.source_ip,"event_type":e.event_type,"action":e.action,"status":e.status,"message":e.message,"created_at":e.created_at.isoformat()} for e in rows]

@app.get("/api/ip/{ip}")
def ip_intel(ip:str, _:User=Depends(current_user)):
    from ipaddress import ip_address
    try:
        address = ip_address(ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Enter an IPv4 or IPv6 address") from exc
    scope = next((name for name in ("unspecified", "loopback", "multicast", "link_local",
                                    "reserved", "private", "global")
                  if getattr(address, "is_" + name)), "other")
    return {"ip": str(address), "version": address.version, "classification": scope,
            "reputation": None, "note": "Local address scope only. No reputation lookup."}

HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#080d18">
<title>SOC Sentinel | Security Operations Center</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&display=swap" rel="stylesheet">
<style>
:root{color-scheme:dark;--bg:#080d18;--panel:#101827;--panel2:#141f30;--line:#243247;--muted:#8998ad;--text:#edf4ff;--cyan:#49d8e8;--blue:#7192ff;--green:#44d49a;--red:#ff647c;--amber:#f5b85c}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:'DM Sans',sans-serif;min-height:100vh}button,input{font:inherit}button{cursor:pointer}
.topbar{height:72px;padding:0 34px;border-bottom:1px solid var(--line);background:#0c1422;display:flex;align-items:center;justify-content:space-between;position:relative;z-index:3}
.brand{display:flex;align-items:center;gap:12px;font:700 15px 'Space Grotesk';letter-spacing:1.4px}.shield{height:38px;width:38px;border-radius:12px;background:linear-gradient(145deg,#49d8e8,#718cff);display:grid;place-items:center;color:#08111c;font-size:19px}.brand span{color:var(--cyan)}
.top-status,.status-pill{display:inline-flex;align-items:center;gap:9px;color:#9eafc4;font-size:12px}.dot{height:7px;width:7px;border-radius:50%;background:var(--green);box-shadow:0 0 12px #44d49a}
.hidden{display:none!important}
.login-wrap{min-height:calc(100vh - 72px);display:grid;place-items:center;padding:38px 18px;background:radial-gradient(ellipse at 18% 15%,#152940 0,transparent 38%),radial-gradient(ellipse at 85% 80%,#171c38 0,transparent 34%)}
.login-card{width:min(450px,100%);padding:38px;background:rgba(16,24,39,.96);border:1px solid #2b3b53;border-radius:22px;box-shadow:0 28px 90px #0008}
.cyber-tag{display:inline-flex;align-items:center;gap:8px;padding:7px 11px;border-radius:99px;background:#102b35;color:#80e6ef;font-size:10px;letter-spacing:1.1px;font-weight:700;text-transform:uppercase;margin-bottom:22px}.cyber-tag i{height:7px;width:7px;background:var(--green);border-radius:50%}
.kicker{color:var(--cyan);font-weight:700;letter-spacing:1.7px;text-transform:uppercase;font-size:11px;margin-bottom:10px}h1,h2,h3,p{margin-top:0}h1{font:600 29px 'Space Grotesk';margin-bottom:9px}.subtitle,.muted{color:var(--muted);font-size:13px;line-height:1.65}.field{margin:19px 0}.field label{display:block;color:#b8c6d9;font-size:11px;font-weight:700;margin-bottom:8px;letter-spacing:.5px}
input{width:100%;padding:13px 14px;border:1px solid #34445c;background:#0a1220;border-radius:10px;color:var(--text);outline:0}input:focus{border-color:var(--cyan);box-shadow:0 0 0 3px #49d8e81c}
.input-wrap{position:relative}.input-wrap input{padding-right:62px}.toggle{position:absolute;right:9px;top:8px;background:none;border:0;color:#91a7c0;font-size:11px;padding:7px}
.signin,.primary{border:0;border-radius:10px;background:linear-gradient(110deg,#49d8e8,#7491ff);color:#07111c;font-weight:800;padding:13px 17px}.signin{width:100%;margin-top:4px}.signin:hover,.primary:hover{filter:brightness(1.08);transform:translateY(-1px)}
.err{color:var(--red);font-size:12px;min-height:20px;text-align:center;margin-top:10px}.demo{margin-top:20px;padding:14px;background:#0c1b2a;border:1px solid #2a3d52;border-radius:12px;color:#9baec3;font-size:12px;line-height:1.6}.demo strong{color:#e5f0ff}.demo button{width:100%;margin-top:10px;padding:9px;background:#16283c;border:1px solid #35516a;border-radius:8px;color:#a8deeb;font-weight:700}.security-lines{display:flex;justify-content:center;gap:18px;margin-top:19px;color:#8496ac;font-size:11px}.security-lines b{color:var(--cyan)}.secure{text-align:center;color:#657990;font-size:11px;margin-top:15px}
#appbar{position:sticky;top:0}.logout{border:1px solid #34465e;background:#172438;color:#d6e2f1;border-radius:9px;padding:9px 14px;font-weight:700}
main{max-width:1440px;margin:auto;padding:32px 36px 60px}.dashboard-head{display:flex;align-items:center;justify-content:space-between;gap:20px;margin-bottom:25px}.dashboard-head h1{font-size:27px;margin:0 0 5px}.head-right{display:flex;align-items:center;gap:12px}.live-label{color:#8fa3ba;font-size:11px;display:flex;align-items:center;gap:8px}.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px}
.card{background:linear-gradient(145deg,#121d2d,#0f1928);border:1px solid var(--line);border-radius:15px;padding:19px;min-width:0;box-shadow:0 8px 25px #00000012}
.metric-card{position:relative;overflow:hidden}.metric-top{display:flex;justify-content:space-between;align-items:center;color:#aab8ca;font-size:12px}.metric-icon{height:34px;width:34px;border-radius:10px;display:grid;place-items:center;background:#203345;color:var(--cyan);font-size:16px}.metric{font:700 32px 'Space Grotesk';margin-top:16px;letter-spacing:-1px}.metric-note{font-size:11px;color:#7f91a8;margin-top:3px}.metric-card.alert .metric-icon{background:#3c202d;color:var(--red)}.metric-card.high .metric-icon{background:#352c1c;color:var(--amber)}
.section-title{font:600 15px 'Space Grotesk';margin:0}.section-sub{color:var(--muted);font-size:11px;margin-top:5px}
.content-grid{display:grid;grid-template-columns:minmax(0,1.5fr) minmax(300px,.85fr);gap:16px;margin-top:16px}.card-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:17px}
.queue-count{font-size:11px;color:#a8b7c9;background:#1a293c;padding:6px 9px;border-radius:7px}
.table-wrap{overflow-x:auto}table{width:100%;border-collapse:collapse;min-width:640px}th{text-align:left;color:#8293aa;font-size:10px;letter-spacing:.8px;text-transform:uppercase;padding:11px 10px;border-bottom:1px solid #2b394d}td{font-size:12px;padding:13px 10px;border-bottom:1px solid #202e42;color:#d7e2f0}tbody tr:hover{background:#ffffff05}tbody tr:last-child td{border-bottom:0}
.severity,.state{display:inline-flex;align-items:center;border-radius:6px;padding:5px 8px;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.4px}.severity.critical{color:#ff8797;background:#48222f}.severity.high{color:#ffd18a;background:#45351f}.severity.medium{color:#8fceff;background:#203b53}.severity.low{color:#8bdbb9;background:#1e3a35}.state.open{color:#ff9eaa;background:#402632}.state.investigating{color:#ffd18a;background:#44351f}.state.resolved{color:#83d9b3;background:#1c3b32}
.action-btn{border:1px solid #3b566e;background:#17293d;border-radius:7px;color:#a9e7ee;font-size:10px;font-weight:700;padding:7px 10px}.action-btn:disabled{color:#6d9c86;background:#1b302d;border-color:#29483f;cursor:default}
.form-card{margin-top:16px}.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:11px}.form-grid input{min-width:0}.form-footer{display:flex;align-items:center;justify-content:space-between;gap:14px;margin-top:12px}.form-footer .muted{font-size:11px}.primary{font-size:12px;padding:11px 15px}
.activity-card{margin-top:16px}.activity-list{display:grid;gap:0}.activity-item{display:flex;align-items:flex-start;gap:11px;padding:12px 0;border-top:1px solid #223046}.activity-bullet{height:8px;width:8px;border-radius:50%;background:var(--cyan);margin-top:5px;box-shadow:0 0 9px #49d8e866}.activity-copy{font-size:12px;color:#d2deed;line-height:1.45}.activity-copy small{display:block;color:#8293aa;font-size:10px;margin-top:3px}.empty{text-align:center;color:#8193aa;padding:28px 12px;font-size:12px}
@media(max-width:900px){main{padding:25px 20px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.content-grid{grid-template-columns:1fr}}
@media(max-width:560px){.topbar{height:64px;padding:0 16px}.top-status{font-size:10px}main{padding:22px 14px 40px}.grid{gap:10px}.card{padding:15px}.metric{font-size:27px}.dashboard-head{align-items:flex-start;flex-direction:column}.head-right{width:100%;justify-content:space-between}.form-grid{grid-template-columns:1fr}.login-card{padding:27px 22px}.security-lines{gap:12px}}
</style>
</head>
<body>
<header class="topbar"><div class="brand"><div class="shield">✦</div><div>SOC <span>SENTINEL</span></div></div><div class="top-status"><i class="dot"></i> SYSTEM ONLINE</div></header>
<section id="login" class="login-wrap"><div class="login-card">
<div class="cyber-tag"><i></i> Secure SOC Access</div><div class="kicker">Security Operations Center</div>
<h1>Welcome back, analyst</h1><p class="subtitle">Sign in to monitor security events, investigate alerts, and manage incident response.</p>
<form onsubmit="login(event)"><div class="field"><label for="email">WORK EMAIL</label><input id="email" type="email" autocomplete="username" placeholder="analyst@soc.local" required></div>
<div class="field"><label for="password">PASSWORD</label><div class="input-wrap"><input id="password" type="password" autocomplete="current-password" placeholder="Enter your password" required><button type="button" class="toggle" onclick="togglePassword()">SHOW</button></div></div>
<button class="signin" type="submit">Sign in to SOC Sentinel</button><div id="err" class="err"></div></form>
<div class="demo"><strong>Demo analyst account</strong><br>Use the preconfigured local analyst account for portfolio demonstrations.<button type="button" onclick="fillDemo()">Fill demo credentials</button></div>
<div class="security-lines"><span>◉ <b>24/7</b> Monitoring</span><span>◉ <b>JWT</b> Protected</span></div><div class="secure">Authenticated access · SOC Sentinel</div>
</div></section>
<header id="appbar" class="topbar hidden"><div class="brand"><div class="shield">✦</div><div>SOC <span>SENTINEL</span></div></div><div class="head-right"><span class="live-label"><i class="dot"></i> LIVE MONITORING</span><button class="logout" onclick="logout()">Logout</button></div></header>
<main id="app" class="hidden">
<div class="dashboard-head"><div><div class="kicker">Overview / Security posture</div><h1>Security Operations Dashboard</h1><div class="muted">Monitor incoming events, prioritize threats, and manage incident response.</div></div><div class="head-right"><span class="live-label"><i class="dot"></i> API CONNECTED</span></div></div>
<div class="grid">
<div class="card metric-card"><div class="metric-top">Total events <span class="metric-icon">⌁</span></div><div id="events" class="metric">—</div><div class="metric-note">Events received by the platform</div></div>
<div class="card metric-card alert"><div class="metric-top">Open alerts <span class="metric-icon">⚑</span></div><div id="open" class="metric">—</div><div class="metric-note">Awaiting analyst triage</div></div>
<div class="card metric-card high"><div class="metric-top">Critical alerts <span class="metric-icon">✳</span></div><div id="critical" class="metric">—</div><div class="metric-note">Critical severity · open</div></div>
<div class="card metric-card high"><div class="metric-top">High severity <span class="metric-icon">▲</span></div><div id="high" class="metric">—</div><div class="metric-note">High severity · open</div></div>
</div>
<div class="content-grid">
<section class="card"><div class="card-head"><div><h2 class="section-title">Alert queue</h2><div class="section-sub">Review, investigate, and resolve detected activity.</div></div><span id="queueCount" class="queue-count">0 alerts</span></div>
<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Category</th><th>Detection</th><th>Source</th><th>Status</th><th>Action</th></tr></thead><tbody id="alerts"><tr><td colspan="6" class="empty">Loading alerts…</td></tr></tbody></table></div>
</section>
<section class="card"><div class="card-head"><div><h2 class="section-title">Ingest security event</h2><div class="section-sub">Submit a lab event for rule-based analysis.</div></div></div>
<form onsubmit="sendEvent(event)"><div class="form-grid"><input id="ip" aria-label="Target IP or URL" placeholder="Target IP / URL" value="192.0.2.10" required><input id="type" aria-label="Event type" placeholder="Event type" value="authentication"></div>
<div class="form-grid" style="margin-top:11px"><input id="status" aria-label="Event status" placeholder="Status" value="failed"><input id="action" aria-label="Event action" placeholder="Action" value="login"></div>
<input id="message" aria-label="Event details" style="margin-top:11px" placeholder="Message / request details">
<div class="form-footer"><span class="muted">Synthetic / authorized lab data only.</span><button class="primary" type="submit">Analyze event →</button></div></form>
</section>
</div>
<section class="card activity-card"><div class="card-head"><div><h2 class="section-title">Analyst activity</h2><div class="section-sub">Latest events submitted to the monitoring platform.</div></div><span class="queue-count">Recent events</span></div><div id="activity" class="activity-list"><div class="empty">Loading recent activity…</div></div></section>
</main>
<script>
let tok=localStorage.getItem('soc_token');const $=id=>document.getElementById(id);
async function api(u,o={}){o.headers={...(o.headers||{}),Authorization:'Bearer '+tok,'Content-Type':'application/json'};let r=await fetch(u,o);let d=await r.json();if(!r.ok)throw Error(d.detail||'Request failed');return d}
function fillDemo(){$('email').value='analyst@soc.local';$('password').value='ChangeMe123!';$('password').focus()}
function togglePassword(){let p=$('password'),b=document.querySelector('.toggle');p.type=p.type==='password'?'text':'password';b.textContent=p.type==='password'?'SHOW':'HIDE'}
function show(){$('login').classList.add('hidden');$('appbar').classList.remove('hidden');$('app').classList.remove('hidden');refresh()}
async function login(e){e.preventDefault();$('err').textContent='';try{let r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:$('email').value,password:$('password').value})});let d=await r.json();if(!r.ok)throw Error(d.detail||'Invalid credentials');tok=d.access_token;localStorage.setItem('soc_token',tok);show()}catch(x){$('err').textContent=x.message}}
function logout(){localStorage.removeItem('soc_token');location.reload()}
function badge(value,kind){let el=document.createElement('span');el.className=kind+' '+String(value||'').toLowerCase();el.textContent=value||'unknown';return el}
function stamp(value){if(!value)return 'Time unavailable';let d=new Date(value);return isNaN(d)?value:d.toLocaleString()}
async function refresh(){try{let d=await api('/api/dashboard');$('events').textContent=d.events;$('open').textContent=d.open_alerts;$('critical').textContent=d.critical;$('high').textContent=d.high;
let a=await api('/api/alerts');$('queueCount').textContent=a.length+' alerts';
if(!a.length){let tr=document.createElement('tr');tr.innerHTML='<td colspan="6" class="empty">No alerts yet. Submit a lab event to get started.</td>';$('alerts').replaceChildren(tr)}else{
const rows=a.map(alert=>{const row=document.createElement('tr');let sev=row.insertCell();sev.append(badge(alert.severity,'severity'));for(const key of ['category','title','source_ip']){let cell=row.insertCell();cell.textContent=alert[key]??''}let state=row.insertCell();state.append(badge(alert.status,'state'));let action=row.insertCell();let btn=document.createElement('button');btn.className='action-btn';btn.textContent=alert.status==='resolved'?'Resolved':alert.status==='investigating'?'Investigating':'Resolve';btn.disabled=alert.status==='resolved';btn.addEventListener('click',()=>closeAlert(alert.id));action.append(btn);return row});$('alerts').replaceChildren(...rows)}
let events=await api('/api/events');let feed=events.slice(0,5).map(ev=>{let item=document.createElement('div');item.className='activity-item';let bullet=document.createElement('i');bullet.className='activity-bullet';let copy=document.createElement('div');copy.className='activity-copy';copy.textContent=(ev.event_type||'Event')+' · '+(ev.status||'unknown')+' · '+(ev.source_ip||'unknown source');let small=document.createElement('small');small.textContent=stamp(ev.created_at);copy.append(small);item.append(bullet,copy);return item});$('activity').replaceChildren(...(feed.length?feed:[Object.assign(document.createElement('div'),{className:'empty',textContent:'No recent events yet.'})]));
}catch(e){localStorage.removeItem('soc_token');$('login').classList.remove('hidden');$('appbar').classList.add('hidden');$('app').classList.add('hidden');$('err').textContent='Session expired. Please sign in again.'}}
async function closeAlert(id){try{await api('/api/alerts/'+id+'/status',{method:'POST',body:JSON.stringify({status:'resolved'})});refresh()}catch(e){alert(e.message)}}
function targetKind(v){return /^(https?:\/\/|www\.)/i.test(v)?'url':'ip_or_host'}
async function sendEvent(e){e.preventDefault();let target=$('ip').value.trim();if(!target){$('ip').focus();return}try{let d=await api('/api/events',{method:'POST',body:JSON.stringify({source_ip:target,event_type:$('type').value,status:$('status').value,action:$('action').value,message:$('message').value+' [target_type:'+targetKind(target)+']'})});alert(d.detected?'Threat detected and alert created.':'Event ingested.');refresh()}catch(x){alert(x.message)}}
if(tok)show();
</script>
</body>
</html>"""

