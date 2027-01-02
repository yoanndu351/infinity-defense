import os,re,secrets,hashlib
from flask import Flask,request,jsonify,send_file
from werkzeug.security import generate_password_hash,check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
import psycopg
from psycopg.types.json import Jsonb
app=Flask(__name__)
app.config['MAX_CONTENT_LENGTH']=2097152
app.wsgi_app=ProxyFix(app.wsgi_app,x_for=1,x_proto=1)
COOKIE='__Host-id_session'
def db():return psycopg.connect(os.environ['DATABASE_URL'],connect_timeout=10)
with db() as c:
 c.execute('CREATE TABLE IF NOT EXISTS id_accounts(id bigserial PRIMARY KEY,email text UNIQUE NOT NULL,password_hash text NOT NULL)')
 c.execute('CREATE TABLE IF NOT EXISTS id_sessions(token_hash text PRIMARY KEY,account_id bigint NOT NULL REFERENCES id_accounts(id) ON DELETE CASCADE,expires timestamptz NOT NULL)')
 c.execute('CREATE TABLE IF NOT EXISTS id_saves(account_id bigint PRIMARY KEY REFERENCES id_accounts(id) ON DELETE CASCADE,data jsonb NOT NULL,version bigint NOT NULL DEFAULT 1,updated timestamptz NOT NULL DEFAULT now())')
 c.execute('CREATE TABLE IF NOT EXISTS id_limits(key text PRIMARY KEY,hits integer NOT NULL,expires timestamptz NOT NULL)')
DUMMY=generate_password_hash(secrets.token_urlsafe(32),method='scrypt')
def user(c):
 token=request.cookies.get(COOKIE,'')
 return c.execute('SELECT a.id,a.email FROM id_sessions s JOIN id_accounts a ON a.id=s.account_id WHERE s.token_hash=%s AND s.expires>now()',(hashlib.sha256(token.encode()).hexdigest(),)).fetchone() if token else None
def limit(c,key,n,seconds):
 row=c.execute("INSERT INTO id_limits VALUES(%s,1,now()+(%s*interval '1 second')) ON CONFLICT(key) DO UPDATE SET hits=CASE WHEN id_limits.expires<now() THEN 1 ELSE id_limits.hits+1 END,expires=CASE WHEN id_limits.expires<now() THEN EXCLUDED.expires ELSE id_limits.expires END RETURNING hits",(key,seconds)).fetchone()
 c.execute('DELETE FROM id_limits WHERE expires<now()')
 return row[0]>n
@app.before_request
def guard():
 if not request.path.startswith('/api/'):return
 if request.method not in ('GET','HEAD','OPTIONS') and (request.headers.get('Origin')!=request.host_url.rstrip('/') or not request.is_json):return jsonify(error='Origine ou format invalide'),403
 with db() as c:
  if limit(c,'all:'+str(request.remote_addr),180,60):return jsonify(error='Trop de requêtes'),429
@app.after_request
def headers(r):
 r.headers['X-Content-Type-Options']='nosniff'
 r.headers['X-Frame-Options']='DENY'
 r.headers['Referrer-Policy']='same-origin'
 r.headers['Strict-Transport-Security']='max-age=31536000'
 if request.path.startswith('/api/'):r.headers['Cache-Control']='no-store'
 return r
@app.errorhandler(413)
def large(e):return jsonify(error='Sauvegarde trop volumineuse (2 Mo maximum).'),413
@app.errorhandler(500)
def failure(e):return jsonify(error='Erreur serveur. Réessaie plus tard.'),500
@app.get('/')
@app.get('/infinity_defense.html')
def game():
 if not os.path.isfile('infinity_defense.html'):return 'Serveur prêt. Le fichier infinity_defense.html doit encore être publié dans le dépôt.',503
 return send_file('infinity_defense.html')
@app.get('/healthz')
def health():
 with db() as c:c.execute('SELECT 1')
 return jsonify(ok=True)
@app.post('/api/register')
@app.post('/api/login')
def auth():
 data=request.get_json(silent=True)
 if not isinstance(data,dict):return jsonify(error='Identifiants invalides'),400
 email=data.get('email','');password=data.get('password','')
 if not isinstance(email,str) or not isinstance(password,str):return jsonify(error='Identifiants invalides'),400
 email=email.strip().lower()
 if len(email)>254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',email) or not 12<=len(password)<=128:return jsonify(error='E-mail valide et mot de passe de 12 à 128 caractères requis.'),400
 with db() as c:
  blocked=limit(c,'auth-ip:'+str(request.remote_addr),15,900)
  blocked=limit(c,'auth-email:'+hashlib.sha256(email.encode()).hexdigest(),15,900) or blocked
 if blocked:return jsonify(error='Trop de tentatives. Réessaie dans 15 minutes.'),429
 with db() as c:
  if request.path.endswith('/register'):
   row=c.execute('INSERT INTO id_accounts(email,password_hash) VALUES(%s,%s) ON CONFLICT(email) DO NOTHING RETURNING id,email',(email,generate_password_hash(password,method='scrypt'))).fetchone()
   if not row:return jsonify(error='Inscription impossible avec ces informations.'),400
  else:
   found=c.execute('SELECT id,email,password_hash FROM id_accounts WHERE email=%s',(email,)).fetchone()
   valid=check_password_hash(found[2] if found else DUMMY,password)
   if not found or not valid:return jsonify(error='E-mail ou mot de passe incorrect.'),401
   row=found[:2]
  old=request.cookies.get(COOKIE,'')
  if old:c.execute('DELETE FROM id_sessions WHERE token_hash=%s',(hashlib.sha256(old.encode()).hexdigest(),))
  c.execute('DELETE FROM id_sessions WHERE expires<now()')
  token=secrets.token_urlsafe(32)
  c.execute("INSERT INTO id_sessions VALUES(%s,%s,now()+interval '7 days')",(hashlib.sha256(token.encode()).hexdigest(),row[0]))
 r=jsonify(email=row[1]);r.set_cookie(COOKIE,token,max_age=604800,secure=True,httponly=True,samesite='Lax',path='/');return r
@app.get('/api/me')
def me():
 with db() as c:u=user(c)
 return jsonify(email=u[1]) if u else (jsonify(error='Non connecté'),401)
@app.post('/api/logout')
def logout():
 token=request.cookies.get(COOKIE,'')
 with db() as c:c.execute('DELETE FROM id_sessions WHERE token_hash=%s',(hashlib.sha256(token.encode()).hexdigest(),))
 r=jsonify(ok=True);r.delete_cookie(COOKIE,path='/',secure=True,httponly=True,samesite='Lax');return r
@app.route('/api/save',methods=['GET','PUT'])
def save():
 with db() as c:
  u=user(c)
  if not u:return jsonify(error='Reconnecte-toi.'),401
  if request.method=='GET':
   row=c.execute('SELECT data,version,updated FROM id_saves WHERE account_id=%s',(u[0],)).fetchone()
   return jsonify(data=row[0],version=row[1],updated=row[2].isoformat()) if row else jsonify(data=None,version=0)
  body=request.get_json(silent=True)
  if not isinstance(body,dict):return jsonify(error='Sauvegarde invalide'),400
  data=body.get('data');v=body.get('version')
  if not isinstance(v,int) or isinstance(v,bool) or v<0 or not isinstance(data,dict) or not isinstance(data.get('towers'),list) or not isinstance(data.get('bld'),list) or not isinstance(data.get('wave'),(int,float)):return jsonify(error='Sauvegarde invalide'),400
  if v==0:row=c.execute('INSERT INTO id_saves(account_id,data) VALUES(%s,%s) ON CONFLICT(account_id) DO NOTHING RETURNING version',(u[0],Jsonb(data))).fetchone()
  else:row=c.execute('UPDATE id_saves SET data=%s,version=version+1,updated=now() WHERE account_id=%s AND version=%s RETURNING version',(Jsonb(data),u[0],v)).fetchone()
  if not row:return jsonify(error='La sauvegarde en ligne a changé. Recharge-la avant de sauvegarder.'),409
  return jsonify(ok=True,version=row[0])
