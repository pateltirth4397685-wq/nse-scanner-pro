#!/usr/bin/env python3
"""
Local helper for the NSE scanner app's LIVE mode (Dhan). Only needed if the browser
blocks direct calls to api.dhan.co (CORS).

  python dhan_proxy.py
  -> open http://localhost:8787 on this PC
  -> on your phone (same Wi-Fi): http://<PC-IP>:8787

What it does
  * serves nse-scanner.html (keep it in the same folder)
  * forwards ONLY /v2/charts/historical and /v2/charts/intraday to api.dhan.co
    (your token comes from the app with each request; it is never stored here)
  * /master.csv = Dhan instrument list (cached once per day)
  * AUTO TOKEN (no daily token typing): leave "Access Token" blank in the app and start this with
        DHAN_CLIENT_ID=...  DHAN_PIN=...  DHAN_TOTP_SECRET=<base32 secret from Dhan "Setup TOTP">  python dhan_proxy.py
    -> it logs in by itself and refreshes the token whenever it expires.
    Safer variant (no PIN stored): set DHAN_ACCESS_TOKEN=<today's token> once; it keeps renewing it
    (works as long as this runs at least once a day).
    Keep PIN / TOTP secret only on your own PC. Anyone with them can log in to your Dhan account.
Stdlib only, no installs. Set HOST=127.0.0.1 to keep it PC-only.
"""
import os, sys, json, time, hmac, hashlib, base64, struct, threading, getpass, webbrowser, smtplib, ssl, datetime as dt
from email.message import EmailMessage
from urllib.parse import urlencode, quote
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.request import Request, urlopen
from urllib.error import HTTPError

# settings.env (next to this file): KEY=VALUE lines, e.g. ADMIN_EMAIL, ADMIN_PASSWORD, BREVO_API_KEY, MAIL_FROM. Real environment variables win.
for _fn in ("settings.env", ".env"):
    try:
        for _ln in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), _fn), encoding="utf-8-sig"):
            _ln = _ln.strip()
            if _ln and not _ln.startswith("#") and "=" in _ln:
                _k, _v = _ln.split("=", 1)
                _v = _v.strip().strip('"').strip("'")
                if _k.strip() and _v:
                    os.environ.setdefault(_k.strip(), _v)
    except OSError:
        pass

UP = os.getenv("DHAN_UPSTREAM", "https://api.dhan.co").rstrip("/")
MASTER = os.getenv("DHAN_MASTER_URL", "https://images.dhan.co/api-data/api-scrip-master.csv")
HOST, PORT = os.getenv("HOST", "0.0.0.0"), int(os.getenv("PORT", "8787"))
HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, os.getenv("APP_FILE", "nse-scanner.html"))
CACHE = os.path.join(HERE, "master_cache.csv")
AUTH = os.getenv("DHAN_AUTH_URL", "https://auth.dhan.co").rstrip("/")
CID, PIN, TSEC = os.getenv("DHAN_CLIENT_ID", ""), os.getenv("DHAN_PIN", ""), os.getenv("DHAN_TOTP_SECRET", "")
TOKF = os.path.join(HERE, "dhan_token.json")
_tk = {"tok": os.getenv("DHAN_ACCESS_TOKEN", "") or None, "at": 0.0, "loaded": False, "fail": 0.0}
_lock = threading.Lock()
ACCOUNTS = [False]
ACC_WHY = [""]          # why accounts are off (shown only to the person on this PC)
ALLOWED = {"/v2/charts/historical", "/v2/charts/intraday", "/v2/optionchain", "/v2/optionchain/expirylist",
           "/v2/marketfeed/quote", "/v2/marketfeed/ltp", "/v2/marketfeed/ohlc"}
MAIL = {"user": os.getenv("MAIL_USER", ""), "pw": os.getenv("MAIL_APP_PASSWORD", ""), "to": os.getenv("MAIL_TO", ""),
        "host": os.getenv("MAIL_SMTP", "smtp.gmail.com"), "port": int(os.getenv("MAIL_PORT", "465"))}
_sent = []
EMBED = None   # single-file build puts the app HTML here (base64)


BREVO = {"key": os.getenv("BREVO_API_KEY", ""), "from": os.getenv("MAIL_FROM", "") or os.getenv("MAIL_USER", "")}


def _brevo_on():
    return bool(BREVO["key"] and BREVO["from"])


GAS = {"url": os.getenv("GAS_MAIL_URL", "").strip(), "key": os.getenv("GAS_MAIL_KEY", "").strip()}


def _gas_on():
    return bool(GAS["url"].startswith("https://") and GAS["key"])


def _deliver(to, subject, body):
    """One e-mail. Google Apps Script relay (Gmail over HTTPS), or Brevo HTTPS API, else Gmail SMTP."""
    if _gas_on():
        req = Request(GAS["url"], method="POST", data=json.dumps({"key": GAS["key"], "to": to, "subject": str(subject)[:150], "body": str(body)[:20000]}).encode(),
                      headers={"Content-Type": "text/plain;charset=utf-8"})
        try:
            out = urlopen(req, timeout=40).read().decode("utf8", "ignore")
        except HTTPError as e:
            raise RuntimeError("Google mail relay error %s" % e.code)
        if '"ok":true' not in out.replace(" ", ""):
            raise RuntimeError("Google mail relay: " + out[:160])
        return
    if _brevo_on():
        req = Request(os.getenv("BREVO_URL", "https://api.brevo.com/v3/smtp/email"), method="POST",
                                     data=json.dumps({"sender": {"name": "NSE Scanner", "email": BREVO["from"]}, "to": [{"email": to}],
                                                      "subject": str(subject)[:150], "textContent": str(body)[:20000]}).encode(),
                                     headers={"api-key": BREVO["key"], "Content-Type": "application/json", "Accept": "application/json"})
        try:
            urlopen(req, timeout=30).read()
        except HTTPError as e:
            raise RuntimeError("Brevo error %s: %s" % (e.code, e.read()[:200].decode("utf8", "ignore")))
        return
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = MAIL["user"], to, str(subject)[:150]
    m.set_content(str(body)[:20000])
    with smtplib.SMTP_SSL(MAIL["host"], MAIL["port"], context=ssl.create_default_context(), timeout=30) as sm:
        sm.login(MAIL["user"], MAIL["pw"])
        sm.send_message(m)


def mail_selftest():
    """Start-up check of the mail settings, printed in the console (never prints the key)."""
    print("--- OTP mail check ---")
    if _gas_on():
        print("Google Apps Script mail relay is set. OTP mails go from your Google account over HTTPS (works on Render).")
    elif _brevo_on():
        print("Brevo key loaded: %d characters (a real key is ~70-90)  |  sender: %s" % (len(BREVO["key"]), BREVO["from"]))
        if not BREVO["key"].startswith("xkeysib-"):
            print("!! BREVO_API_KEY does not start with 'xkeysib-' - copy the whole key again (use Notepad Ctrl+V).")
        if "@" not in BREVO["from"]:
            print("!! MAIL_FROM is not an e-mail address.")
        try:
            req = Request(os.getenv("BREVO_SENDERS_URL", "https://api.brevo.com/v3/senders"), headers={"api-key": BREVO["key"], "Accept": "application/json"})
            with urlopen(req, timeout=20) as r:
                sd = json.loads(r.read()).get("senders", [])
            mine = [x for x in sd if str(x.get("email", "")).lower() == BREVO["from"].lower()]
            if not mine:
                print("!! Brevo key is OK but %s is NOT in your Brevo Senders list. Add it: Brevo -> Senders, Domains & Dedicated IPs -> Senders." % BREVO["from"])
            elif not mine[0].get("active", True):
                print("!! Sender %s exists but is NOT verified yet. Open the verification mail from Brevo and confirm it." % BREVO["from"])
            else:
                print("OK: Brevo key accepted and sender %s is verified. OTP mails will be sent." % BREVO["from"])
        except HTTPError as e:
            print("!! Brevo rejected the key (HTTP %s). Create a NEW API key in Brevo and put it in settings.env." % e.code if e.code in (401, 403) else "!! Brevo check failed: HTTP %s" % e.code)
        except Exception as e:
            print("!! Could not reach Brevo:", e)
    elif MAIL["user"] and MAIL["pw"]:
        print("Gmail SMTP configured for", MAIL["user"], "(works on your PC; blocked on Render free plan)")
    elif BREVO["key"] or BREVO["from"]:
        print("!! Brevo is half set: BREVO_API_KEY is %s and MAIL_FROM is %s in settings.env. Both are needed." % ("set" if BREVO["key"] else "MISSING", "set" if BREVO["from"] else "MISSING"))
        print("   OTP is shown in this window and in Admin panel > Unverified meanwhile.")
    else:
        print("Mail NOT configured -> OTP is shown in this window and in Admin panel > Unverified.")
        print("To send OTP by e-mail: put BREVO_API_KEY=... and MAIL_FROM=... in settings.env (see settings.env.example).")
    print("----------------------")


def mail_ok():
    return _gas_on() or _brevo_on() or bool(MAIL["user"] and MAIL["pw"] and (MAIL["to"] or MAIL["user"]))


def send_mail(subject, body):
    """Send one alert e-mail to the configured address only (rate limited)."""
    now = time.time()
    _sent[:] = [t for t in _sent if now - t < 3600]
    if len(_sent) >= 40:
        raise RuntimeError("mail rate limit (40/hour)")
    _deliver(MAIL["to"] or MAIL["user"] or BREVO["from"], subject, body)
    _sent.append(now)


def _totp(secret, now=None):
    s = "".join(ch for ch in str(secret).upper() if ch.isalnum()).rstrip("=")      # ignore spaces, dashes, quotes
    try:
        key = base64.b32decode(s + "=" * (-len(s) % 8))
    except Exception:
        raise ValueError("TOTP secret is not valid (it must be the Base32 text: letters A-Z and digits 2-7 only)")
    h = hmac.new(key, struct.pack(">Q", int((now or time.time()) // 30)), hashlib.sha1).digest()
    o = h[-1] & 15
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 10 ** 6:06d}"


def _generate():
    if not (CID and PIN and TSEC):
        return None
    q = dict(dhanClientId=CID, pin=PIN, totp=_totp(TSEC))
    for url, data in ((AUTH + "/app/generateAccessToken?" + urlencode(q), b""), (AUTH + "/app/generateAccessToken", urlencode(q).encode())):
        try:
            with urlopen(Request(url, data=data, method="POST"), timeout=30) as r:
                tok = json.loads(r.read()).get("accessToken")
            if tok:
                return tok
        except Exception as e:
            print("login attempt failed:", e)
    return None


def _renew(tok):
    try:
        with urlopen(Request(UP + "/v2/RenewToken", headers={"access-token": tok, "dhanClientId": CID, "Content-Type": "application/json"}), timeout=30) as r:
            j = json.loads(r.read())
        return j.get("accessToken") or j.get("access_token") or j.get("token")
    except Exception:
        return None


def auto_token(force=False):
    """Managed token: saved file -> RenewToken -> PIN+TOTP login."""
    with _lock:
        if not _tk["loaded"]:
            _tk["loaded"] = True
            envt = os.getenv("DHAN_ACCESS_TOKEN", "")
            try:
                sv = json.load(open(TOKF))
            except Exception:
                sv = {}
            if sv.get("token") and sv.get("env", "") == envt:      # resume the renewed token from last run
                _tk["tok"], _tk["at"] = sv["token"], float(sv.get("at", 0))
        age = time.time() - _tk["at"]
        if force or not _tk["tok"] or age > 90 * 60:
            if time.time() - _tk["fail"] > 30 or force:
                new = (_renew(_tk["tok"]) if _tk["tok"] else None) or _generate()
                if new:
                    _tk["tok"], _tk["at"] = new, time.time()
                    try:
                        json.dump(dict(token=new, at=_tk["at"], env=os.getenv("DHAN_ACCESS_TOKEN", "")), open(TOKF, "w"))
                    except OSError:
                        pass
                    print(time.strftime("%H:%M:%S"), "token refreshed")
                else:
                    _tk["fail"] = time.time()
        return _tk["tok"]


# ---------------------------------------------------------------------------------------------
#  USER ACCOUNTS  (register + e-mail OTP -> admin approves -> user can log in)
#  SQLite file nse_users.db next to this script. Passwords: PBKDF2-SHA256 (never stored in clear).
#  Accounts are ON only when an admin exists (created at start-up). Without admin the app works as before.
# ---------------------------------------------------------------------------------------------
import sqlite3, secrets, re
DBF = os.path.join(HERE, os.getenv("USERS_DB", "nse_users.db"))
_db, _dbl = None, threading.RLock()
_otp_sent = []
_otp_plain = {}      # (email, purpose) -> (code, expiry); kept in memory ONLY when the mail could not be delivered, shown to the admin
PBK = 200000
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-']+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def _clean_dburl(v):
    v = (v or "").strip()
    for key in ("mongodb+srv://", "mongodb://", "postgresql://", "postgres://"):   # also accepts a pasted  psql '...'  / mongosh "..." command
        k = v.find(key)
        if k >= 0:
            v = v[k:]
            break
    v = v.strip().strip("'\"").strip()
    if v.startswith("postgres://"):
        v = "postgresql://" + v[len("postgres://"):]
    return v.split("'")[0].split('"')[0].split()[0] if v else ""


DATABASE_URL = _clean_dburl(os.getenv("MONGODB_URI") or os.getenv("DATABASE_URL", ""))
IS_MONGO = DATABASE_URL.startswith("mongodb")
try:
    LOGIN_OTP = os.getenv("LOGIN_OTP", "1") != "0"
    OTP_MIN = max(1, min(120, int(os.getenv("OTP_MINUTES", "10"))))
except ValueError:
    OTP_MIN = 10


class _Row:
    """Row usable as r["name"], r[0], dict(r)."""
    def __init__(self, names, vals):
        self._n, self._v = list(names), list(vals)

    def __getitem__(self, k):
        return self._v[k] if isinstance(k, int) else self._v[self._n.index(k)]

    def keys(self):
        return list(self._n)


class _Cur:
    def __init__(self, cur):
        self.c = cur
        self.names = [d[0] if not isinstance(d, dict) else d["name"] for d in (cur.description or [])]

    def fetchone(self):
        r = self.c.fetchone()
        return _Row(self.names, r) if r is not None else None

    def fetchall(self):
        return [_Row(self.names, r) for r in self.c.fetchall()]

    def __iter__(self):
        return iter(self.fetchall())


def _pg_parts(url):
    """postgresql://user:password@host:port/dbname?... -> parts. Works even when the password contains @ # / ? (not URL-escaped)."""
    from urllib.parse import unquote
    if "://" not in url or "@" not in url:
        raise ValueError("DATABASE_URL is not a real link. It must look like postgresql://user:password@host:5432/postgres - replace the placeholder text in settings.env, or delete the DATABASE_URL line to use the local file database.")
    rest = url.split("://", 1)[1]
    cred, _, hostpart = rest.rpartition("@")
    user, _, pw = cred.partition(":")
    hp, _, path = hostpart.partition("/")
    host, _, port = hp.partition(":")
    dbn = path.split("?")[0] or "postgres"
    return unquote(user), unquote(pw), host, int(port or 5432), dbn


class _PG:
    """Tiny sqlite-like wrapper over pg8000 (pure-python Postgres driver) so the account code is the same for both databases."""
    def __init__(self, url):
        self.url, self.conn = url, None
        self._connect()

    def _connect(self):
        try:
            import pg8000.dbapi as pg
        except ImportError:
            print("Installing the Postgres driver (pg8000)...")
            import subprocess
            subprocess.check_call([sys.executable, "-m", "pip", "install", "--quiet", "--user", "--break-system-packages", "pg8000"])
            import site, importlib
            importlib.invalidate_caches()
            sys.path.append(site.getusersitepackages())
            import pg8000.dbapi as pg
        user, pw, host, port, dbn = _pg_parts(self.url)
        local = host in ("localhost", "127.0.0.1")
        self.conn = pg.connect(user=user, password=pw, host=host, port=port, database=dbn, ssl_context=None if local else True, timeout=30)
        self.conn.autocommit = True

    def execute(self, sql, params=()):
        sql = sql.replace("?", "%s")
        for attempt in (0, 1):
            try:
                cur = self.conn.cursor()
                cur.execute(sql, tuple(params))
                return _Cur(cur)
            except Exception as e:
                if attempt == 0 and e.__class__.__name__ in ("InterfaceError", "OperationalError", "DatabaseError") and "does not exist" not in str(e):
                    try:
                        self._connect()
                        continue
                    except Exception:
                        pass
                raise

    def commit(self):
        pass


class _MRes:
    def __init__(self, rows):
        self.rows = rows

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)

    def __iter__(self):
        return iter(self.rows)


class _Mongo:
    """MongoDB (Atlas free tier) behind the same tiny sqlite-like interface, so the account code is identical for SQLite / Postgres / MongoDB."""
    COLS = {"users": ["id", "email", "salt", "pw", "role", "status", "verified", "created", "last_login", "until"],
            "otps": ["email", "purpose", "code", "salt", "exp", "tries", "sent"],
            "sessions": ["h", "uid", "exp"], "fails": ["k", "t"]}
    DEF = {"users": {"role": "user", "status": "pending", "verified": 0, "last_login": None, "until": None, "salt": None, "pw": None, "created": None},
           "otps": {"tries": 0}}

    def __init__(self, url, client=None):
        if client is None:
            try:
                import pymongo
            except ImportError:
                print("Installing the MongoDB driver (pymongo)...")
                import subprocess
                subprocess.check_call([sys.executable, "-m", "pip", "install", "--quiet", "--user", "--break-system-packages", "pymongo"])
                import site, importlib
                importlib.invalidate_caches()
                sys.path.append(site.getusersitepackages())
                import pymongo
            client = pymongo.MongoClient(url, serverSelectionTimeoutMS=20000)
            client.admin.command("ping")
        self.cli = client
        try:
            self.d = client.get_default_database()
        except Exception:
            self.d = client["nse_scanner"]
        self.d["users"].create_index("email", unique=True)
        self.d["sessions"].create_index("h", unique=True)
        self.d["otps"].create_index([("email", 1), ("purpose", 1)], unique=True)

    def commit(self):
        pass

    # ---- helpers -------------------------------------------------
    def _next_id(self):
        r = self.d["counters"].find_one_and_update({"_id": "users"}, {"$inc": {"n": 1}}, upsert=True, return_document=True)
        return int(r["n"])

    @staticmethod
    def _lit(tok, it):
        tok = tok.strip()
        if tok == "?":
            return next(it)
        if tok.lower() == "null":
            return None
        if tok.startswith("'"):
            return tok[1:-1]
        return float(tok) if "." in tok else int(tok)

    def _where(self, w, it):
        f = {}
        for c in [x.strip() for x in w.split(" and ")]:
            m = re.match(r"^(?:\w+\.)?(\w+)\s*(=|<|>)\s*(.+)$", c)
            col, op, val = m.group(1), m.group(2), m.group(3).strip()
            if val.startswith("(select id from users where email=?)"):
                u = self.d["users"].find_one({"email": next(it)})
                v = u["id"] if u else -1
            else:
                v = self._lit(val, it)
            f[col] = v if op == "=" else {("$lt" if op == "<" else "$gt"): v}
        return f

    def _row(self, table, doc, cols=None):
        names = cols or self.COLS[table]
        return _Row(names, [doc.get(n) for n in names])

    # ---- the SQL subset the account code uses ----------------------
    def execute(self, sql, params=()):
        q = " ".join(sql.split())
        it = iter(params)
        low = q.lower()
        if low.startswith("select"):
            return self._select(q, it)
        if low.startswith("insert into"):
            return self._insert(q, it)
        if low.startswith("update"):
            m = re.match(r"^update (\w+) set (.*?) where (.*)$", q, re.I)
            t, sets, w = m.group(1), m.group(2), m.group(3)
            upd, inc = {}, {}
            for a in [x.strip() for x in sets.split(",")]:
                col, val = [z.strip() for z in a.split("=", 1)]
                if re.match(r"^%s\s*\+\s*1$" % col, val):
                    inc[col] = 1
                else:
                    upd[col] = self._lit(val, it)
            op = {}
            if upd:
                op["$set"] = upd
            if inc:
                op["$inc"] = inc
            self.d[t].update_many(self._where(w, it), op)
            return _MRes([])
        if low.startswith("delete from"):
            m = re.match(r"^delete from (\w+) where (.*)$", q, re.I)
            self.d[m.group(1)].delete_many(self._where(m.group(2), it))
            return _MRes([])
        return _MRes([])      # "create table ..." etc. are not needed

    def _insert(self, q, it):
        m = re.match(r"^insert into (\w+)\((.*?)\) values\((.*?)\)(?: on conflict.*)?$", q, re.I)
        t = m.group(1)
        cols = [c.strip() for c in m.group(2).split(",")]
        vals = [self._lit(v, it) for v in m.group(3).split(",")]
        doc = dict(self.DEF.get(t, {}))
        doc.update(zip(cols, vals))
        if t == "users":
            doc["id"] = self._next_id()
            self.d["users"].insert_one(doc)
        elif t == "otps":
            self.d["otps"].replace_one({"email": doc["email"], "purpose": doc["purpose"]}, doc, upsert=True)
        else:
            self.d[t].insert_one(doc)
        return _MRes([])

    def _select(self, q, it):
        if q.startswith("select u.* from sessions s join users u"):
            h, now = next(it), next(it)
            s = self.d["sessions"].find_one({"h": h, "exp": {"$gt": now}})
            u = self.d["users"].find_one({"id": s["uid"]}) if s else None
            return _MRes([self._row("users", u)] if u else [])
        m = re.match(r"^select (.*?) from (\w+)(?: where (.*?))?(?: order by (.*?))?(?: limit (\d+))?$", q, re.I)
        cols, t, w, order, lim = m.group(1).strip(), m.group(2), m.group(3), m.group(4), m.group(5)
        f = self._where(w, it) if w else {}
        if cols.lower() == "count(*)":
            return _MRes([_Row(["count"], [self.d[t].count_documents(f)])])
        docs = list(self.d[t].find(f))
        if order:
            docs.sort(key=lambda x: (x.get("created") or 0), reverse=True)
            docs.sort(key=lambda x: 0 if (x.get("status") == "pending" and x.get("verified") == 1) else 1)
        if lim:
            docs = docs[:int(lim)]
        if cols == "1":
            return _MRes([_Row(["1"], [1]) for _ in docs])
        if cols == "*":
            return _MRes([self._row(t, x) for x in docs])
        names = [c.strip() for c in cols.split(",")]
        return _MRes([self._row(t, x, names) for x in docs])


def db():
    global _db
    with _dbl:
        if _db is None and IS_MONGO:
            _db = _Mongo(DATABASE_URL)
            return _db
        if _db is None:
            if DATABASE_URL:
                _db = _PG(DATABASE_URL)
                for q in ("create table if not exists users(id serial primary key, email text unique not null, salt text, pw text, role text default 'user', status text default 'pending', verified integer default 0, created double precision, last_login double precision, until double precision)",
                          "create table if not exists otps(email text, purpose text, code text, salt text, exp double precision, tries integer default 0, sent double precision, primary key(email, purpose))",
                          "create table if not exists sessions(h text primary key, uid integer, exp double precision)",
                          "create table if not exists fails(k text, t double precision)"):
                    _db.execute(q)
                return _db
            _db = sqlite3.connect(DBF, check_same_thread=False)
            _db.row_factory = sqlite3.Row
            _db.executescript("""
create table if not exists users(id integer primary key autoincrement, email text unique not null, salt text, pw text,
  role text default 'user', status text default 'pending', verified integer default 0, created real, last_login real, until real);
create table if not exists otps(email text, purpose text, code text, salt text, exp real, tries integer default 0, sent real, primary key(email, purpose));
create table if not exists sessions(h text primary key, uid integer, exp real);
create table if not exists fails(k text, t real);""")
            _db.commit()
        return _db


def _hpw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), PBK).hex()


def admin_exists():
    with _dbl:
        return db().execute("select 1 from users where role='admin' and status='approved' limit 1").fetchone() is not None


def setup_admin(email, pw):
    email = email.strip().lower()
    salt = secrets.token_hex(16)
    with _dbl:
        d = db()
        if d.execute("select 1 from users where email=?", (email,)).fetchone():
            d.execute("update users set salt=?,pw=?,role='admin',status='approved',verified=1,until=null where email=?", (salt, _hpw(pw, salt), email))
        else:
            d.execute("insert into users(email,salt,pw,role,status,verified,created) values(?,?,?,'admin','approved',1,?)", (email, salt, _hpw(pw, salt), time.time()))
        d.commit()


def _fails(key, window=900):
    with _dbl:
        d = db()
        d.execute("delete from fails where t<?", (time.time() - 86400,))
        return d.execute("select count(*) from fails where k=? and t>?", (key, time.time() - window)).fetchone()[0]


def _fail_add(key):
    with _dbl:
        db().execute("insert into fails(k,t) values(?,?)", (key, time.time()))
        db().commit()


def mail_to(to, subject, body):
    """OTP / notification mail through the configured Gmail account. Returns False if mail is not configured."""
    if not (_gas_on() or _brevo_on() or (MAIL["user"] and MAIL["pw"])):
        return False
    now = time.time()
    _otp_sent[:] = [t for t in _otp_sent if now - t < 3600]
    if len(_otp_sent) >= 60:
        raise RuntimeError("mail rate limit (60/hour)")
    _deliver(to, subject[:150], body[:5000])
    _otp_sent.append(now)
    return True


def otp_send(email, purpose):
    with _dbl:
        d = db()
        r = d.execute("select sent from otps where email=? and purpose=?", (email, purpose)).fetchone()
        if r and time.time() - r["sent"] < 45:
            raise ValueError("Please wait a minute before asking for another code")
        code = "%06d" % secrets.randbelow(10 ** 6)
        salt = secrets.token_hex(8)
        d.execute("insert into otps(email,purpose,code,salt,exp,tries,sent) values(?,?,?,?,?,0,?) on conflict(email,purpose) do update set code=excluded.code,salt=excluded.salt,exp=excluded.exp,tries=0,sent=excluded.sent",
                  (email, purpose, hashlib.sha256((code + salt).encode()).hexdigest(), salt, time.time() + OTP_MIN * 60, time.time()))
        d.commit()
    why = {"verify": "verify your new NSE Scanner account", "login": "log in to NSE Scanner"}.get(purpose, "reset your NSE Scanner password")
    try:
        sent = mail_to(email, "NSE Scanner code: " + code, f"Your code to {why} is {code}\nIt is valid for {OTP_MIN} minutes. If you did not ask for it, ignore this mail.")
    except Exception as e:
        print("OTP mail failed:", e)
        sent = False
    if not sent:
        _otp_plain[(email, purpose)] = (code, time.time() + OTP_MIN * 60)
        print(f"*** OTP for {email}: {code}   (mail is not configured or failed - tell the user this code) ***")
    else:
        _otp_plain.pop((email, purpose), None)
    return sent


def otp_check(email, purpose, code):
    with _dbl:
        d = db()
        r = d.execute("select * from otps where email=? and purpose=?", (email, purpose)).fetchone()
        if not r or r["exp"] < time.time():
            raise ValueError("Code expired - ask for a new one")
        if r["tries"] >= 5:
            raise ValueError("Too many wrong tries - ask for a new code")
        ok = hmac.compare_digest(r["code"], hashlib.sha256((str(code).strip() + r["salt"]).encode()).hexdigest())
        if not ok:
            d.execute("update otps set tries=tries+1 where email=? and purpose=?", (email, purpose))
            d.commit()
            raise ValueError("Wrong code")
        d.execute("delete from otps where email=? and purpose=?", (email, purpose))
        d.commit()


# ---- Google Authenticator (TOTP) 2-step login. The secret is kept in the otps table as purpose "totp" (no schema change needed).
_tfa_pending = {}     # uid -> (secret, expiry)   secret waiting for the user to confirm with a first code
_tfa_used = {}        # (email, step) -> True     a code can be used only once


def tfa_get(email):
    with _dbl:
        r = db().execute("select * from otps where email=? and purpose=?", (email, "totp")).fetchone()
    return r["code"] if r else None


def tfa_save(email, secret):
    with _dbl:
        d = db()
        d.execute("insert into otps(email,purpose,code,salt,exp,tries,sent) values(?,?,?,?,?,0,?) on conflict(email,purpose) do update set code=excluded.code,salt=excluded.salt,exp=excluded.exp,tries=0,sent=excluded.sent",
                  (email, "totp", secret, "", 9999999999, 0))
        d.commit()


def tfa_clear(email):
    with _dbl:
        d = db()
        d.execute("delete from otps where email=? and purpose=?", (email, "totp"))
        d.commit()


def tfa_ok(secret, code):
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != 6:
        return False
    now = time.time()
    for off in (-30, 0, 30):
        if hmac.compare_digest(_totp(secret, now + off), code):
            return True
    return False


def tfa_qr(email, secret):
    uri = "otpauth://totp/NSE%20Scanner:" + quote(email) + "?secret=" + secret + "&issuer=NSE%20Scanner&digits=6&period=30"
    svg = ""
    try:
        import segno
        svg = segno.make(uri, error="m").svg_inline(scale=5, border=2, dark="#000", light="#fff")
    except Exception:
        pass
    return uri, svg


def _dhan_auto():
    return bool(CID and ((PIN and TSEC) or _tk["tok"]))


def _email(j):
    e = str(j.get("email", "")).strip().lower()
    if not EMAIL_RE.match(e) or len(e) > 120:
        raise ValueError("Enter a valid e-mail address")
    return e


def _pw(j, key="password"):
    p = str(j.get(key, ""))
    if len(p) < 8 or len(p) > 100:
        raise ValueError("Password must be at least 8 characters")
    return p


def user_from_token(tok):
    if not tok:
        return None
    h = hashlib.sha256(tok.encode()).hexdigest()
    with _dbl:
        d = db()
        r = d.execute("select u.* from sessions s join users u on u.id=s.uid where s.h=? and s.exp>?", (h, time.time())).fetchone()
        if not r or r["status"] != "approved" or not r["verified"] or (r["until"] and r["until"] < time.time()):
            return None
        return dict(r)


def _session(d, r):
    t = secrets.token_urlsafe(32)
    with _dbl:
        d.execute("insert into sessions(h,uid,exp) values(?,?,?)", (hashlib.sha256(t.encode()).hexdigest(), r["id"], time.time() + 7 * 86400))
        d.execute("update users set last_login=? where id=?", (time.time(), r["id"]))
        d.execute("delete from sessions where exp<?", (time.time(),))
        d.commit()
    return 200, {"ok": True, "token": t, "email": r["email"], "role": r["role"], "dhan_auto": _dhan_auto()}


def auth_api(path, j, tok, ip):
    """Returns (status, dict). Raises ValueError for user-facing 400s."""
    d = db()
    if path == "/auth/register":
        if _fails("reg|" + ip, 3600) >= 10:
            return 429, {"error": "Too many sign-ups from this device. Try later."}
        _fail_add("reg|" + ip)
        e, p = _email(j), _pw(j)
        salt = secrets.token_hex(16)
        with _dbl:
            r = d.execute("select verified from users where email=?", (e,)).fetchone()
            if r and r["verified"]:
                return 409, {"error": "This e-mail is already registered. Please log in (or use Forgot password)."}
            if r:
                d.execute("update users set salt=?,pw=? where email=?", (salt, _hpw(p, salt), e))
            else:
                d.execute("insert into users(email,salt,pw,created) values(?,?,?,?)", (e, salt, _hpw(p, salt), time.time()))
            d.commit()
        sent = otp_send(e, "verify")
        return 200, {"ok": True, "mailed": sent}
    if path == "/auth/resend":
        e = _email(j)
        with _dbl:
            r = d.execute("select verified from users where email=?", (e,)).fetchone()
        if r and not r["verified"]:
            return 200, {"ok": True, "mailed": otp_send(e, "verify")}
        return 200, {"ok": True, "mailed": True}
    if path == "/auth/verify":
        e = _email(j)
        otp_check(e, "verify", j.get("otp", ""))
        with _dbl:
            d.execute("update users set verified=1 where email=?", (e,))
            d.commit()
            admins = [r["email"] for r in d.execute("select email from users where role='admin'")]
        def _tell():
            for a in admins:
                try:
                    mail_to(a, "NSE Scanner: new user waiting for approval", f"{e} verified their e-mail and is waiting for your approval.\nOpen the app -> Admin tab -> Approve.")
                except Exception:
                    pass
        threading.Thread(target=_tell, daemon=True).start()
        return 200, {"ok": True, "status": "pending"}
    if path == "/auth/login":
        e = _email(j)
        p = str(j.get("password", ""))
        if _fails("login|" + e) >= 5 or _fails("loginip|" + ip) >= 30:
            return 429, {"error": "Too many wrong attempts. Wait 15 minutes."}
        with _dbl:
            r = d.execute("select * from users where email=?", (e,)).fetchone()
        if not r or not hmac.compare_digest(r["pw"] or "", _hpw(p, r["salt"])):
            _fail_add("login|" + e)
            _fail_add("loginip|" + ip)
            return 401, {"error": "Wrong e-mail or password"}
        if not r["verified"]:
            return 403, {"code": "unverified", "error": "E-mail not verified yet. Enter the code we sent you."}
        if r["status"] == "pending":
            return 403, {"code": "pending", "error": "Waiting for admin approval. You can log in after the admin approves you."}
        if r["status"] in ("rejected", "blocked"):
            return 403, {"code": r["status"], "error": "Your access was %s by the admin." % r["status"]}
        if r["until"] and r["until"] < time.time():
            return 403, {"code": "expired", "error": "Your access period has ended. Ask the admin to renew it."}
        if LOGIN_OTP and r["role"] != "admin" and tfa_get(e):
            return 200, {"ok": True, "otp": True, "mode": "totp"}
        if LOGIN_OTP and r["role"] != "admin":
            try:
                sent = otp_send(e, "login")
            except ValueError:
                sent = False      # a code was sent a few seconds ago - the user can still type it
            return 200, {"ok": True, "otp": True, "mode": "email", "mailed": sent}
        return _session(d, r)
    if path == "/auth/login2":
        e = _email(j)
        if _fails("login|" + e) >= 5 or _fails("loginip|" + ip) >= 30:
            return 429, {"error": "Too many wrong attempts. Wait 15 minutes."}
        sec = tfa_get(e)
        try:
            if sec:
                code = str(j.get("otp", ""))
                step = int(time.time() // 30)
                if not tfa_ok(sec, code) or _tfa_used.get((e, code)):
                    raise ValueError("Wrong code from Google Authenticator")
                _tfa_used[(e, code)] = True
                for k in [k for k in _tfa_used if k[0] == e and len(_tfa_used) > 500]:
                    _tfa_used.pop(k, None)
            else:
                otp_check(e, "login", j.get("otp", ""))
        except ValueError as ex:
            _fail_add("login|" + e)
            _fail_add("loginip|" + ip)
            return 401, {"error": str(ex)}
        with _dbl:
            r = d.execute("select * from users where email=?", (e,)).fetchone()
        if not r or not r["verified"] or r["status"] != "approved" or (r["until"] and r["until"] < time.time()):
            return 403, {"error": "Access not allowed"}
        st, out = _session(d, r)
        if st == 200 and not sec:
            out["need2fa"] = True
        return st, out
    if path == "/auth/_unused":
        t = secrets.token_urlsafe(32)
        with _dbl:
            d.execute("insert into sessions(h,uid,exp) values(?,?,?)", (hashlib.sha256(t.encode()).hexdigest(), r["id"], time.time() + 7 * 86400))
            d.execute("update users set last_login=? where id=?", (time.time(), r["id"]))
            d.execute("delete from sessions where exp<?", (time.time(),))
            d.commit()
        return 200, {"ok": True, "token": t, "email": r["email"], "role": r["role"], "dhan_auto": _dhan_auto()}
    if path in ("/auth/2fa/new", "/auth/2fa/confirm"):
        u = user_from_token(tok)
        if not u:
            return 401, {"error": "login required"}
        if path == "/auth/2fa/new":
            sec = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
            _tfa_pending[u["id"]] = (sec, time.time() + 900)
            uri, svg = tfa_qr(u["email"], sec)
            return 200, {"ok": True, "secret": sec, "uri": uri, "svg": svg}
        pend = _tfa_pending.get(u["id"])
        if not pend or pend[1] < time.time():
            return 400, {"error": "Setup expired - start again"}
        if not tfa_ok(pend[0], j.get("code", "")):
            return 400, {"error": "Wrong code. Check the code in Google Authenticator and try again."}
        tfa_save(u["email"], pend[0])
        _tfa_pending.pop(u["id"], None)
        return 200, {"ok": True}
    if path == "/auth/logout":
        if tok:
            with _dbl:
                d.execute("delete from sessions where h=?", (hashlib.sha256(tok.encode()).hexdigest(),))
                d.commit()
        return 200, {"ok": True}
    if path == "/auth/forgot":
        e = _email(j)
        if _fails("forgot|" + ip, 3600) >= 10:
            return 429, {"error": "Too many requests. Try later."}
        _fail_add("forgot|" + ip)
        with _dbl:
            r = d.execute("select verified from users where email=?", (e,)).fetchone()
        if r and r["verified"]:
            try:
                otp_send(e, "reset")
            except ValueError as ex:
                return 429, {"error": str(ex)}
        return 200, {"ok": True}
    if path == "/auth/reset":
        e, p = _email(j), _pw(j, "password")
        otp_check(e, "reset", j.get("otp", ""))
        salt = secrets.token_hex(16)
        with _dbl:
            d.execute("update users set salt=?,pw=? where email=?", (salt, _hpw(p, salt), e))
            d.execute("delete from sessions where uid=(select id from users where email=?)", (e,))
            d.commit()
        return 200, {"ok": True}
    return 404, {"error": "not found"}


SHF = os.path.join(HERE, "dhan_shared.json")


def dhan_share(cid, tok):
    """Admin enters Dhan Client ID + access token once; every approved user then uses this connection."""
    global CID
    cid, tok = str(cid).strip(), str(tok).strip()
    if not (3 <= len(cid) <= 20) or len(tok) < 20:
        raise ValueError("Enter a valid Dhan Client ID and Access Token")
    with _lock:
        CID = cid
        _tk.update(tok=tok, at=time.time(), loaded=True, fail=0.0)
    try:
        json.dump({"cid": cid, "token": tok, "at": time.time()}, open(SHF, "w"))
    except OSError:
        pass


def dhan_shared_load():
    global CID
    if _dhan_auto():
        return
    try:
        sv = json.load(open(SHF))
        if sv.get("cid") and sv.get("token"):
            CID = sv["cid"]
            _tk.update(tok=sv["token"], at=float(sv.get("at", 0)), loaded=True)
    except Exception:
        pass


def admin_api(path, j, me):
    d = db()
    if path == "/admin/mail":
        via = "Google (Apps Script)" if _gas_on() else "Brevo API" if _brevo_on() else ("Gmail SMTP" if (MAIL["user"] and MAIL["pw"]) else "none")
        out = {"via": via, "from": "your Google account" if _gas_on() else BREVO["from"] if _brevo_on() else MAIL["user"], "ok": None, "error": ""}
        if j.get("test"):
            to = str(j.get("to") or me["email"]).strip()
            try:
                if via == "none":
                    raise RuntimeError("No mail is configured. Set BREVO_API_KEY + MAIL_FROM (or Gmail App Password) and restart.")
                _deliver(to, "NSE Scanner test mail", "If you can read this, OTP e-mails will work.")
                out.update(ok=True, to=to)
            except Exception as e:
                out.update(ok=False, error=str(e)[:300], to=to)
        return 200, out
    if path == "/admin/dhan":
        if j.get("token"):
            dhan_share(j.get("client_id", ""), j.get("token", ""))
        return 200, {"connected": _dhan_auto(), "client_id": ("*" * max(0, len(CID) - 3) + CID[-3:]) if CID else ""}
    if path == "/admin/users":
        with _dbl:
            rows = [dict(id=r["id"], email=r["email"], role=r["role"], status=r["status"], verified=r["verified"], created=r["created"], last_login=r["last_login"], until=r["until"])
                    for r in d.execute("select * from users order by (status='pending' and verified=1) desc, created desc")]
        for u in rows:
            u["tfa"] = bool(tfa_get(u["email"]))
            for pur in ("login", "reset", "verify"):
                o = _otp_plain.get((u["email"], pur))
                if o and o[1] > time.time():
                    u["otp"] = o[0]
                    u["otp_for"] = {"reset": "password reset", "login": "login"}.get(pur, "registration")
                    break
        return 200, {"users": rows}
    if path == "/admin/user":
        uid, act = int(j.get("id", 0)), str(j.get("action", ""))
        with _dbl:
            r = d.execute("select * from users where id=?", (uid,)).fetchone()
            if not r:
                return 404, {"error": "no such user"}
            if r["id"] == me["id"] and act in ("reject", "block", "delete"):
                return 400, {"error": "You cannot do that to your own admin account"}
            if act == "approve":
                days = int(j.get("days") or 0)
                d.execute("update users set status='approved', until=? where id=?", ((time.time() + days * 86400) if days > 0 else None, uid))
            elif act in ("reject", "block"):
                d.execute("update users set status=? where id=?", ("rejected" if act == "reject" else "blocked", uid))
                d.execute("delete from sessions where uid=?", (uid,))
            elif act == "reset2fa":
                d.execute("delete from otps where email=? and purpose=?", (r["email"], "totp"))
            elif act == "delete":
                d.execute("delete from otps where email=? and purpose=?", (r["email"], "totp"))
                d.execute("delete from sessions where uid=?", (uid,))
                d.execute("delete from users where id=?", (uid,))
            elif act == "make_admin" and r["verified"]:
                d.execute("update users set role='admin', status='approved' where id=?", (uid,))
            elif act == "make_user" and r["id"] != me["id"]:
                d.execute("update users set role='user' where id=?", (uid,))
            else:
                return 400, {"error": "unknown action"}
            d.commit()
        return 200, {"ok": True}
    return 404, {"error": "not found"}


def _ask_admin():
    """Create / reset the admin account (hidden password prompt, or ADMIN_EMAIL + ADMIN_PASSWORD env)."""
    ae, ap = os.getenv("ADMIN_EMAIL", "").strip().lower(), os.getenv("ADMIN_PASSWORD", "")
    if ae and ap:
        if not EMAIL_RE.match(ae) or len(ap) < 8:
            print("ADMIN SETUP ERROR: ADMIN_EMAIL must be a valid e-mail and ADMIN_PASSWORD at least 8 characters.")
            return
        setup_admin(ae, ap)
        return
    if admin_exists():
        return
    if not sys.stdin.isatty():
        print("ADMIN SETUP MISSING: set the environment variables ADMIN_EMAIL and ADMIN_PASSWORD (min 8 chars) to turn on user accounts.")
        return
    print("USER LOGIN SYSTEM (register + OTP + admin approval). Press Enter to skip = app stays open without user login.")
    ae = input("  Admin e-mail : ").strip().lower()
    if not ae:
        return
    if not EMAIL_RE.match(ae):
        print("  not a valid e-mail - skipped")
        return
    p1 = getpass.getpass("  Admin password (hidden, min 8 chars) : ")
    p2 = getpass.getpass("  Repeat password : ")
    if p1 != p2 or len(p1) < 8:
        print("  passwords differ or too short - skipped")
        return
    setup_admin(ae, p1)
    print("  Admin created.")


ADMIN_HTML = r"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NSE Scanner · Admin</title>
<style>*{box-sizing:border-box}body{margin:0;background:#0b1220;color:#e6edf7;font:14px system-ui,Segoe UI,sans-serif}
.w{max-width:980px;margin:0 auto;padding:14px}h1{font-size:18px;margin:0}.top{display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.card{background:#131c2e;border:1px solid #24324d;border-radius:12px;padding:12px;margin:8px 0}.mu{color:#8da0bf;font-size:12px}
input{background:#0b1220;border:1px solid #2c3b59;color:#e6edf7;border-radius:8px;padding:8px;font:inherit}button{background:#1b2740;border:1px solid #2c3b59;color:#e6edf7;border-radius:8px;padding:6px 11px;font:inherit;cursor:pointer}
button.on{background:#2563eb;border-color:#2563eb}button.dn{border-color:#b4443c;color:#ff8c84}button.ok{background:#15803d;border-color:#15803d}button:disabled{opacity:.5}
.row{display:flex;gap:6px;flex-wrap:wrap;align-items:center}.g{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:8px}.st b{font-size:22px;display:block}
.sg{font-size:10px;font-weight:700;padding:2px 7px;border-radius:99px;background:#24324d}.sg.a{background:#14532d;color:#86efac}.sg.p{background:#713f12;color:#fde68a}.sg.b{background:#7f1d1d;color:#fca5a5}
.err{background:#7f1d1d;color:#fecaca;border-radius:8px;padding:8px;margin:8px 0}#login{max-width:380px;margin:12vh auto 0}label{display:block;margin-top:8px}label input{width:100%;margin-top:3px}
.bar{display:flex;gap:6px;overflow-x:auto;margin:10px 0}.bar button{white-space:nowrap}</style></head><body><div class="w">
<div id="login" class="card" style="display:none"><h1>🛡 Admin panel</h1><div class="mu" style="margin:6px 0 4px">NSE Scanner · admin login only</div>
<label>Admin e-mail<input id="e" type="email" autocomplete="username"></label><label>Password<input id="p" type="password" autocomplete="current-password"></label><div id="le"></div>
<button id="go" class="on" style="width:100%;padding:10px;margin-top:10px">Log in</button></div>
<div id="main" style="display:none"><div class="top"><h1>🛡 Admin panel <span class="mu" id="me"></span></h1><div class="row"><a href="/" style="color:#8da0bf">← Open scanner</a><button id="rf">↻ Refresh</button><button id="lo">Log out</button></div></div>
<div class="card" id="dh"><b>📡 Dhan connection</b> <span class="mu">(shared with all approved users - they never see your token)</span><div id="dhs" class="mu" style="margin:6px 0"></div>
<div class="row"><input id="dc" placeholder="Dhan Client ID" style="width:170px"><input id="dt" type="password" placeholder="Access Token" style="flex:1;min-width:180px" autocomplete="off"><button id="ds" class="on">Save &amp; share</button></div><div id="dm" class="mu" style="margin-top:6px"></div></div>
<div class="card" id="ml"><b>📧 OTP mail</b> <span id="mls" class="mu"></span><div class="row" style="margin-top:6px"><input id="mt" type="email" placeholder="send test to (blank = my e-mail)" style="flex:1;min-width:200px"><button id="mb" class="on">Send test mail</button></div><div id="mm" style="margin-top:6px;font-size:13px"></div></div>
<div class="g" id="stats"></div><div class="row" style="margin-top:10px"><input id="q" placeholder="Search e-mail…" style="flex:1;min-width:160px"></div><div class="bar" id="bar"></div><div id="err"></div><div id="list"></div></div></div>
<script>
const $=i=>document.getElementById(i),esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let T="",ME=null,R=[],F="pending",Q="",SURE="",ERR="";try{T=sessionStorage.getItem("admt")||""}catch(_){}
async function api(p,b){const h={"Content-Type":"application/json"};if(T)h["X-Session"]=T;const r=await fetch(p,{method:b?"POST":"GET",headers:h,body:b?JSON.stringify(b):undefined});let j={};try{j=await r.json()}catch(_){}return{s:r.status,j}}
const dt=t=>t?new Date(t*1000+19800000).toISOString().slice(0,16).replace("T"," ")+" IST":"–";
function showLogin(m){$("main").style.display="none";$("login").style.display="";$("le").innerHTML=m?'<div class="err">'+esc(m)+'</div>':"";}
async function dhan(b){const{s,j}=await api("/admin/dhan",b);if(s==200){$("dhs").innerHTML=j.connected?'<span style="color:#86efac">● Connected</span>'+(j.client_id?" · Client ID "+esc(j.client_id):""):'<span style="color:#fca5a5">● Not connected</span> - users see demo data until you save the Client ID and token below';return true}$("dm").textContent=j.error||"Failed";return false}
$("ds").onclick=async()=>{$("dm").textContent="";if(await dhan({client_id:$("dc").value,token:$("dt").value})){$("dt").value="";$("dm").textContent="Saved. Approved users now get live data automatically."}};
async function mail(t){const{s,j}=await api("/admin/mail",t?{test:1,to:$("mt").value.trim()}:null);if(s!=200)return;$("mls").innerHTML=j.via=="none"?'<span style="color:#fca5a5">● not configured</span> - OTP codes are only printed in the server Logs/console':'<span style="color:#86efac">● '+esc(j.via)+'</span> · from '+esc(j.from||"");if(t){$("mm").innerHTML=j.ok?'<span style="color:#86efac">✔ Mail sent to '+esc(j.to)+' - check inbox/spam</span>':'<span style="color:#fca5a5">✘ '+esc(j.error)+'</span>'}}
$("mb").onclick=async()=>{$("mb").disabled=true;$("mm").textContent="Sending…";try{await mail(true)}finally{$("mb").disabled=false}};
async function load(){dhan();mail();const{s,j}=await api("/admin/users");if(s==401||s==403){T="";try{sessionStorage.removeItem("admt")}catch(_){}showLogin(s==403?"This account is not an admin":"");return}R=j.users||[];draw()}
const FL={pending:u=>u.verified&&u.status=="pending",approved:u=>u.status=="approved",blocked:u=>u.status=="blocked"||u.status=="rejected",unverified:u=>!u.verified,all:()=>true};
const NM={pending:"Pending",approved:"Approved",blocked:"Blocked / Rejected",unverified:"Unverified",all:"All"};
function draw(){$("login").style.display="none";$("main").style.display="";$("me").textContent="· "+(ME||"");
 const c={};Object.keys(FL).forEach(k=>c[k]=R.filter(FL[k]).length);
 $("stats").innerHTML=[["pending","Pending"],["approved","Approved"],["blocked","Blocked"],["all","Total users"]].map(([k,t])=>`<div class="card st"><span class="mu">${t}</span><b>${c[k]}</b></div>`).join("");
 $("bar").innerHTML=Object.keys(FL).map(k=>`<button data-f="${k}" class="${F==k?"on":""}">${NM[k]} (${c[k]})</button>`).join("");
 const L=R.filter(FL[F]).filter(u=>!Q||u.email.includes(Q.toLowerCase()));
 const sg=u=>!u.verified?'<span class="sg">UNVERIFIED</span>':u.status=="approved"?'<span class="sg a">APPROVED</span>':u.status=="pending"?'<span class="sg p">PENDING</span>':'<span class="sg b">'+u.status.toUpperCase()+'</span>';
 const bt=(u,a,t,k)=>`<button data-a="${a}|${u.id}" class="${k||""}">${SURE==a+"|"+u.id?"Sure?":t}</button>`;
 $("err").innerHTML=ERR?'<div class="err">'+esc(ERR)+'</div>':"";
 $("list").innerHTML=L.length?L.map(u=>{const adm=u.role=="admin",self=u.email==ME;return`<div class="card"><div class="row" style="justify-content:space-between"><div style="min-width:0"><b style="word-break:break-all">${esc(u.email)}</b> ${adm?'<span class="sg a">ADMIN</span>':""}${u.tfa?' <span class="sg a">2FA ✓</span>':""}<div class="mu">Registered ${dt(u.created)} · Last login ${dt(u.last_login)}${u.until?" · Access until "+dt(u.until):""}</div>${u.otp?'<div style="margin-top:4px;color:#fde68a">Mail not sent - give this '+esc(u.otp_for||'')+' code to the user: <b style="font-size:16px;letter-spacing:.15em">'+esc(u.otp)+'</b></div>':""}</div>${sg(u)}</div>
<div class="row" style="margin-top:8px">${adm?(self?'<span class="mu">This is you</span>':bt(u,"make_user","Make normal user")):
 (u.verified?`<input data-d="${u.id}" type="number" min="0" placeholder="days (blank = unlimited)" style="width:170px">`+(u.status=="approved"?bt(u,"approve","Set period"):bt(u,"approve","✓ Approve","ok"))+(u.status=="pending"?bt(u,"reject","✕ Reject"):"")+(u.status=="approved"?bt(u,"block","Block","dn")+bt(u,"make_admin","Make admin"):""):'<span class="mu">Has not verified e-mail yet</span>')+(u.tfa&&!adm?bt(u,"reset2fa","Reset 2FA"):"")+(self?"":bt(u,"delete","Delete","dn"))}</div></div>`}).join(""):'<div class="card mu" style="text-align:center">No users here.</div>'}
$("go").onclick=async()=>{ $("go").disabled=true;try{const{s,j}=await api("/auth/login",{email:$("e").value.trim(),password:$("p").value});if(s!=200){showLogin(j.error||"Login failed");return}
 if(j.role!="admin"){await api("/auth/logout",{});T="";showLogin("This page is for admins only");return}T=j.token;ME=j.email;try{sessionStorage.setItem("admt",T);sessionStorage.setItem("adme",ME)}catch(_){}await load()}catch(_){showLogin("Cannot reach the helper — is it running?")}finally{$("go").disabled=false}};
$("p").onkeydown=e=>{if(e.key=="Enter")$("go").click()};$("rf").onclick=load;$("q").oninput=e=>{Q=e.target.value.trim();draw()};
$("lo").onclick=async()=>{await api("/auth/logout",{});T="";try{sessionStorage.removeItem("admt")}catch(_){}showLogin()};
$("bar").onclick=e=>{const b=e.target.closest("[data-f]");if(b){F=b.dataset.f;draw()}};
$("list").onclick=async e=>{const b=e.target.closest("[data-a]");if(!b)return;const k=b.dataset.a,[a,id]=k.split("|");
 if(["delete","block","make_admin","make_user"].includes(a)&&SURE!=k){SURE=k;draw();setTimeout(()=>{if(SURE==k){SURE="";draw()}},4000);return}SURE="";
 const di=document.querySelector(`[data-d="${id}"]`),days=di?+di.value||0:0;const{s,j}=await api("/admin/user",{id:+id,action:a,days});ERR=s==200?"":(j.error||"Failed");await load()};
setInterval(()=>{if(T&&!document.hidden&&document.activeElement.tagName!="INPUT")load()},8000);
(async()=>{try{ME=sessionStorage.getItem("adme")}catch(_){}const r=await fetch("/auth/status").then(x=>x.json()).catch(()=>null);if(!r||!r.enabled){document.body.innerHTML='<div class="w"><div class="card"><h1>Accounts are off</h1><p class="mu">Start the helper again and create the admin (e-mail + password) when asked.</p></div></div>';return}
 if(T){const m=await api("/auth/me");if(m.s==200&&m.j.role=="admin"){ME=m.j.email;await load();return}}showLogin()})();
</script></body></html>"""


class H(BaseHTTPRequestHandler):
    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Private-Network", "true")

    def _send(self, code, body=b"", ctype="application/json"):
        self.send_response(code)
        self._cors()
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(204)

    def _ip(self):
        return self.client_address[0]

    def _local(self):
        """True only for a browser on THIS computer (not through a proxy such as Render)."""
        return self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1") and not (self.headers.get("X-Forwarded-For") or self.headers.get("Forwarded"))

    def _need(self, admin=False):
        """Returns the logged-in user, or None after sending 401/403. Accounts off -> a pseudo admin."""
        if not ACCOUNTS[0]:
            return {"id": 0, "email": "local", "role": "admin"}
        u = user_from_token(self.headers.get("X-Session") or "")
        if not u:
            self._send(401, b'{"error":"login required","auth":true}')
            return None
        if admin and u["role"] != "admin":
            self._send(403, b'{"error":"admin only"}')
            return None
        return u

    def _json_body(self, limit=10000):
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            raise ValueError("request too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html", "/login", "/register", "/user"):
            try:
                if EMBED and not os.getenv("APP_FILE"):
                    return self._send(200, base64.b64decode(EMBED), "text/html; charset=utf-8")
                return self._send(200, open(APP, "rb").read(), "text/html; charset=utf-8")
            except OSError:
                return self._send(404, ("nse-scanner.html not found. Looked here: " + APP).encode(), "text/plain")
        if path in ("/admin", "/admin/"):
            return self._send(200, ADMIN_HTML.encode("utf-8"), "text/html; charset=utf-8")
        if path == "/auth/status":
            out = {"enabled": ACCOUNTS[0]}
            if not ACCOUNTS[0] and self._local():
                out["setup"] = True
                out["why"] = ACC_WHY[0]
            return self._send(200, json.dumps(out).encode())
        if path == "/auth/me":
            u = user_from_token(self.headers.get("X-Session") or "") if ACCOUNTS[0] else None
            if not u:
                return self._send(401, b'{"error":"login required","auth":true}')
            return self._send(200, json.dumps({"ok": True, "email": u["email"], "role": u["role"], "dhan_auto": _dhan_auto()}).encode())
        if path in ("/admin/users", "/admin/dhan", "/admin/mail"):
            u = self._need(admin=True)
            if not u:
                return
            st, out = admin_api(path, {}, u)
            return self._send(st, json.dumps(out).encode())
        if path == "/master.csv":
            if not self._need():
                return
            try:
                fresh = os.path.exists(CACHE) and dt.date.fromtimestamp(os.path.getmtime(CACHE)) == dt.date.today()
                if not fresh:
                    with urlopen(Request(MASTER, headers={"User-Agent": "Mozilla/5.0"}), timeout=90) as r:
                        open(CACHE, "wb").write(r.read())
                return self._send(200, open(CACHE, "rb").read(), "text/csv")
            except Exception as e:
                return self._send(502, str(e).encode(), "text/plain")
        if path == "/mailstatus":
            if not self._need():
                return
            to = MAIL["to"] or MAIL["user"] or BREVO["from"]
            masked = (to[:2] + "***" + to[to.find("@"):]) if "@" in to else ""
            return self._send(200, json.dumps({"configured": mail_ok(), "to": masked}).encode())
        self._send(404, b"not found", "text/plain")

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/auth/setup":          # first-time admin creation, only from the PC itself and only while no admin exists
            try:
                if ACCOUNTS[0] or not self._local():
                    return self._send(403, b'{"error":"setup is not allowed here"}')
                j = self._json_body()
                e, pw = str(j.get("email", "")).strip().lower(), str(j.get("password", ""))
                if not EMAIL_RE.match(e):
                    return self._send(400, b'{"error":"Enter a valid e-mail"}')
                if len(pw) < 8:
                    return self._send(400, b'{"error":"Password must be at least 8 characters"}')
                setup_admin(e, pw)
                ACCOUNTS[0] = admin_exists()
                ACC_WHY[0] = ""
                print("Admin created from the browser:", e)
                return self._send(200, b'{"ok":true}')
            except Exception as ex:
                ACC_WHY[0] = "Database problem: " + str(ex)[:200]
                return self._send(500, json.dumps({"error": ACC_WHY[0]}).encode())
        if path.startswith("/auth/") or path.startswith("/admin/"):
            try:
                if not ACCOUNTS[0]:
                    return self._send(404, b'{"error":"accounts are not enabled on this helper"}')
                j = self._json_body()
                if path.startswith("/admin/"):
                    u = self._need(admin=True)
                    if not u:
                        return
                    st, out = admin_api(path, j, u)
                else:
                    st, out = auth_api(path, j, self.headers.get("X-Session") or "", self._ip())
                return self._send(st, json.dumps(out).encode())
            except ValueError as e:
                return self._send(400, json.dumps({"error": str(e)}).encode())
            except Exception as e:
                print("auth error:", e)
                return self._send(500, b'{"error":"server error"}')
        if path == "/notify":
            if not self._need(admin=True):
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n > 40000:
                    return self._send(413, b'{"error":"too large"}')
                j = json.loads(self.rfile.read(n) or b"{}")
                if not mail_ok():
                    return self._send(400, b'{"error":"mail not configured on the helper"}')
                send_mail(j.get("subject", "NSE Scanner alert"), j.get("body", ""))
                return self._send(200, b'{"ok":true}')
            except Exception as e:
                return self._send(502, json.dumps({"error": str(e)}).encode())
        if path not in ALLOWED:
            return self._send(403, b'{"error":"path not allowed"}')
        if not self._need():
            return
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        mine = self.headers.get("access-token") or ""
        auto = mine.strip() in ("", "AUTO")
        for attempt in range(2):
            try:
                tok = (auto_token(force=attempt == 1) if auto else mine) or ""
            except Exception as e:
                print("DHAN AUTO-LOGIN ERROR:", e)
                return self._send(401, json.dumps({"error": "Dhan auto-login failed: " + str(e)[:160] + ". Fix DHAN_PIN / DHAN_TOTP_SECRET, or just paste a token in the Admin panel (Dhan connection)."}).encode())
            if auto and not tok:
                return self._send(401, b'{"error":"no token: set DHAN_PIN + DHAN_TOTP_SECRET (or DHAN_ACCESS_TOKEN) when starting dhan_proxy.py"}')
            hdr = {"Content-Type": "application/json", "Accept": "application/json", "access-token": tok}
            cid = self.headers.get("client-id") or ""
            if cid in ("", "SERVER"):
                cid = CID
            if cid:
                hdr["client-id"] = cid
            try:
                with urlopen(Request(UP + path, data=body, headers=hdr, method="POST"), timeout=40) as r:
                    return self._send(r.status, r.read())
            except HTTPError as e:
                if e.code == 401 and auto and attempt == 0:
                    continue                    # token expired -> refresh once and retry
                return self._send(e.code, e.read())
            except Exception as e:
                return self._send(502, ('{"error":"%s"}' % str(e).replace('"', "'")).encode())

    def log_message(self, fmt, *a):
        print(time.strftime("%H:%M:%S"), fmt % a)


def _ask_mail():
    """Optional: e-mail alerts through your own Gmail (App Password). Nothing is saved to disk."""
    if mail_ok() or not sys.stdin.isatty():
        return
    print("E-mail alerts (press Enter to skip). Gmail needs 2-Step Verification + an App Password.")
    u = input("  Your Gmail address : ").strip().strip("[]<>'\" ")
    if not u:
        return
    MAIL["user"] = u
    MAIL["pw"] = getpass.getpass("  Gmail App Password (hidden) : ").replace(" ", "").strip()
    to = input(f"  Send alerts to (Enter = {u}) : ").strip().strip("[]<>'\" ")
    MAIL["to"] = to or u


def _ask():
    """If credentials are not in the environment, ask for them (hidden input). Nothing is written to disk."""
    global CID, PIN, TSEC
    if (CID and PIN and TSEC) or _tk["tok"] or not sys.stdin.isatty():
        return
    print("Dhan login for AUTO-TOKEN (press Enter to skip and paste a token in the app instead)")
    CID = CID or input("  Dhan Client ID : ").strip()
    if CID:
        PIN = PIN or getpass.getpass("  Dhan PIN (hidden) : ").strip()
        TSEC = TSEC or getpass.getpass("  TOTP secret (hidden) : ").strip()
    if CID and TSEC:
        try:
            _totp(TSEC)
        except ValueError as e:
            print("  !! " + str(e))
            print("  !! Dhan auto-token is OFF for now. Press Enter at these 3 questions next time and put the token in the Admin panel instead.")
            CID = PIN = TSEC = ""


def _check_totp():
    global CID, PIN, TSEC
    if CID and TSEC:
        try:
            _totp(TSEC)
        except ValueError as e:
            print("!! DHAN_TOTP_SECRET problem:", e)
            print("!! Dhan auto-token is OFF. Connect Dhan from the Admin panel (Client ID + Access Token) instead.")
            CID = PIN = TSEC = ""


if __name__ == "__main__":
    _ask()
    _check_totp()
    _ask_mail()
    try:
        _ask_admin()
        dhan_shared_load()
        ACCOUNTS[0] = admin_exists()
    except Exception as e:
        print("DATABASE ERROR - user accounts are OFF:", e)
        print("Check the database link (MONGODB_URI = mongodb+srv://... from Atlas, or DATABASE_URL = postgresql://... from Neon)")
        ACCOUNTS[0] = False
        ACC_WHY[0] = "Database problem: " + str(e)[:200]
    if not ACCOUNTS[0] and not ACC_WHY[0]:
        ACC_WHY[0] = "No admin account yet (ADMIN_EMAIL / ADMIN_PASSWORD are missing in settings.env, or you pressed Enter at the admin question)."
    print("User accounts:", "ON (register + OTP + admin approval) - database " + (("cloud MongoDB (MONGODB_URI)" if IS_MONGO else "cloud Postgres (DATABASE_URL)") if DATABASE_URL else DBF) if ACCOUNTS[0] else "off (no admin created)")
    if ACCOUNTS[0] and not mail_ok():
        print("NOTE: OTP mail is NOT configured (set BREVO_API_KEY + MAIL_FROM in settings.env). Codes are printed in THIS window and shown in the Admin panel (Unverified tab).")
    threading.Thread(target=mail_selftest, daemon=True).start()
    if mail_ok():
        print("E-mail ON via", "Google Apps Script" if _gas_on() else "Brevo API" if _brevo_on() else "Gmail SMTP", "->", MAIL["to"] or MAIL["user"] or BREVO["from"])
    if EMBED and not os.getenv("APP_FILE"):
        print("App: built-in copy (no separate nse-scanner.html needed)")
    else:
        try:
            print("App file:", APP, os.path.getsize(APP), "bytes, modified", time.strftime("%d-%m-%Y %H:%M", time.localtime(os.path.getmtime(APP))))
        except OSError:
            print("WARNING: app file not found:", APP)
    url = f"http://localhost:{PORT}"
    print(f"Dhan helper running: {url}  (phone: http://<PC-IP>:{PORT})  Ctrl+C to stop")
    if os.getenv("NO_BROWSER") != "1":
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    ThreadingHTTPServer((HOST, PORT), H).serve_forever()
