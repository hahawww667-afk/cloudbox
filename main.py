import os
import sqlite3
import uuid
import time
import hashlib
import hmac
import random
import smtplib
from email.mime.text import MIMEText
from typing import Optional, List
from pathlib import Path

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from starlette.responses import RedirectResponse

# ================= 基本設定 =================
APP_NAME = "CloudBox"

# ====== Gmail SMTP（請改成你自己的）======
SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USER = "hhiaoaaosi@gmail.com"
SMTP_PASS = "liat drxr jfsa mufa"  # App Password（不是一般登入密碼）
MAIL_FROM = "Wei <hhiaoaaosi@gmail.com>"  # ✅ 寄件者名稱可改，不用 CloudBox

CODE_TTL_SECONDS = 300   # 驗證碼有效 5 分鐘
CODE_COOLDOWN = 30       # 同一 Email 幾秒內只能寄一次（防濫用）

# ================= 路徑（Railway 友善） =================
BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "app.db"
FILES_DIR = DATA_DIR / "files"

STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"

# ✅ 避免 Railway 因資料夾不存在直接爆炸
DATA_DIR.mkdir(parents=True, exist_ok=True)
FILES_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)
TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title=APP_NAME)

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# ================= DB =================
def db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = db()
    c = conn.cursor()

    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        created_at INTEGER NOT NULL
    )""")

    c.execute("""
    CREATE TABLE IF NOT EXISTS tokens (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at INTEGER NOT NULL
    )""")

    c.execute("""
    CREATE TABLE IF NOT EXISTS files (
        id TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        original_name TEXT NOT NULL,
        stored_name TEXT NOT NULL,
        size INTEGER NOT NULL,
        created_at INTEGER NOT NULL
    )""")

    # 📧 Email 驗證碼（註冊用）
    c.execute("""
    CREATE TABLE IF NOT EXISTS email_codes (
        email TEXT PRIMARY KEY,
        code TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        last_sent_at INTEGER NOT NULL
    )""")

    conn.commit()
    conn.close()

init_db()

# ================= 密碼（穩定：不碰 bcrypt） =================
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()

def verify_password(password: str, stored_hash: str) -> bool:
    return hmac.compare_digest(hash_password(password), stored_hash)

# ================= Email =================
def send_verify_email(to_email: str, code: str):
    body = f"""你的註冊驗證碼是：

{code}

此驗證碼 {CODE_TTL_SECONDS//60} 分鐘內有效。
如果不是你操作，請忽略這封信。
"""
    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = "CloudBox 註冊驗證碼"
    msg["From"] = MAIL_FROM
    msg["To"] = to_email

    server = smtplib.SMTP(SMTP_HOST, SMTP_PORT)
    server.starttls()
    # ✅ Gmail App Password 常見有空格：登入前去掉更穩
    server.login(SMTP_USER, SMTP_PASS.replace(" ", ""))
    server.send_message(msg)
    server.quit()

# ================= Token =================
def issue_token(user_id: int) -> str:
    token = uuid.uuid4().hex + uuid.uuid4().hex
    conn = db()
    conn.execute(
        "INSERT INTO tokens(token, user_id, created_at) VALUES(?,?,?)",
        (token, user_id, int(time.time()))
    )
    conn.commit()
    conn.close()
    return token

def get_user_by_token(token: Optional[str]):
    if not token:
        return None
    conn = db()
    row = conn.execute("""
        SELECT users.id, users.username
        FROM tokens JOIN users ON tokens.user_id = users.id
        WHERE tokens.token=?
    """, (token,)).fetchone()
    conn.close()
    return row

# ================= Root =================
@app.get("/")
def root():
    return {"ok": True, "name": APP_NAME, "web": "/web"}

# ================= API：寄送註冊驗證碼 =================
@app.post("/auth/send_register_code")
def send_register_code(email: str = Form(...)):
    email = email.strip().lower()
    if "@" not in email or "." not in email:
        raise HTTPException(400, "bad email")

    now = int(time.time())

    conn = db()
    row = conn.execute(
        "SELECT last_sent_at FROM email_codes WHERE email=?",
        (email,)
    ).fetchone()

    if row and now - int(row["last_sent_at"]) < CODE_COOLDOWN:
        conn.close()
        raise HTTPException(429, "cooldown, retry later")

    code = f"{random.randint(100000, 999999)}"
    expires_at = now + CODE_TTL_SECONDS

    conn.execute(
        "REPLACE INTO email_codes(email, code, expires_at, last_sent_at) VALUES(?,?,?,?)",
        (email, code, expires_at, now)
    )
    conn.commit()
    conn.close()

    send_verify_email(email, code)
    return {"ok": True}

# ================= API（登入測試用） =================
@app.post("/auth/login")
def api_login(username: str = Form(...), password: str = Form(...)):
    conn = db()
    user = conn.execute(
        "SELECT id, password_hash FROM users WHERE username=?",
        (username.strip(),)
    ).fetchone()
    conn.close()

    if not user or not verify_password(password, user["password_hash"]):
        raise HTTPException(401, "wrong credentials")

    return {"token": issue_token(int(user["id"]))}

# ⚠️ 重要：關掉 API 註冊，避免繞過 Email 驗證
@app.post("/auth/register")
def api_register_disabled():
    raise HTTPException(403, "Use /web/register with email verification")

# ================= WEB：登入/註冊 =================
@app.get("/web/login", response_class=HTMLResponse)
def web_login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request, "err": None})

@app.post("/web/login")
def web_login_action(request: Request, username: str = Form(...), password: str = Form(...)):
    conn = db()
    user = conn.execute(
        "SELECT id, password_hash FROM users WHERE username=?",
        (username.strip(),)
    ).fetchone()
    conn.close()

    if not user or not verify_password(password, user["password_hash"]):
        return templates.TemplateResponse("login.html", {"request": request, "err": "帳號或密碼錯誤"})

    token = issue_token(int(user["id"]))
    resp = RedirectResponse("/web", status_code=302)
    resp.set_cookie("token", token, httponly=True, samesite="lax")
    return resp

@app.get("/web/register", response_class=HTMLResponse)
def web_register_page(request: Request):
    return templates.TemplateResponse("register.html", {"request": request, "err": None})

@app.post("/web/register")
def web_register_action(
    request: Request,
    email: str = Form(...),
    code: str = Form(...),
    username: str = Form(...),
    password: str = Form(...),
    password2: str = Form(...),
):
    email = email.strip().lower()
    code = code.strip()
    username = username.strip()

    # 先檢查 email 驗證碼
    conn = db()
    row = conn.execute(
        "SELECT code, expires_at FROM email_codes WHERE email=?",
        (email,)
    ).fetchone()

    now = int(time.time())
    if (not row) or (row["code"] != code) or (int(row["expires_at"]) < now):
        conn.close()
        return templates.TemplateResponse("register.html", {"request": request, "err": "驗證碼錯誤或已過期"})

    # 用完就刪掉，避免重複使用
    conn.execute("DELETE FROM email_codes WHERE email=?", (email,))
    conn.commit()
    conn.close()

    # 帳密檢查
    if len(username) < 3:
        return templates.TemplateResponse("register.html", {"request": request, "err": "帳號至少 3 個字"})
    if len(password) < 6:
        return templates.TemplateResponse("register.html", {"request": request, "err": "密碼至少 6 個字"})
    if password != password2:
        return templates.TemplateResponse("register.html", {"request": request, "err": "兩次密碼不一致"})

    # 建立帳號
    conn = db()
    try:
        conn.execute(
            "INSERT INTO users(username, password_hash, created_at) VALUES(?,?,?)",
            (username, hash_password(password), int(time.time()))
        )
        conn.commit()
        user_id = conn.execute(
            "SELECT id FROM users WHERE username=?",
            (username,)
        ).fetchone()["id"]
    except sqlite3.IntegrityError:
        conn.close()
        return templates.TemplateResponse("register.html", {"request": request, "err": "帳號已存在"})
    conn.close()

    # 註冊成功 → 自動登入
    token = issue_token(int(user_id))
    resp = RedirectResponse("/web", status_code=302)
    resp.set_cookie("token", token, httponly=True, samesite="lax")
    return resp

@app.get("/web/logout")
def web_logout():
    resp = RedirectResponse("/web/login", status_code=302)
    resp.delete_cookie("token")
    return resp

# ================= WEB：主頁/上傳/刪除/下載 =================
@app.get("/web", response_class=HTMLResponse)
def web_home(request: Request):
    user = get_user_by_token(request.cookies.get("token"))
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    conn = db()
    files = conn.execute("""
        SELECT id, original_name, size, created_at
        FROM files
        WHERE user_id=?
        ORDER BY created_at DESC
    """, (int(user["id"]),)).fetchall()
    conn.close()

    client_ip = (
        request.headers.get("cf-connecting-ip")
        or request.headers.get("x-forwarded-for", "").split(",")[0].strip()
        or (request.client.host if request.client else "unknown")
    )

    return templates.TemplateResponse("index.html", {
        "request": request,
        "username": user["username"],
        "client_ip": client_ip,
        "files": files,
        "now_ts": int(time.time()),
    })

# ✅ 多檔 + 資料夾上傳（前端要用 input multiple + webkitdirectory 才會帶路徑）
@app.post("/web/upload")
async def web_upload(request: Request, files: List[UploadFile] = File(...)):
    user = get_user_by_token(request.cookies.get("token"))
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    uid = int(user["id"])
    now = int(time.time())
    conn = db()

    for file in files:
        if not file.filename:
            continue

        # 可能帶資料夾路徑：folder/a.txt
        rel_path = file.filename.replace("\\", "/")[:400]
        stored = uuid.uuid4().hex
        disk_path = FILES_DIR / stored

        size = 0
        with open(disk_path, "wb") as f:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                f.write(chunk)

        conn.execute("""
            INSERT INTO files(id,user_id,original_name,stored_name,size,created_at)
            VALUES(?,?,?,?,?,?)
        """, (uuid.uuid4().hex, uid, rel_path, stored, size, now))

    conn.commit()
    conn.close()
    return RedirectResponse("/web", status_code=302)

@app.post("/web/delete/{fid}")
def web_delete(fid: str, request: Request):
    user = get_user_by_token(request.cookies.get("token"))
    if not user:
        return RedirectResponse("/web/login", status_code=302)

    conn = db()
    row = conn.execute(
        "SELECT stored_name FROM files WHERE id=? AND user_id=?",
        (fid, int(user["id"]))
    ).fetchone()

    if row:
        conn.execute("DELETE FROM files WHERE id=? AND user_id=?", (fid, int(user["id"])))
        conn.commit()
    conn.close()

    if row:
        path = FILES_DIR / row["stored_name"]
        if path.exists():
            path.unlink()

    return RedirectResponse("/web", status_code=302)

@app.get("/files/download/{fid}")
def download(fid: str, request: Request):
    user = get_user_by_token(request.cookies.get("token"))
    if not user:
        raise HTTPException(403, "not logged in")

    conn = db()
    row = conn.execute(
        "SELECT original_name, stored_name FROM files WHERE id=? AND user_id=?",
        (fid, int(user["id"]))
    ).fetchone()
    conn.close()

    if not row:
        raise HTTPException(404, "file not found")

    path = FILES_DIR / row["stored_name"]
    if not path.exists():
        raise HTTPException(404, "file missing on disk")

    return FileResponse(str(path), filename=row["original_name"])
