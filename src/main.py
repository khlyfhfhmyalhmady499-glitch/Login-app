"""تطبيق تسجيل دخول بـ Flet - يعمل على أندرويد وسطح المكتب"""
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time

import flet as ft

ITERATIONS = 200_000
MAX_ATTEMPTS = 5
LOCK_SECONDS = 60
# على أندرويد يوفّر Flet مجلداً دائماً للبيانات عبر هذا المتغير
DB_PATH = os.path.join(os.getenv("FLET_APP_STORAGE_DATA", "."), "users.db")


# ---------------- قاعدة البيانات والأمان ----------------
def db():
    con = sqlite3.connect(DB_PATH)
    con.execute(
        """CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY, salt BLOB NOT NULL, hash BLOB NOT NULL,
            created REAL NOT NULL, failed INTEGER DEFAULT 0, locked_until REAL DEFAULT 0)"""
    )
    return con


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)


def password_score(pw):
    score = 0
    if len(pw) >= 8:
        score += 1
    if len(pw) >= 12:
        score += 1
    if re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw):
        score += 1
    if re.search(r"\d", pw) and re.search(r"[^\w\s]", pw):
        score += 1
    return score


def password_ok(pw):
    return len(pw) >= 8 and re.search(r"[A-Za-z]", pw) and re.search(r"\d", pw)


def create_user(username, password):
    salt = secrets.token_bytes(16)
    try:
        with db() as con:
            con.execute("INSERT INTO users(username, salt, hash, created) VALUES(?,?,?,?)",
                        (username.lower(), salt, hash_password(password, salt), time.time()))
        return True
    except sqlite3.IntegrityError:
        return False


def authenticate(username, password):
    """يرجع (status, value): ok | locked(seconds) | bad(attempts_left أو None)"""
    username = username.lower()
    with db() as con:
        row = con.execute("SELECT salt, hash, failed, locked_until FROM users WHERE username=?",
                          (username,)).fetchone()
        if row is None:
            hash_password(password, b"0" * 16)
            return "bad", None
        salt, stored, failed, locked_until = row
        now = time.time()
        if locked_until > now:
            return "locked", int(locked_until - now) + 1
        if hmac.compare_digest(stored, hash_password(password, salt)):
            con.execute("UPDATE users SET failed=0, locked_until=0 WHERE username=?", (username,))
            return "ok", None
        failed += 1
        if failed >= MAX_ATTEMPTS:
            con.execute("UPDATE users SET failed=0, locked_until=? WHERE username=?",
                        (now + LOCK_SECONDS, username))
            return "locked", LOCK_SECONDS
        con.execute("UPDATE users SET failed=? WHERE username=?", (failed, username))
        return "bad", MAX_ATTEMPTS - failed


# ---------------- الواجهة ----------------
def main(page: ft.Page):
    page.title = "تسجيل الدخول"
    page.theme_mode = ft.ThemeMode.DARK
    page.padding = 24
    page.scroll = ft.ScrollMode.AUTO
    session = {}

    def field(label, password=False, **kw):
        return ft.TextField(label=label, password=password, can_reveal_password=password,
                            text_align=ft.TextAlign.RIGHT, **kw)

    def show(*controls):
        page.clean()
        page.add(ft.Column(list(controls), spacing=14,
                           horizontal_alignment=ft.CrossAxisAlignment.STRETCH))

    def title(icon, color, text):
        return ft.Column([ft.Icon(icon, size=64, color=color),
                          ft.Text(text, size=24, weight=ft.FontWeight.BOLD)],
                         horizontal_alignment=ft.CrossAxisAlignment.CENTER)

    # ----- شاشة الدخول -----
    def login_screen(note="", good=False):
        user = field("اسم المستخدم", autofocus=True)
        pw = field("كلمة المرور", True)
        msg = ft.Text(note, color=ft.Colors.GREEN_400 if good else ft.Colors.RED_400)

        def submit(e):
            u = (user.value or "").strip()
            if not u or not pw.value:
                msg.value = "يرجى ملء جميع الحقول"
            else:
                status, val = authenticate(u, pw.value)
                if status == "ok":
                    session.update(user=u.lower(), time=time.strftime("%Y-%m-%d %H:%M:%S"))
                    return dashboard()
                if status == "locked":
                    msg.value = f"الحساب مقفل مؤقتاً. حاول بعد {val} ثانية"
                elif val is None:
                    msg.value = "بيانات الدخول غير صحيحة"
                else:
                    msg.value = f"بيانات غير صحيحة. المحاولات المتبقية: {val}"
            pw.value = ""
            page.update()

        pw.on_submit = submit
        show(title(ft.Icons.LOCK, ft.Colors.BLUE_400, "تسجيل الدخول"), user, pw, msg,
             ft.FilledButton("تسجيل الدخول", on_click=submit),
             ft.TextButton("ليس لديك حساب؟ أنشئ واحداً", on_click=lambda e: register_screen()))

    # ----- شاشة إنشاء حساب -----
    def register_screen():
        user = field("اسم المستخدم (حروف إنجليزية وأرقام)", autofocus=True)
        pw = field("كلمة المرور", True)
        pw2 = field("تأكيد كلمة المرور", True)
        bar = ft.ProgressBar(value=0)
        strength = ft.Text("", size=12)
        msg = ft.Text("", color=ft.Colors.RED_400)
        names = ["ضعيفة جداً", "ضعيفة", "متوسطة", "جيدة", "قوية"]
        colors = [ft.Colors.RED_400, ft.Colors.RED_400, ft.Colors.AMBER_400,
                  ft.Colors.LIGHT_GREEN_400, ft.Colors.GREEN_400]

        def on_change(e):
            s = password_score(pw.value or "")
            bar.value = (s + 1) / 5 if pw.value else 0
            bar.color = colors[s]
            strength.value = f"القوة: {names[s]}" if pw.value else ""
            page.update()

        def submit(e):
            u, p, p2 = (user.value or "").strip(), pw.value or "", pw2.value or ""
            if not (u and p and p2):
                msg.value = "يرجى ملء جميع الحقول"
            elif not re.fullmatch(r"\w{3,20}", u, re.ASCII):
                msg.value = "اسم المستخدم: 3-20 حرفاً (حروف إنجليزية وأرقام و _)"
            elif not password_ok(p):
                msg.value = "كلمة المرور ضعيفة (8 أحرف على الأقل مع أرقام وحروف)"
            elif p != p2:
                msg.value = "كلمتا المرور غير متطابقتين"
            elif not create_user(u, p):
                msg.value = "اسم المستخدم مستخدم مسبقاً"
            else:
                return login_screen("تم إنشاء الحساب بنجاح، سجّل الدخول الآن", good=True)
            page.update()

        pw.on_change = on_change
        pw2.on_submit = submit
        show(ft.Text("إنشاء حساب", size=24, weight=ft.FontWeight.BOLD), user, pw, bar,
             strength, pw2, msg, ft.FilledButton("إنشاء حساب", on_click=submit),
             ft.TextButton("لديك حساب؟ سجّل الدخول", on_click=lambda e: login_screen()))

    # ----- لوحة التحكم -----
    def dashboard():
        show(title(ft.Icons.CHECK_CIRCLE, ft.Colors.GREEN_400, f"مرحباً، {session['user']}"),
             ft.Text(f"وقت الدخول: {session['time']}", text_align=ft.TextAlign.CENTER),
             ft.FilledButton("تسجيل الخروج", on_click=lambda e: (session.clear(), login_screen())))

    login_screen()


(getattr(ft, "run", None) or ft.app)(main)  # ft.run في الإصدارات الحديثة، ft.app في القديمة
