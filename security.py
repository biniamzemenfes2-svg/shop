from core import *

@app.before_request
def guard():
    g.user = None
    if "uid" in session:
        g.user = db().execute("SELECT * FROM users WHERE id=? AND session_version=?",
                              (session["uid"], session.get("v"))).fetchone()
        if not g.user: session.clear()
    if request.method == "POST":
        sent, real = request.form.get("csrf", ""), session.get("csrf", "")
        if not real or not secrets.compare_digest(sent.encode(), real.encode()): abort(400)

@app.context_processor
def helpers():
    def csrf():
        return session.setdefault("csrf", secrets.token_hex(16))
    return dict(csrf=csrf, birr=lambda c: f"{c/100:,.2f} ETB")

@app.after_request
def headers(r):
    r.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
    r.headers["X-Content-Type-Options"] = "nosniff"
    if not request.path.startswith("/static"): r.headers["Cache-Control"] = "no-store"
    return r

def login_required(f, role=None):
    @wraps(f)
    def wrapper(*a, **k):
        if not g.user: return redirect(url_for("login"))
        if role and g.user["role"] != role:
            audit("access_denied", request.path); abort(403)
        return f(*a, **k)
    return wrapper

def admin_required(f): return login_required(f, "admin")

def number(value, low, high):
    if not (value or "").isascii() or not (value or "").isdigit() or len(value) > 9: abort(400)
    if not low <= int(value) <= high: abort(400)
    return int(value)

def error_page(e):
    code = getattr(e, "code", 500)
    msg = {400: "That request was not valid.", 403: "You do not have access to this page.",
           404: "Page not found."}.get(code, "Something went wrong.")
    return f"<!doctype html><title>{code}</title><h1>{code}</h1><p>{msg}</p><a href='/'>Back to shop</a>", code

for c in (400, 403, 404, 405, 413, 500): app.register_error_handler(c, error_page)

def audit(event, detail=""):
    uid = g.user["id"] if g.get("user") else None
    db().execute("INSERT INTO audit(user_id,event,detail) VALUES(?,?,?)", (uid, event, str(detail)[:200]))
    db().commit()
