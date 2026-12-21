import os, secrets, sqlite3, time
from datetime import timedelta
from functools import wraps
import click
from flask import Flask, g, request, session, redirect, url_for, render_template, abort, flash
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    DATABASE=os.environ.get("DATABASE", "shop.db"),
    SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30), MAX_CONTENT_LENGTH=64 * 1024)
DUMMY = generate_password_hash("dummy-password")

def db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g: g.db.close()

def init_db():
    with app.open_resource("schema.sql", "r") as f: db().executescript(f.read())
    if not db().execute("SELECT 1 FROM products").fetchone():
        db().executemany("INSERT INTO products(name,price) VALUES(?,?)",
            [("Coffee beans 500g", 45000), ("Clay coffee pot", 60000), ("Cotton scarf", 35000)])
    db().commit()

@app.cli.command("init-db")
def init_cmd(): init_db(); click.echo("Database ready")

@app.cli.command("create-admin")
@click.argument("email")
@click.password_option()
def admin_cmd(email, password):
    if len(password) < 10: raise click.ClickException("Use at least 10 characters")
    db().execute("INSERT INTO users(email,password,role) VALUES(?,?,'admin')",
                 (email.lower(), generate_password_hash(password)))
    db().commit()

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
        if role and g.user["role"] != role: abort(403)
        return f(*a, **k)
    return wrapper

def admin_required(f): return login_required(f, "admin")

def number(value, low, high):
    if not (value or "").isascii() or not (value or "").isdigit() or len(value) > 9: abort(400)
    if not low <= int(value) <= high: abort(400)
    return int(value)

@app.route("/")
def home():
    return render_template("shop.html", products=db().execute("SELECT * FROM products WHERE active=1").fetchall())

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        if "@" not in email or len(email) > 120 or not 10 <= len(pw) <= 128:
            flash("Enter a valid email and a password of 10 to 128 characters.")
        else:
            try:
                db().execute("INSERT INTO users(email,password) VALUES(?,?)", (email, generate_password_hash(pw)))
                db().commit()
                flash("Account created. Log in.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That email cannot be registered.")
    return render_template("auth.html", title="Register")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()[:120]
        key, now = f"{request.remote_addr}|{email}", time.time()
        db().execute("DELETE FROM failed_logins WHERE at<?", (now - 300,))
        if db().execute("SELECT COUNT(*) FROM failed_logins WHERE key=?", (key,)).fetchone()[0] >= 5:
            db().commit()
            flash("Too many attempts. Try again in 5 minutes.")
            return render_template("auth.html", title="Log in"), 429
        u = db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        ok = check_password_hash(u["password"] if u else DUMMY, request.form.get("password", "")[:128])
        if u and ok:
            db().execute("DELETE FROM failed_logins WHERE key=?", (key,)); db().commit()
            session.clear(); session.permanent = True
            session.update(uid=u["id"], v=u["session_version"])
            return redirect(url_for("home"))
        db().execute("INSERT INTO failed_logins VALUES(?,?)", (key, now)); db().commit()
        flash("Wrong email or password.")
    return render_template("auth.html", title="Log in")

@app.post("/logout")
@login_required
def logout():
    db().execute("UPDATE users SET session_version=session_version+1 WHERE id=?", (g.user["id"],)); db().commit()
    session.clear()
    return redirect(url_for("home"))

def cart_lines():
    lines = []
    for pid, qty in session.get("cart", {}).items():
        p = db().execute("SELECT * FROM products WHERE id=? AND active=1", (pid,)).fetchone()
        if p: lines.append((p, qty))
    return lines, sum(p["price"] * q for p, q in lines)

@app.route("/cart")
@login_required
def cart():
    lines, total = cart_lines()
    return render_template("cart.html", lines=lines, total=total)

@app.post("/cart/<int:pid>")
@login_required
def set_cart(pid):
    qty = number(request.form.get("qty"), 0, 20)
    if not db().execute("SELECT 1 FROM products WHERE id=? AND active=1", (str(pid),)).fetchone(): abort(404)
    items = dict(session.get("cart", {}))
    if qty: items[str(pid)] = qty
    else: items.pop(str(pid), None)
    if len(items) > 30: abort(400)
    session["cart"] = items
    return redirect(url_for("cart"))

@app.post("/checkout")
@login_required
def checkout():
    lines, total = cart_lines()
    if not lines: abort(400)
    with db():
        oid = db().execute("INSERT INTO orders(user_id,total) VALUES(?,?)", (g.user["id"], total)).lastrowid
        db().executemany("INSERT INTO order_items VALUES(?,?,?,?)",
                         [(oid, p["name"], p["price"], q) for p, q in lines])
    session.pop("cart", None)
    return redirect(url_for("order", oid=oid))

@app.route("/orders")
@login_required
def orders():
    rows = db().execute("SELECT * FROM orders WHERE user_id=? ORDER BY id DESC", (g.user["id"],)).fetchall()
    return render_template("orders.html", orders=rows)

@app.route("/orders/<int(max=999999999):oid>")
@login_required
def order(oid):
    o = db().execute("SELECT * FROM orders WHERE id=? AND user_id=?", (oid, g.user["id"])).fetchone()
    if not o: abort(404)
    items = db().execute("SELECT * FROM order_items WHERE order_id=?", (oid,)).fetchall()
    return render_template("orders.html", orders=[o], items=items)

@app.route("/admin", methods=["GET", "POST"])
@admin_required
def admin():
    if request.method == "POST":
        f = request.form
        name = f.get("name", "").strip()
        if not 1 <= len(name) <= 80: abort(400)
        price = number(f.get("price"), 1, 1_000_000) * 100
        if f.get("id"):
            db().execute("UPDATE products SET name=?, price=? WHERE id=?",
                         (name, price, number(f["id"], 1, 999999999)))
        else:
            db().execute("INSERT INTO products(name,price) VALUES(?,?)", (name, price))
        db().commit()
        return redirect(url_for("admin"))
    return render_template("admin.html", products=db().execute("SELECT * FROM products WHERE active=1").fetchall())

@app.post("/admin/remove/<int(max=999999999):pid>")
@admin_required
def remove(pid):
    db().execute("UPDATE products SET active=0 WHERE id=?", (pid,)); db().commit()
    return redirect(url_for("admin"))

def error_page(e):
    code = getattr(e, "code", 500)
    msg = {400: "That request was not valid.", 403: "You do not have access to this page.",
           404: "Page not found."}.get(code, "Something went wrong.")
    return f"<!doctype html><title>{code}</title><h1>{code}</h1><p>{msg}</p><a href='/'>Back to shop</a>", code

for c in (400, 403, 404, 405, 413, 500): app.register_error_handler(c, error_page)
