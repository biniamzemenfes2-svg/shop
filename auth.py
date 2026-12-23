from core import *
from security import *

DUMMY = generate_password_hash("dummy-password")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        key, now = f"reg|{request.remote_addr}", time.time()
        db().execute("DELETE FROM failed_logins WHERE key=? AND at<?", (key, now - 3600))
        if db().execute("SELECT COUNT(*) FROM failed_logins WHERE key=?", (key,)).fetchone()[0] >= 5:
            db().commit(); audit("register_blocked", request.remote_addr)
            flash("Too many registration attempts. Try again later.")
            return render_template("auth.html", title="Register"), 429
        db().execute("INSERT INTO failed_logins VALUES(?,?)", (key, now)); db().commit()
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        if "@" not in email or len(email) > 120 or not 10 <= len(pw) <= 128:
            flash("Enter a valid email and a password of 10 to 128 characters.")
        else:
            try:
                db().execute("INSERT INTO users(email,password) VALUES(?,?)", (email, generate_password_hash(pw)))
                db().commit()
                audit("registered", email); flash("Account created. Log in.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That email cannot be registered.")
    return render_template("auth.html", title="Register")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()[:120]
        key, now = f"{request.remote_addr}|{email}", time.time()
        db().execute("DELETE FROM failed_logins WHERE key=? AND at<?", (key, now - 300))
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
            g.user = u; audit("login_ok")
            return redirect(url_for("home"))
        audit("login_failed", email)
        db().execute("INSERT INTO failed_logins VALUES(?,?)", (key, now)); db().commit()
        flash("Wrong email or password.")
    return render_template("auth.html", title="Log in")

@app.post("/logout")
@login_required
def logout():
    db().execute("UPDATE users SET session_version=session_version+1 WHERE id=?", (g.user["id"],)); db().commit()
    audit("logout"); session.clear()
    return redirect(url_for("home"))

