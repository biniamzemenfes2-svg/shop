from core import *
from security import *

DUMMY = generate_password_hash("dummy-password")

def too_many(key, window, limit):
    now = time.time()
    db().execute(delete(FailedLogin).where(FailedLogin.key == key, FailedLogin.at < now - window))
    count = db().scalar(select(func.count()).select_from(FailedLogin).where(FailedLogin.key == key))
    db().commit()
    return count >= limit

def record(key):
    db().add(FailedLogin(key=key, at=time.time())); db().commit()

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        key = f"reg|{request.remote_addr}"
        if too_many(key, 3600, 5):
            audit("register_blocked", request.remote_addr)
            flash("Too many registration attempts. Try again later.")
            return render_template("auth.html", title="Register"), 429
        record(key)
        email = request.form.get("email", "").strip().lower()
        pw = request.form.get("password", "")
        if "@" not in email or len(email) > 120 or not 10 <= len(pw) <= 128:
            flash("Enter a valid email and a password of 10 to 128 characters.")
        else:
            try:
                db().add(User(email=email, password=generate_password_hash(pw))); db().commit()
                audit("registered", email); flash("Account created. Log in.")
                return redirect(url_for("login"))
            except IntegrityError:
                db().rollback()
                flash("That email cannot be registered.")
    return render_template("auth.html", title="Register")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()[:120]
        key = f"{request.remote_addr}|{email}"
        if too_many(key, 300, 5):
            flash("Too many attempts. Try again in 5 minutes.")
            return render_template("auth.html", title="Log in"), 429
        u = db().scalar(select(User).where(User.email == email))
        ok = check_password_hash(u.password if u else DUMMY, request.form.get("password", "")[:128])
        if u and ok:
            db().execute(delete(FailedLogin).where(FailedLogin.key == key)); db().commit()
            session.clear(); session.permanent = True
            session.update(uid=u.id, v=u.session_version)
            g.user = u; audit("login_ok")
            return redirect(url_for("home"))
        audit("login_failed", email); record(key)
        flash("Wrong email or password.")
    return render_template("auth.html", title="Log in")

@app.post("/logout")
@login_required
def logout():
    g.user.session_version += 1; db().commit()
    audit("logout"); session.clear()
    return redirect(url_for("home"))
