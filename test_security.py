import re, pytest
from app import app, init_db, db
from core import User, Order, Audit, select
from werkzeug.security import generate_password_hash
PW = "Test-pass-12345"

@pytest.fixture
def make(tmp_path):
    app.config.update(DATABASE=str(tmp_path / "t.db"), TESTING=True)
    with app.app_context():
        init_db()
        for e, r in [("a@x.test", "customer"), ("b@x.test", "customer"), ("admin@x.test", "admin")]:
            db().add(User(email=e, password=generate_password_hash(PW), role=r))
        db().commit()
    def client(email=None):
        c = app.test_client()
        if email:
            assert post(c, "/login", email=email, password=PW).status_code == 302
        return c
    return client

def token(c):
    c.get("/login")
    with c.session_transaction() as s: return s["csrf"]

def post(c, url, **data):
    return c.post(url, data={"csrf": token(c), **data})

def query(model):
    with app.app_context(): return db().scalars(select(model)).all()

def test_passwords_hashed(make):
    assert all(PW not in r.password and r.password.startswith(("scrypt:", "pbkdf2:")) for r in query(User))

def test_cookie_flags(make):
    h = make().get("/login").headers["Set-Cookie"]
    assert "HttpOnly" in h and "SameSite=Lax" in h

def test_cookie_replay_after_logout(make):
    c = make("a@x.test"); old = c.get_cookie("session").value
    post(c, "/logout")
    c.set_cookie("session", old)
    assert c.get("/orders").status_code == 302

def test_customer_blocked_from_admin(make):
    c = make("a@x.test")
    assert c.get("/admin").status_code == 403
    assert post(c, "/admin", name="x", price="1").status_code == 403

def test_order_ownership(make):
    a = make("a@x.test"); post(a, "/cart/1", qty="1"); url = post(a, "/checkout").headers["Location"]
    assert a.get(url).status_code == 200
    assert make("b@x.test").get(url).status_code == 404

def test_sql_injection_login(make):
    r = post(make(), "/login", email="' OR 1=1 --", password="x")
    assert r.status_code == 200 and b"Wrong email" in r.data

def test_price_and_quantity_tampering(make):
    c = make("a@x.test")
    for bad in ["-5", "1000", "abc", "1.5"]:
        assert post(c, "/cart/1", qty=bad).status_code == 400
    post(c, "/cart/1", qty="2", price="1"); post(c, "/checkout", total="1")
    assert query(Order)[0].total == 90000

def test_csrf_required(make):
    assert make("a@x.test").post("/cart/1", data={"qty": "1"}).status_code == 400

def test_rate_limit(make):
    c = make()
    codes = [post(c, "/login", email="a@x.test", password="bad").status_code for _ in range(6)]
    assert codes == [200] * 5 + [429]

def test_xss_escaped(make):
    post(make("admin@x.test"), "/admin", name="<script>alert(1)</script>", price="5")
    page = make().get("/").data
    assert b"<script>alert" not in page and b"&lt;script&gt;" in page

def test_safe_error_and_headers(make):
    r = make().get("/nothing")
    assert r.status_code == 404 and b"Traceback" not in r.data
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]

def test_registration_rate_limit(make):
    c = make()
    codes = [post(c, "/register", email=f"n{i}@x.test", password=PW).status_code for i in range(6)]
    assert codes == [302] * 5 + [429]

def test_audit_log(make):
    c = make("a@x.test"); c.get("/admin")
    assert c.get("/admin/audit").status_code == 403
    events = {r.event for r in query(Audit)}
    assert {"login_ok", "access_denied"} <= events

def test_injection_text_stored_as_data(make):
    c = make(); evil = "x'); DROP TABLE users;--@a.test"
    assert post(c, "/register", email=evil, password=PW).status_code == 302
    emails = [u.email for u in query(User)]
    assert evil.lower() in emails and len(emails) == 4
