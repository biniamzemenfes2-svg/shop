from core import *
from security import *

@app.route("/")
def home():
    return render_template("shop.html", products=db().execute("SELECT * FROM products WHERE active=1").fetchall())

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
    if not o:
        audit("order_denied_or_missing", oid); abort(404)
    items = db().execute("SELECT * FROM order_items WHERE order_id=?", (oid,)).fetchall()
    return render_template("orders.html", orders=[o], items=items)

