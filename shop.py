from core import *
from security import *

def active_products():
    return db().scalars(select(Product).where(Product.active.is_(True)).order_by(Product.id)).all()

@app.route("/")
def home():
    return render_template("shop.html", products=active_products())

def cart_lines():
    lines = []
    for pid, qty in session.get("cart", {}).items():
        p = db().scalar(select(Product).where(Product.id == int(pid), Product.active.is_(True)))
        if p: lines.append((p, qty))
    return lines, sum(p.price * q for p, q in lines)

@app.route("/cart")
@login_required
def cart():
    lines, total = cart_lines()
    return render_template("cart.html", lines=lines, total=total)

@app.post("/cart/<int:pid>")
@login_required
def set_cart(pid):
    qty = number(request.form.get("qty"), 0, 20)
    if not db().scalar(select(Product.id).where(Product.id == pid, Product.active.is_(True))): abort(404)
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
    order = Order(user_id=g.user.id, total=total)
    order.items = [OrderItem(name=p.name, price=p.price, qty=q) for p, q in lines]
    db().add(order); db().commit()
    session.pop("cart", None)
    return redirect(url_for("order", oid=order.id))

@app.route("/orders")
@login_required
def orders():
    rows = db().scalars(select(Order).where(Order.user_id == g.user.id).order_by(desc(Order.id))).all()
    return render_template("orders.html", orders=rows)

@app.route("/orders/<int(max=999999999):oid>")
@login_required
def order(oid):
    o = db().scalar(select(Order).where(Order.id == oid, Order.user_id == g.user.id))
    if not o:
        audit("order_denied_or_missing", oid); abort(404)
    items = db().scalars(select(OrderItem).where(OrderItem.order_id == oid)).all()
    return render_template("orders.html", orders=[o], items=items)
