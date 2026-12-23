from core import *
from security import *

@app.route("/admin", methods=["GET", "POST"])
@admin_required
def admin():
    if request.method == "POST":
        f = request.form
        name = f.get("name", "").strip()
        if not 1 <= len(name) <= 80: abort(400)
        price = number(f.get("price"), 1, 1_000_000) * 100
        if f.get("id"):
            p = db().get(Product, number(f["id"], 1, 999999999))
            if not p: abort(404)
            p.name, p.price = name, price
        else:
            db().add(Product(name=name, price=price))
        db().commit(); audit("product_saved", name)
        return redirect(url_for("admin"))
    return render_template("admin.html", products=db().scalars(select(Product).where(Product.active.is_(True)).order_by(Product.id)).all())

@app.post("/admin/remove/<int(max=999999999):pid>")
@admin_required
def remove(pid):
    p = db().get(Product, pid)
    if not p: abort(404)
    p.active = False; db().commit(); audit("product_removed", pid)
    return redirect(url_for("admin"))

@app.route("/admin/audit")
@admin_required
def audit_log():
    rows = db().scalars(select(Audit).order_by(desc(Audit.id)).limit(100)).all()
    return render_template("audit.html", rows=rows)
