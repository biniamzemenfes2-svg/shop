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
            db().execute("UPDATE products SET name=?, price=? WHERE id=?",
                         (name, price, number(f["id"], 1, 999999999)))
        else:
            db().execute("INSERT INTO products(name,price) VALUES(?,?)", (name, price))
        db().commit(); audit("product_saved", name)
        return redirect(url_for("admin"))
    return render_template("admin.html", products=db().execute("SELECT * FROM products WHERE active=1").fetchall())

@app.post("/admin/remove/<int(max=999999999):pid>")
@admin_required
def remove(pid):
    db().execute("UPDATE products SET active=0 WHERE id=?", (pid,)); db().commit(); audit("product_removed", pid)
    return redirect(url_for("admin"))


@app.route("/admin/audit")
@admin_required
def audit_log():
    rows = db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100").fetchall()
    return render_template("audit.html", rows=rows)
