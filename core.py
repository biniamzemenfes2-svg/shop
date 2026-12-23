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

