import os, secrets, time
from datetime import timedelta
from functools import wraps
import click
from flask import Flask, g, request, session, redirect, url_for, render_template, abort, flash
from sqlalchemy import create_engine, event, select, delete, func, desc
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from werkzeug.security import generate_password_hash, check_password_hash
from models import Base, User, Product, Order, OrderItem, FailedLogin, Audit

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    DATABASE=os.environ.get("DATABASE", "shop.db"),
    SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30), MAX_CONTENT_LENGTH=64 * 1024)

@event.listens_for(Engine, "connect")
def enable_foreign_keys(conn, _):
    cur = conn.cursor(); cur.execute("PRAGMA foreign_keys=ON"); cur.close()

_engines = {}
def engine():
    path = app.config["DATABASE"]
    if path not in _engines: _engines[path] = create_engine(f"sqlite:///{path}")
    return _engines[path]

def db():
    if "db" not in g: g.db = Session(engine())
    return g.db

@app.teardown_appcontext
def close(_):
    s = g.pop("db", None)
    if s: s.close()

def init_db():
    Base.metadata.create_all(engine())
    if not db().scalar(select(Product.id).limit(1)):
        db().add_all([Product(name=n, price=p) for n, p in
                      [("Coffee beans 500g", 45000), ("Clay coffee pot", 60000), ("Cotton scarf", 35000)]])
        db().commit()

@app.cli.command("init-db")
def init_cmd(): init_db(); click.echo("Database ready")

@app.cli.command("create-admin")
@click.argument("email")
@click.password_option()
def admin_cmd(email, password):
    if len(password) < 10: raise click.ClickException("Use at least 10 characters")
    db().add(User(email=email.lower(), password=generate_password_hash(password), role="admin"))
    db().commit()
