"""
AppSec Lab - an intentionally vulnerable web application.

Every vulnerability in this app is deliberate. It exists so that the exploit and
the fix can be shown side by side in one place.

Do not put real data in it and do not run it as a production service.
"""

import html
import ipaddress
import os
import secrets
import socket
import sqlite3
import uuid
from datetime import datetime
from urllib.parse import urlparse

import requests
from flask import (Flask, abort, g, redirect, render_template_string, request,
                   send_from_directory, session, url_for)

DB_PATH = os.environ.get("APPSEC_LAB_DB", "/tmp/appsec-lab.db")

UPLOAD_DIR = os.environ.get("APPSEC_LAB_UPLOADS", "/tmp/appsec-lab-uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)
UPLOAD_DIR_FIXED = os.environ.get("APPSEC_LAB_UPLOADS_FIXED", "/tmp/appsec-lab-uploads-fixed")
os.makedirs(UPLOAD_DIR_FIXED, exist_ok=True)

ALLOWED_UPLOAD_EXT = {".png", ".jpg", ".jpeg", ".gif", ".txt"}
ALLOWED_UPLOAD_MIME = {"image/png", "image/jpeg", "image/gif", "text/plain"}

app = Flask(__name__)
app.secret_key = "appsec-lab-demo-secret-not-for-production"

# ---------------------------------------------------------------------------
# Demo data. Every account, order and message below is invented.
# ---------------------------------------------------------------------------

SEED_USERS = [
    (1, "alice", "alice-demo-pass", "customer", "Alice Demo", "alice@example.com"),
    (2, "bob", "bob-demo-pass", "customer", "Bob Demo", "bob@example.com"),
    (3, "admin", "admin-demo-pass", "admin", "Demo Admin", "admin@example.com"),
]

SEED_ORDERS = [
    (1, 1, "Annual plan", 120.00, "4242", "Renewed for 12 months"),
    (2, 1, "Extra seat", 15.00, "4242", "Added a seat for the design team"),
    (3, 2, "Monthly plan", 12.00, "1881", "Trial converted to monthly"),
    (4, 3, "Internal tooling", 0.00, "0004", "Internal account, no charge"),
]

SEED_MESSAGES = [
    ("Alice Demo", "The dashboard loaded much faster after the update."),
    ("Bob Demo", "Any chance the export button could keep my column order?"),
]

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exception=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(force=False):
    if force and os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    if os.path.exists(DB_PATH):
        return
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            item TEXT NOT NULL,
            amount REAL NOT NULL,
            card_last4 TEXT NOT NULL,
            note TEXT NOT NULL
        );
        CREATE TABLE messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )
    db.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)", SEED_USERS)
    db.executemany("INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?)", SEED_ORDERS)
    db.executemany(
        "INSERT INTO messages (name, body, created_at) VALUES (?, ?, ?)",
        [(n, b, datetime.utcnow().strftime("%Y-%m-%d %H:%M")) for n, b in SEED_MESSAGES],
    )
    db.commit()
    db.close()


# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------

LAYOUT = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} - AppSec Lab</title>
<style>
  :root {
    --bg: #0f1115; --panel: #171a21; --line: #262b35; --text: #e6e8ec;
    --muted: #9aa3b2; --accent: #6ea8fe; --bad: #ff6b6b; --good: #4ade80;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font: 16px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  .wrap { max-width: 940px; margin: 0 auto; padding: 28px 20px 64px; }
  header.top { border-bottom: 1px solid var(--line); }
  header.top .wrap { padding-bottom: 14px; display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  .brand { font-weight: 700; letter-spacing: .2px; }
  .brand span { color: var(--muted); font-weight: 500; }
  nav a { margin-right: 16px; font-size: 14px; color: var(--muted); }
  nav a:hover { color: var(--text); }
  h1 { font-size: 28px; line-height: 1.25; margin: 26px 0 8px; }
  h2 { font-size: 19px; margin: 24px 0 8px; }
  p.lead { color: var(--muted); margin-top: 0; }
  .banner {
    border: 1px solid #5c2b2b; background: #2a1518; color: #ffd7d7;
    padding: 12px 14px; border-radius: 10px; font-size: 14px; margin: 18px 0 6px;
  }
  .card {
    background: var(--panel); border: 1px solid var(--line); border-radius: 12px;
    padding: 18px; margin: 14px 0;
  }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  @media (max-width: 760px) { .grid { grid-template-columns: 1fr; } }
  .tag {
    display: inline-block; font-size: 12px; font-weight: 600; letter-spacing: .4px;
    text-transform: uppercase; padding: 2px 8px; border-radius: 999px;
  }
  .tag.bad { background: #3a1b1e; color: var(--bad); border: 1px solid #5c2b2b; }
  .tag.good { background: #12291c; color: var(--good); border: 1px solid #235c39; }
  pre {
    background: #0b0d11; border: 1px solid var(--line); border-radius: 10px;
    padding: 14px; overflow-x: auto; font-size: 13px; line-height: 1.5;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    white-space: pre-wrap; word-break: break-word;
  }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 14px; }
  label { display: block; font-size: 13px; color: var(--muted); margin: 12px 0 4px; }
  input, textarea {
    width: 100%; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--line);
    background: #0b0d11; color: var(--text); font-size: 15px;
  }
  textarea { min-height: 90px; resize: vertical; }
  button {
    margin-top: 14px; padding: 10px 16px; border-radius: 8px; border: 0;
    background: var(--accent); color: #08121f; font-weight: 700; font-size: 15px; cursor: pointer;
  }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 14px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 13px; }
  .msg { border-left: 3px solid var(--accent); padding: 8px 0 8px 12px; margin: 12px 0; }
  .msg .meta { color: var(--muted); font-size: 12px; }
  .ok { color: var(--good); } .no { color: var(--bad); }
  footer { color: var(--muted); font-size: 13px; border-top: 1px solid var(--line); margin-top: 40px; padding-top: 16px; }
  footer p { margin: 0 0 6px; }
  footer .byline { color: var(--text); }
</style>
</head>
<body>
<header class="top">
  <div class="wrap">
    <div class="brand">AppSec Lab <span>- intentionally vulnerable</span></div>
    <nav>
      <a href="/">Home</a>
      <a href="/lab/sqli">SQL injection</a>
      <a href="/lab/idor">IDOR</a>
      <a href="/lab/xss">Stored XSS</a>
      <a href="/lab/csrf">CSRF</a>
      <a href="/lab/upload">Upload</a>
      <a href="/lab/ssrf">SSRF</a>
      <a href="/reset">Reset data</a>
    </nav>
  </div>
</header>
<main class="wrap">
{{ body|safe }}
<footer>
  <p class="byline">Built by Mohamed Samy. His portfolio:
  <a href="https://mohamedsamy-portfolio.vercel.app">mohamedsamy-portfolio.vercel.app</a></p>
  <p>Demo application. All accounts, orders and messages are invented.
  Do not run this with real data.</p>
</footer>
</main>
</body>
</html>"""


def page(title, body, status=200):
    return render_template_string(LAYOUT, title=title, body=body), status


def code(text):
    return "<pre>" + html.escape(text.strip("\n")) + "</pre>"


# ---------------------------------------------------------------------------
# Home
# ---------------------------------------------------------------------------


@app.route("/")
def home():
    body = """
    <h1>A small app with six deliberate bugs</h1>
    <p class="lead">Each lab below has the vulnerable code, the exact request that exploits it,
    and the fixed version running next to it.</p>

    <div class="banner"><strong>Intentionally vulnerable.</strong> This application exists to
    demonstrate security bugs. The data in it is fake. Never put real data in it and never run
    it as a production service.</div>

    <div class="card">
      <span class="tag bad">Vulnerable</span>
      <h2>1. SQL injection in the login form</h2>
      <p>Login builds the SQL query by pasting the username and password into the string,
      so a quote in the username ends the check and the rest of the query can be rewritten.</p>
      <p><a href="/lab/sqli">Open the SQL injection lab</a></p>
    </div>

    <div class="card">
      <span class="tag bad">Vulnerable</span>
      <h2>2. IDOR on order pages</h2>
      <p>The order page loads any order id that is asked for and never checks who owns it,
      so one customer can read another customer's order.</p>
      <p><a href="/lab/idor">Open the IDOR lab</a></p>
    </div>

    <div class="card">
      <span class="tag bad">Vulnerable</span>
      <h2>3. Stored XSS in the guestbook</h2>
      <p>Messages are saved as typed and printed back as HTML, so a message can carry
      script that runs in every visitor's browser.</p>
      <p><a href="/lab/xss">Open the stored XSS lab</a></p>
    </div>

    <div class="card">
      <span class="tag bad">Vulnerable</span>
      <h2>4. CSRF on the email change</h2>
      <p>The email change accepts any POST that carries the session cookie, with no token and
      no check that the request came from the app's own page, so another site can submit it
      for a signed-in user.</p>
      <p><a href="/lab/csrf">Open the CSRF lab</a></p>
    </div>

    <div class="card">
      <span class="tag bad">Vulnerable</span>
      <h2>5. Unrestricted file upload</h2>
      <p>The upload saves the file under the name the client sent, with any extension, and
      serves it back from the app's own origin, so an uploaded .html runs as script here.</p>
      <p><a href="/lab/upload">Open the upload lab</a></p>
    </div>

    <div class="card">
      <span class="tag bad">Vulnerable</span>
      <h2>6. SSRF in the link preview</h2>
      <p>The preview feature fetches whatever URL it is given, including addresses that only
      the server can reach, such as 127.0.0.1 and internal hosts.</p>
      <p><a href="/lab/ssrf">Open the SSRF lab</a></p>
    </div>

    <h2>What the fixed versions do differently</h2>
    <table>
      <tr><th>Bug</th><th>Fix</th></tr>
      <tr><td>SQL injection</td><td>Parameterised queries, so input is data and never SQL</td></tr>
      <tr><td>IDOR</td><td>Every read is scoped to the signed-in user on the server side</td></tr>
      <tr><td>Stored XSS</td><td>Output is escaped, so a message can only ever be text</td></tr>
      <tr><td>CSRF</td><td>A session-bound token the attacker's page cannot read or guess</td></tr>
      <tr><td>File upload</td><td>Extension and content-type allowlist, generated filename, no script types served</td></tr>
      <tr><td>SSRF</td><td>Scheme allowlist, and the resolved address must be public</td></tr>
    </table>
    """
    return page("Home", body)


@app.route("/reset")
def reset():
    init_db(force=True)
    session.clear()
    return redirect(url_for("home"))


# ---------------------------------------------------------------------------
# Lab 1 - SQL injection
# ---------------------------------------------------------------------------

SQLI_VULNERABLE = """
@app.route("/lab/sqli/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]
    query = (f"SELECT id, username, role FROM users "
             f"WHERE username = '{username}' AND password = '{password}'")
    row = get_db().execute(query).fetchone()
"""

SQLI_FIXED = """
@app.route("/lab/sqli/fixed/login", methods=["POST"])
def login_fixed():
    username = request.form["username"]
    password = request.form["password"]
    query = "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
    row = get_db().execute(query, (username, password)).fetchone()
"""

SQLI_EXPLOIT = """
Username:  ' OR 1=1 --
Password:  anything

The query becomes:

  SELECT id, username, role FROM users
  WHERE username = '' OR 1=1 --' AND password = 'anything'

1=1 is always true and -- turns the rest of the line into a comment,
so the first row in the table is returned and the login succeeds.
"""


def sqli_result(mode):
    """mode is 'vulnerable' or 'fixed'."""
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    result = ""
    if request.method == "POST":
        if mode == "vulnerable":
            query = (
                f"SELECT id, username, role FROM users "
                f"WHERE username = '{username}' AND password = '{password}'"
            )
            try:
                row = get_db().execute(query).fetchone()
            except sqlite3.Error as error:
                row = None
                result = (
                    '<div class="card"><span class="tag bad">SQL error</span>'
                    f"<p>{html.escape(str(error))}</p></div>"
                )
        else:
            query = "SELECT id, username, role FROM users WHERE username = ? AND password = ?"
            row = get_db().execute(query, (username, password)).fetchone()

        if row:
            session["user_id"] = row["id"]
            session["username"] = row["username"]
            result += (
                '<div class="card"><span class="tag good">Signed in</span>'
                f'<p class="ok">Welcome, {html.escape(row["username"])} ({html.escape(row["role"])}).</p>'
                "<p>The session cookie now belongs to that account.</p></div>"
            )
        elif not result:
            result = (
                '<div class="card"><span class="tag bad">No match</span>'
                '<p class="no">No user matched those credentials.</p></div>'
            )
    return username, result


@app.route("/lab/sqli", methods=["GET", "POST"])
def lab_sqli():
    username, result = sqli_result("vulnerable")
    body = f"""
    <h1>SQL injection in the login form <span class="tag bad">Vulnerable</span></h1>
    <p class="lead">The login query is assembled with string formatting. Whatever is typed in the
    username box becomes part of the SQL.</p>

    <div class="grid">
      <div class="card">
        <h2>The vulnerable code</h2>
        {code(SQLI_VULNERABLE)}
      </div>
      <div class="card">
        <h2>The fix</h2>
        {code(SQLI_FIXED)}
        <p><a href="/lab/sqli/fixed">Run the fixed version</a></p>
      </div>
    </div>

    <h2>How to exploit it</h2>
    {code(SQLI_EXPLOIT)}

    <div class="card">
      <h2>Try it</h2>
      <form method="post" action="/lab/sqli">
        <label for="u">Username</label>
        <input id="u" name="username" value="{html.escape(username)}" autocomplete="off">
        <label for="p">Password</label>
        <input id="p" name="password" type="text" autocomplete="off">
        <button type="submit">Sign in</button>
      </form>
      {result}
    </div>
    """
    return page("SQL injection", body)


@app.route("/lab/sqli/fixed", methods=["GET", "POST"])
def lab_sqli_fixed():
    username, result = sqli_result("fixed")
    body = f"""
    <h1>SQL injection in the login form <span class="tag good">Fixed</span></h1>
    <p class="lead">Same form, same table, but the query is parameterised. The payload that works
    on the vulnerable page is treated as a literal username here.</p>

    <div class="card">
      <h2>The fixed code</h2>
      {code(SQLI_FIXED)}
    </div>

    <h2>Why it holds</h2>
    <p>The driver sends the SQL text and the values separately. The username is never parsed as
    SQL, so quotes, comments and OR clauses have no effect.</p>

    <div class="card">
      <h2>Try the same payload here</h2>
      <form method="post" action="/lab/sqli/fixed">
        <label for="fu">Username</label>
        <input id="fu" name="username" value="{html.escape(username)}" autocomplete="off">
        <label for="fp">Password</label>
        <input id="fp" name="password" type="text" autocomplete="off">
        <button type="submit">Sign in</button>
      </form>
      {result}
    </div>
    <p><a href="/lab/sqli">Back to the vulnerable version</a></p>
    """
    return page("SQL injection (fixed)", body)


# ---------------------------------------------------------------------------
# Lab 2 - IDOR
# ---------------------------------------------------------------------------

IDOR_VULNERABLE = """
@app.route("/lab/idor/order/<int:order_id>")
def order(order_id):
    # No ownership check: any id that exists is returned.
    order = get_db().execute(
        "SELECT * FROM orders WHERE id = ?", (order_id,)
    ).fetchone()
"""

IDOR_FIXED = """
@app.route("/lab/idor/fixed/order/<int:order_id>")
def order_fixed(order_id):
    user_id = session.get("user_id")
    if not user_id:
        abort(401)
    order = get_db().execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ?",
        (order_id, user_id),
    ).fetchone()
    if order is None:
        abort(404)   # not yours, and we do not confirm that it exists
"""

IDOR_EXPLOIT = """
1. Open the lab and sign in as alice (user id 1).
2. Your orders are 1 and 2. The URL is /lab/idor/order/1.
3. Change the number to 3 and load /lab/idor/order/3.
4. Order 3 belongs to bob, and the page still shows it, card digits included.
"""


def render_order(row):
    return f"""
    <table>
      <tr><th>Order</th><td>{row['id']}</td></tr>
      <tr><th>Owner (user id)</th><td>{row['user_id']}</td></tr>
      <tr><th>Item</th><td>{html.escape(row['item'])}</td></tr>
      <tr><th>Amount</th><td>${row['amount']:.2f}</td></tr>
      <tr><th>Card</th><td>**** {html.escape(row['card_last4'])}</td></tr>
      <tr><th>Note</th><td>{html.escape(row['note'])}</td></tr>
    </table>
    """


@app.route("/lab/idor")
def lab_idor():
    signed_in = session.get("user_id")
    orders = ""
    if signed_in:
        rows = get_db().execute(
            "SELECT * FROM orders WHERE user_id = ? ORDER BY id", (signed_in,)
        ).fetchall()
        links = "".join(
            f'<li><a href="/lab/idor/order/{row["id"]}">Order {row["id"]}</a> - '
            f'{html.escape(row["item"])}</li>'
            for row in rows
        )
        orders = f"<ul>{links}</ul>"
    body = f"""
    <h1>IDOR on order pages <span class="tag bad">Vulnerable</span></h1>
    <p class="lead">The order page takes the order id from the URL and returns that row.
    It never asks whether the signed-in user owns it.</p>

    <div class="grid">
      <div class="card">
        <h2>The vulnerable code</h2>
        {code(IDOR_VULNERABLE)}
      </div>
      <div class="card">
        <h2>The fix</h2>
        {code(IDOR_FIXED)}
        <p><a href="/lab/idor/fixed">Run the fixed version</a></p>
      </div>
    </div>

    <h2>How to exploit it</h2>
    {code(IDOR_EXPLOIT)}

    <div class="card">
      <h2>Try it</h2>
      <p>Signed in as: <strong>{html.escape(str(session.get("username", "nobody")))}</strong></p>
      <form method="post" action="/lab/idor/signin">
        <button type="submit">Sign in as alice (demo)</button>
      </form>
      {orders}
      <p>Or open an order directly: <a href="/lab/idor/order/3">/lab/idor/order/3</a></p>
    </div>
    """
    return page("IDOR", body)


@app.route("/lab/idor/signin", methods=["POST"])
def idor_signin():
    session["user_id"] = 1
    session["username"] = "alice"
    return redirect(url_for("lab_idor"))


@app.route("/lab/idor/order/<int:order_id>")
def idor_order(order_id):
    row = get_db().execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
    if row is None:
        abort(404)
    body = f"""
    <h1>Order {row['id']} <span class="tag bad">Vulnerable</span></h1>
    <p class="lead">Signed in as <strong>{html.escape(str(session.get("username", "nobody")))}</strong>,
    showing order {row['id']} because the URL asked for it.</p>
    <div class="card">{render_order(row)}</div>
    <p><a href="/lab/idor">Back to the lab</a> -
    <a href="/lab/idor/fixed/order/{row['id']}">Open the same order in the fixed version</a></p>
    """
    return page(f"Order {row['id']}", body)


@app.route("/lab/idor/fixed")
def lab_idor_fixed():
    signed_in = session.get("user_id")
    orders = ""
    if signed_in:
        rows = get_db().execute(
            "SELECT * FROM orders WHERE user_id = ? ORDER BY id", (signed_in,)
        ).fetchall()
        links = "".join(
            f'<li><a href="/lab/idor/fixed/order/{row["id"]}">Order {row["id"]}</a> - '
            f'{html.escape(row["item"])}</li>'
            for row in rows
        )
        orders = f"<ul>{links}</ul>"
    body = f"""
    <h1>IDOR on order pages <span class="tag good">Fixed</span></h1>
    <p class="lead">The query now carries the signed-in user id, so an order that belongs to
    somebody else simply does not exist for this session.</p>

    <div class="card">
      <h2>The fixed code</h2>
      {code(IDOR_FIXED)}
    </div>

    <div class="card">
      <h2>Try it</h2>
      <p>Signed in as: <strong>{html.escape(str(session.get("username", "nobody")))}</strong></p>
      <form method="post" action="/lab/idor/signin">
        <button type="submit">Sign in as alice (demo)</button>
      </form>
      {orders}
      <p>Now try somebody else's order: <a href="/lab/idor/fixed/order/3">/lab/idor/fixed/order/3</a>
      (it returns 404)</p>
    </div>
    <p><a href="/lab/idor">Back to the vulnerable version</a></p>
    """
    return page("IDOR (fixed)", body)


@app.route("/lab/idor/fixed/order/<int:order_id>")
def idor_order_fixed(order_id):
    user_id = session.get("user_id")
    if not user_id:
        body = """
        <h1>Not signed in <span class="tag good">Fixed</span></h1>
        <p>This page needs a signed-in user. <a href="/lab/idor/fixed">Sign in first</a>.</p>
        """
        return page("Not signed in", body, status=401)
    row = get_db().execute(
        "SELECT * FROM orders WHERE id = ? AND user_id = ?", (order_id, user_id)
    ).fetchone()
    if row is None:
        body = """
        <h1>Order not found <span class="tag good">Fixed</span></h1>
        <p class="no">No order with that id belongs to this account, so the page returns 404
        instead of showing somebody else's data.</p>
        <p><a href="/lab/idor/fixed">Back to the fixed lab</a></p>
        """
        return page("Order not found", body, status=404)
    body = f"""
    <h1>Order {row['id']} <span class="tag good">Fixed</span></h1>
    <div class="card">{render_order(row)}</div>
    <p><a href="/lab/idor/fixed">Back to the fixed lab</a></p>
    """
    return page(f"Order {row['id']}", body)


# ---------------------------------------------------------------------------
# Lab 3 - Stored XSS
# ---------------------------------------------------------------------------

XSS_VULNERABLE = """
@app.route("/lab/xss", methods=["POST"])
def post_message():
    name = request.form["name"]
    body = request.form["body"]
    # Saved as typed, with no escaping.
    get_db().execute(
        "INSERT INTO messages (name, body, created_at) VALUES (?, ?, ?)",
        (name, body, datetime.utcnow().isoformat()),
    )
    ...

# Rendered back with autoescaping turned off:
{{ message.body | safe }}
"""

XSS_FIXED = """
# Saved as typed, and printed escaped. Jinja escapes by default,
# so the template simply drops the |safe filter:
{{ message.body }}

# If a field really has to allow markup, sanitise it first and
# allow a short list of tags instead of everything.
"""

XSS_EXPLOIT = """
Name:     tester
Message:  <img src=x onerror="alert(document.cookie)">

The message is stored exactly as typed. Every visitor who opens the guestbook
runs that handler in their own browser, in this site's origin.
"""


@app.route("/lab/xss", methods=["GET", "POST"])
def lab_xss():
    if request.method == "POST":
        get_db().execute(
            "INSERT INTO messages (name, body, created_at) VALUES (?, ?, ?)",
            (
                request.form.get("name", "anonymous"),
                request.form.get("body", ""),
                datetime.utcnow().strftime("%Y-%m-%d %H:%M"),
            ),
        )
        get_db().commit()
        return redirect(url_for("lab_xss"))

    rows = get_db().execute("SELECT * FROM messages ORDER BY id DESC").fetchall()
    rendered = "".join(
        f'<div class="msg"><div class="meta">{html.escape(row["name"])} '
        f'&middot; {html.escape(row["created_at"])}</div>'
        f'<div>{row["body"]}</div></div>'  # deliberate: no escaping here
        for row in rows
    )
    body = f"""
    <h1>Stored XSS in the guestbook <span class="tag bad">Vulnerable</span></h1>
    <p class="lead">A message is saved as typed and printed back into the page as HTML.
    A message can therefore carry script that runs for every visitor.</p>

    <div class="grid">
      <div class="card">
        <h2>The vulnerable code</h2>
        {code(XSS_VULNERABLE)}
      </div>
      <div class="card">
        <h2>The fix</h2>
        {code(XSS_FIXED)}
        <p><a href="/lab/xss/fixed">Run the fixed version</a></p>
      </div>
    </div>

    <h2>How to exploit it</h2>
    {code(XSS_EXPLOIT)}

    <div class="card">
      <h2>Try it</h2>
      <form method="post" action="/lab/xss">
        <label for="n">Name</label>
        <input id="n" name="name" autocomplete="off">
        <label for="b">Message</label>
        <textarea id="b" name="body"></textarea>
        <button type="submit">Post message</button>
      </form>
    </div>

    <h2>Guestbook</h2>
    {rendered}
    """
    return page("Stored XSS", body)


@app.route("/lab/xss/fixed", methods=["GET", "POST"])
def lab_xss_fixed():
    if request.method == "POST":
        get_db().execute(
            "INSERT INTO messages (name, body, created_at) VALUES (?, ?, ?)",
            (
                request.form.get("name", "anonymous"),
                request.form.get("body", ""),
                datetime.utcnow().strftime("%Y-%m-%d %H:%M"),
            ),
        )
        get_db().commit()
        return redirect(url_for("lab_xss_fixed"))

    rows = get_db().execute("SELECT * FROM messages ORDER BY id DESC").fetchall()
    rendered = "".join(
        f'<div class="msg"><div class="meta">{html.escape(row["name"])} '
        f'&middot; {html.escape(row["created_at"])}</div>'
        f'<div>{html.escape(row["body"])}</div></div>'
        for row in rows
    )
    body = f"""
    <h1>Stored XSS in the guestbook <span class="tag good">Fixed</span></h1>
    <p class="lead">The same messages, printed as text. Anything that looks like a tag is shown
    as characters instead of being parsed by the browser.</p>

    <div class="card">
      <h2>The fixed code</h2>
      {code(XSS_FIXED)}
    </div>

    <div class="card">
      <h2>Try the same payload here</h2>
      <form method="post" action="/lab/xss/fixed">
        <label for="fn">Name</label>
        <input id="fn" name="name" autocomplete="off">
        <label for="fb">Message</label>
        <textarea id="fb" name="body"></textarea>
        <button type="submit">Post message</button>
      </form>
    </div>

    <h2>Guestbook</h2>
    {rendered}
    <p><a href="/lab/xss">Back to the vulnerable version</a></p>
    """
    return page("Stored XSS (fixed)", body)


# ---------------------------------------------------------------------------
# Lab 4 - CSRF
# ---------------------------------------------------------------------------

CSRF_VULNERABLE = """
@app.route("/lab/csrf/email", methods=["POST"])
def change_email():
    # No token and no origin check: any POST that arrives with the
    # session cookie changes the signed-in user's email.
    get_db().execute(
        "UPDATE users SET email = ? WHERE id = ?",
        (request.form["email"], session["user_id"]),
    )
    get_db().commit()
"""

CSRF_FIXED = """
@app.route("/lab/csrf/fixed/email", methods=["POST"])
def change_email_fixed():
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not expected or not secrets.compare_digest(sent, expected):
        abort(403)
    get_db().execute(
        "UPDATE users SET email = ? WHERE id = ?",
        (request.form["email"], session["user_id"]),
    )
    get_db().commit()
"""

CSRF_EXPLOIT = """
1. Sign in as alice and note the email shown on this page.
2. Open the attacker page. It is a page on another site with a hidden form
   that posts to /lab/csrf/email, and it submits itself.
3. The endpoint accepts the POST and alice's email changes, without alice
   filling in anything.

The browser attaches alice's session cookie because the request goes to this
origin, and nothing in the request proves it came from a page alice was
looking at. In a real attack the form would sit on a site somebody sent her a
link to; here it is served by the demo app so it takes one click to see.
"""


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()


@app.route("/lab/csrf/signin", methods=["POST"])
def csrf_signin():
    session["user_id"] = 1
    session["username"] = "alice"
    return redirect(url_for("lab_csrf"))


@app.route("/lab/csrf")
def lab_csrf():
    user = current_user()
    if user:
        panel = f"""
        <p>Signed in as <strong>{html.escape(user["username"])}</strong>.
        Current email: <strong id="current-email">{html.escape(user["email"])}</strong></p>
        <form method="post" action="/lab/csrf/email">
          <label for="ce">New email</label>
          <input id="ce" name="email" value="alice@example.com" autocomplete="off">
          <button type="submit">Change email</button>
        </form>
        """
    else:
        panel = """
        <form method="post" action="/lab/csrf/signin">
          <button type="submit">Sign in as alice (demo)</button>
        </form>
        """
    body = f"""
    <h1>CSRF on the email change <span class="tag bad">Vulnerable</span></h1>
    <p class="lead">Changing the account email is a POST with no token. The server trusts
    the session cookie on its own.</p>

    <div class="grid">
      <div class="card">
        <h2>The vulnerable code</h2>
        {code(CSRF_VULNERABLE)}
      </div>
      <div class="card">
        <h2>The fix</h2>
        {code(CSRF_FIXED)}
        <p><a href="/lab/csrf/fixed">Run the fixed version</a></p>
      </div>
    </div>

    <h2>How to exploit it</h2>
    {code(CSRF_EXPLOIT)}

    <div class="card">
      <h2>Try it</h2>
      {panel}
      <p><a href="/lab/csrf/attacker">Open the attacker page</a> (it posts the change by itself)</p>
    </div>
    """
    return page("CSRF", body)


@app.route("/lab/csrf/email", methods=["POST"])
def csrf_change_email():
    if not session.get("user_id"):
        return redirect(url_for("lab_csrf"))
    get_db().execute(
        "UPDATE users SET email = ? WHERE id = ?",
        (request.form.get("email", ""), session["user_id"]),
    )
    get_db().commit()
    return redirect(url_for("lab_csrf"))


@app.route("/lab/csrf/attacker")
def csrf_attacker():
    body = """
    <h1>Some other site</h1>
    <p class="lead">This page stands in for a page on a different site. It is served by the
    demo app so the attack takes one click; in a real attack it would be a link somebody
    sends you.</p>
    <div class="card">
      <h2>Free trial, no signup</h2>
      <p>Claiming your trial...</p>
      <form id="csrf-form" method="post" action="/lab/csrf/email">
        <input type="hidden" name="email" value="attacker-controlled@example.com">
      </form>
      <script>document.getElementById('csrf-form').submit();</script>
    </div>
    <p><a href="/lab/csrf">Back to the lab</a> - the email on that page should have changed.</p>
    """
    return page("Another site", body)


@app.route("/lab/csrf/fixed")
def lab_csrf_fixed():
    user = current_user()
    if user:
        panel = f"""
        <p>Signed in as <strong>{html.escape(user["username"])}</strong>.
        Current email: <strong>{html.escape(user["email"])}</strong></p>
        <form method="post" action="/lab/csrf/fixed/email">
          <input type="hidden" name="csrf_token" value="{csrf_token()}">
          <label for="fce">New email</label>
          <input id="fce" name="email" value="alice@example.com" autocomplete="off">
          <button type="submit">Change email</button>
        </form>
        """
    else:
        panel = """
        <form method="post" action="/lab/csrf/signin">
          <button type="submit">Sign in as alice (demo)</button>
        </form>
        """
    body = f"""
    <h1>CSRF on the email change <span class="tag good">Fixed</span></h1>
    <p class="lead">The form now carries a random token tied to this session. A page on
    another site cannot read it, so it cannot submit a valid request.</p>

    <div class="card">
      <h2>The fixed code</h2>
      {code(CSRF_FIXED)}
    </div>

    <div class="card">
      <h2>Try it</h2>
      {panel}
      <p><a href="/lab/csrf/fixed/attacker">Open the attacker page again</a> - this time it
      gets a 403 and nothing changes.</p>
    </div>
    <p><a href="/lab/csrf">Back to the vulnerable version</a></p>
    """
    return page("CSRF (fixed)", body)


@app.route("/lab/csrf/fixed/email", methods=["POST"])
def csrf_change_email_fixed():
    if not session.get("user_id"):
        return redirect(url_for("lab_csrf_fixed"))
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not expected or not secrets.compare_digest(sent, expected):
        body = """
        <h1>Request rejected <span class="tag good">Fixed</span></h1>
        <p class="no">The token was missing or did not match this session, so the email was
        not changed.</p>
        <p><a href="/lab/csrf/fixed">Back to the fixed lab</a></p>
        """
        return page("Rejected", body, status=403)
    get_db().execute(
        "UPDATE users SET email = ? WHERE id = ?",
        (request.form.get("email", ""), session["user_id"]),
    )
    get_db().commit()
    return redirect(url_for("lab_csrf_fixed"))


@app.route("/lab/csrf/fixed/attacker")
def csrf_attacker_fixed():
    body = """
    <h1>Some other site</h1>
    <p class="lead">The same attack, pointed at the fixed endpoint. It submits by itself and
    the server rejects it, because this page has no way to know the token.</p>
    <div class="card">
      <h2>Free trial, no signup</h2>
      <p>Claiming your trial...</p>
      <form id="csrf-form-fixed" method="post" action="/lab/csrf/fixed/email">
        <input type="hidden" name="email" value="attacker-controlled@example.com">
      </form>
      <script>document.getElementById('csrf-form-fixed').submit();</script>
    </div>
    <p><a href="/lab/csrf/fixed">Back to the fixed lab</a> - the email should be unchanged.</p>
    """
    return page("Another site", body)


# ---------------------------------------------------------------------------
# Lab 5 - Unrestricted file upload
# ---------------------------------------------------------------------------

UPLOAD_VULNERABLE = """
@app.route("/lab/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    # The name and the type are whatever the client sent.
    f.save(os.path.join(UPLOAD_DIR, f.filename))
    return redirect(url_for("lab_upload"))

@app.route("/lab/upload/files/<path:name>")
def uploaded(name):
    # Served from the app's own origin, with the type Flask guesses
    # from the extension.
    return send_from_directory(UPLOAD_DIR, name)
"""

UPLOAD_FIXED = """
ALLOWED_EXT = {".png", ".jpg", ".jpeg", ".gif", ".txt"}
ALLOWED_MIME = {"image/png", "image/jpeg", "image/gif", "text/plain"}

@app.route("/lab/upload/fixed", methods=["POST"])
def upload_fixed():
    f = request.files["file"]
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ALLOWED_EXT or f.mimetype not in ALLOWED_MIME:
        return "rejected: only images and plain text", 400
    name = uuid.uuid4().hex + ext       # the client's name is never used
    f.save(os.path.join(UPLOAD_DIR, name))
    return redirect(url_for("lab_upload_fixed"))

@app.route("/lab/upload/fixed/files/<path:name>")
def uploaded_file_fixed(name):
    response = send_from_directory(UPLOAD_DIR_FIXED, name)
    # No guessing at the type, and never sniff a different one.
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response
"""

UPLOAD_EXPLOIT = """
1. Save a file called proof.html containing:

     <script>alert(document.cookie)</script>

2. Upload it on this page and open it from the file list.
3. It is served as text/html from this app's own origin, so the script runs
   with this site's cookies and can read the page around it.

A .py file is accepted and stored unchanged as well. Here it is only served as
text, but on a host that serves that folder through an interpreter, or runs
whatever lands in an uploads directory, the same upload is code execution. The
bug is the missing validation, not what this particular host does with the file.
"""


def uploaded_files():
    try:
        names = sorted(os.listdir(UPLOAD_DIR))
    except FileNotFoundError:
        names = []
    return [n for n in names if not n.startswith(".")]


@app.route("/lab/upload")
def lab_upload():
    names = uploaded_files()
    listing = "".join(
        f'<li><a href="/lab/upload/files/{html.escape(n)}">{html.escape(n)}</a></li>'
        for n in names
    ) or "<li>Nothing uploaded yet.</li>"
    body = f"""
    <h1>Unrestricted file upload <span class="tag bad">Vulnerable</span></h1>
    <p class="lead">The upload keeps the client's filename and extension, saves the file, and
    serves it back from the app's own origin.</p>

    <div class="grid">
      <div class="card">
        <h2>The vulnerable code</h2>
        {code(UPLOAD_VULNERABLE)}
      </div>
      <div class="card">
        <h2>The fix</h2>
        {code(UPLOAD_FIXED)}
        <p><a href="/lab/upload/fixed">Run the fixed version</a></p>
      </div>
    </div>

    <h2>How to exploit it</h2>
    {code(UPLOAD_EXPLOIT)}

    <div class="card">
      <h2>Try it</h2>
      <form method="post" action="/lab/upload" enctype="multipart/form-data">
        <label for="uf">File</label>
        <input id="uf" type="file" name="file">
        <button type="submit">Upload</button>
      </form>
    </div>

    <h2>Uploaded files</h2>
    <ul>{listing}</ul>
    """
    return page("File upload", body)


@app.route("/lab/upload", methods=["POST"])
def upload_file():
    f = request.files.get("file")
    if f is None or not f.filename:
        return redirect(url_for("lab_upload"))
    name = os.path.basename(f.filename)
    f.save(os.path.join(UPLOAD_DIR, name))
    return redirect(url_for("lab_upload"))


@app.route("/lab/upload/files/<path:name>")
def uploaded_file(name):
    return send_from_directory(UPLOAD_DIR, name)


@app.route("/lab/upload/fixed/files/<path:name>")
def uploaded_file_fixed(name):
    response = send_from_directory(UPLOAD_DIR_FIXED, name)
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.route("/lab/upload/fixed")
def lab_upload_fixed():
    try:
        names = sorted(os.listdir(UPLOAD_DIR_FIXED))
    except FileNotFoundError:
        names = []
    names = [n for n in names if not n.startswith(".")]
    listing = "".join(
        f'<li><a href="/lab/upload/fixed/files/{html.escape(n)}">{html.escape(n)}</a></li>'
        for n in names
    ) or "<li>Nothing uploaded yet.</li>"
    body = f"""
    <h1>Unrestricted file upload <span class="tag good">Fixed</span></h1>
    <p class="lead">Only images and plain text are accepted, the content type has to agree with
    the extension, and the stored name is generated here so the client cannot choose it.</p>

    <div class="card">
      <h2>The fixed code</h2>
      {code(UPLOAD_FIXED)}
    </div>

    <div class="card">
      <h2>Try the same upload here</h2>
      <form method="post" action="/lab/upload/fixed" enctype="multipart/form-data">
        <label for="uff">File</label>
        <input id="uff" type="file" name="file">
        <button type="submit">Upload</button>
      </form>
      <p>proof.html is rejected: the extension is not on the list.</p>
    </div>

    <h2>Uploaded files</h2>
    <ul>{listing}</ul>
    <p><a href="/lab/upload">Back to the vulnerable version</a></p>
    """
    return page("File upload (fixed)", body)


@app.route("/lab/upload/fixed", methods=["POST"])
def upload_file_fixed():
    f = request.files.get("file")
    if f is None or not f.filename:
        return redirect(url_for("lab_upload_fixed"))
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ALLOWED_UPLOAD_EXT or f.mimetype not in ALLOWED_UPLOAD_MIME:
        body = f"""
        <h1>Upload rejected <span class="tag good">Fixed</span></h1>
        <p class="no">The file <strong>{html.escape(f.filename)}</strong> was not accepted.
        Allowed: {", ".join(sorted(ALLOWED_UPLOAD_EXT))}, and the content type has to match.</p>
        <p><a href="/lab/upload/fixed">Back to the fixed lab</a></p>
        """
        return page("Rejected", body, status=400)
    name = uuid.uuid4().hex + ext
    f.save(os.path.join(UPLOAD_DIR_FIXED, name))
    return redirect(url_for("lab_upload_fixed"))


# ---------------------------------------------------------------------------
# Lab 6 - SSRF
# ---------------------------------------------------------------------------

SSRF_VULNERABLE = """
@app.route("/lab/ssrf")
def preview():
    url = request.args.get("url", "")
    # No scheme check and no host check: the server fetches whatever
    # it is given, including addresses only the server can reach.
    resp = requests.get(url, timeout=4)
    return resp.text[:2000]
"""

SSRF_FIXED = """
def is_public_url(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "only http and https URLs are allowed"
    try:
        infos = socket.getaddrinfo(parsed.hostname, None)
    except socket.gaierror:
        return False, "the host does not resolve"
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False, str(ip) + " is an internal address"
    return True, ""
"""

SSRF_EXPLOIT = """
1. Paste http://127.0.0.1:5000/internal/status into the box.
2. The app fetches it from the server, so the request comes from inside the
   host, and the internal page answers.
3. The same address is refused to you directly: /internal/status checks that
   the request came from the host itself.

On the deployed copy the loopback address may not resolve, because a
serverless host has nothing listening on 127.0.0.1. Run the app locally to see
the fetch succeed; the bug is the same either way.
"""


def is_public_url(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "only http and https URLs are allowed"
    try:
        infos = socket.getaddrinfo(parsed.hostname, None)
    except socket.gaierror:
        return False, "the host does not resolve"
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False, str(ip) + " is an internal address"
    return True, ""


@app.route("/internal/status")
def internal_status():
    remote = request.remote_addr or ""
    if remote not in ("127.0.0.1", "::1"):
        body = """
        <h1>Internal service</h1>
        <p class="no">This page only answers requests that come from the host itself.</p>
        <p>Fetched through the SSRF lab it answers; opened directly it does not.</p>
        """
        return page("Internal only", body, status=403)
    body = """
    <h1>Internal service</h1>
    <p class="ok">Internal only. If you can read this in your own browser, something is
    wrong.</p>
    <pre>service: internal-status
build: demo
note: this page is only meant to be reachable from the host</pre>
    """
    return page("Internal status", body)


def ssrf_fetch(url):
    """Return (status, content_type, body, error)."""
    try:
        resp = requests.get(url, timeout=4, allow_redirects=True)
        text = resp.text[:1500]
        return resp.status_code, resp.headers.get("content-type", ""), text, ""
    except requests.RequestException as error:
        return None, "", "", f"{type(error).__name__}: {error}"


def ssrf_result_html(url):
    if not url:
        return ""
    status, content_type, text, error = ssrf_fetch(url)
    if error:
        return (
            '<div class="card"><span class="tag bad">Fetch failed</span>'
            f'<p class="no">{html.escape(error)}</p></div>'
        )
    return (
        '<div class="card"><span class="tag bad">Fetched by the server</span>'
        f"<p>Status {status}, content type {html.escape(content_type) or 'unknown'}</p>"
        f"<pre>{html.escape(text)}</pre></div>"
    )


SSRF_LOCAL_NOTE = """
    <div class="card">
      <span class="tag bad">Run this one locally</span>
      <p>This lab works by making the app reach its own loopback address. The deployed copy
      runs on a serverless host, where there is no 127.0.0.1 for it to reach, so the fetch
      comes back empty there. On your machine:</p>
      <pre>pip install -r requirements.txt
python app.py</pre>
      <p>then open <code>http://127.0.0.1:5000/lab/ssrf</code> and fetch
      <code>http://127.0.0.1:5000/internal/status</code>. That is the request that proves the
      bug.</p>
    </div>
    """


@app.route("/lab/ssrf")
def lab_ssrf():
    url = request.args.get("url", "")
    port = request.environ.get("SERVER_PORT", "5000")
    local_target = f"http://127.0.0.1:{port}/internal/status"
    body = f"""
    <h1>SSRF in the link preview <span class="tag bad">Vulnerable</span></h1>
    <p class="lead">The preview fetches any URL server-side, including addresses that are only
    reachable from the host itself.</p>
    {SSRF_LOCAL_NOTE}

    <div class="grid">
      <div class="card">
        <h2>The vulnerable code</h2>
        {code(SSRF_VULNERABLE)}
      </div>
      <div class="card">
        <h2>The fix</h2>
        {code(SSRF_FIXED)}
        <p><a href="/lab/ssrf/fixed">Run the fixed version</a></p>
      </div>
    </div>

    <h2>How to exploit it</h2>
    {code(SSRF_EXPLOIT)}

    <div class="card">
      <h2>Try it</h2>
      <form method="get" action="/lab/ssrf">
        <label for="su">URL to preview</label>
        <input id="su" name="url" value="{html.escape(url) or local_target}" autocomplete="off">
        <button type="submit">Fetch</button>
      </form>
      <p>Internal target: <code>{html.escape(local_target)}</code></p>
      {ssrf_result_html(url)}
    </div>
    """
    return page("SSRF", body)


@app.route("/lab/ssrf/fixed")
def lab_ssrf_fixed():
    url = request.args.get("url", "")
    result = ""
    if url:
        ok, reason = is_public_url(url)
        if ok:
            result = ssrf_result_html(url)
        else:
            result = (
                '<div class="card"><span class="tag good">Blocked</span>'
                f'<p class="ok">Refused before the request was made: {html.escape(reason)}.</p></div>'
            )
    port = request.environ.get("SERVER_PORT", "5000")
    local_target = f"http://127.0.0.1:{port}/internal/status"
    body = f"""
    <h1>SSRF in the link preview <span class="tag good">Fixed</span></h1>
    <p class="lead">Only http and https are allowed, and the host is resolved first: if any
    address it resolves to is loopback, private, link-local or reserved, the request is never
    made.</p>
    {SSRF_LOCAL_NOTE}

    <div class="card">
      <h2>The fixed code</h2>
      {code(SSRF_FIXED)}
    </div>

    <div class="card">
      <h2>Try the same target here</h2>
      <form method="get" action="/lab/ssrf/fixed">
        <label for="fsu">URL to preview</label>
        <input id="fsu" name="url" value="{html.escape(url) or local_target}" autocomplete="off">
        <button type="submit">Fetch</button>
      </form>
      {result}
    </div>
    <p><a href="/lab/ssrf">Back to the vulnerable version</a></p>
    """
    return page("SSRF (fixed)", body)


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
