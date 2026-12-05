"""
AppSec Lab - an intentionally vulnerable web application.

Every vulnerability in this app is deliberate. It exists so that the exploit and
the fix can be shown side by side in one place.

Do not put real data in it and do not run it as a production service.
"""

import html
import os
import sqlite3
from datetime import datetime

from flask import Flask, abort, g, redirect, render_template_string, request, session, url_for

DB_PATH = os.environ.get("APPSEC_LAB_DB", "/tmp/appsec-lab.db")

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
      <a href="/reset">Reset data</a>
    </nav>
  </div>
</header>
<main class="wrap">
{{ body|safe }}
<footer>
  Demo application. All accounts, orders and messages are invented.
  Do not run this with real data.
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
    <h1>A small app with three deliberate bugs</h1>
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

    <h2>What the fixed versions do differently</h2>
    <table>
      <tr><th>Bug</th><th>Fix</th></tr>
      <tr><td>SQL injection</td><td>Parameterised queries, so input is data and never SQL</td></tr>
      <tr><td>IDOR</td><td>Every read is scoped to the signed-in user on the server side</td></tr>
      <tr><td>Stored XSS</td><td>Output is escaped, so a message can only ever be text</td></tr>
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


init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
