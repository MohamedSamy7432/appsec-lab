# AppSec Lab

A small web application with three deliberate security bugs, built so each bug can be shown
next to its fix: the vulnerable code, the request that exploits it, and the fixed version
running on the same site.

> **Intentionally vulnerable.** This app exists to demonstrate security bugs. Everything in it
> is fake. Do not put real data in it, do not reuse the code as-is, and do not run it as a
> production service.

## What is in it

| # | Bug | Where | Payload that proves it | Fix |
| --- | --- | --- | --- | --- |
| 1 | SQL injection | `/lab/sqli` login form | username `' OR 1=1 --`, any password | Parameterised query |
| 2 | IDOR | `/lab/idor/order/3` | sign in as alice, change the order id to 3 | Scope every read to the session user |
| 3 | Stored XSS | `/lab/xss` guestbook | `<img src=x onerror="alert(document.cookie)">` | Escape output on render |

Each lab page shows:

- **The vulnerable code** - the few lines that cause the bug.
- **How to exploit it** - the exact input or URL, and why it works.
- **The fix** - the corrected code, and a link to a working fixed version of the same page
  (`/lab/sqli/fixed`, `/lab/idor/fixed`, `/lab/xss/fixed`) so the same payload can be tried
  against both.

## Run it locally

```bash
pip install -r requirements.txt
python app.py
```

Then open http://localhost:5000.

Python 3.9 or newer and Flask are the only requirements. The SQLite database is created in
`/tmp/appsec-lab.db` on first start and seeded with fake users, orders and messages.
`/reset` drops it and seeds it again, which is handy mid-demo.

To put the database somewhere else:

```bash
APPSEC_LAB_DB=./demo.db python app.py
```

## Demo data

| User | Password | Role |
| --- | --- | --- |
| alice | alice-demo-pass | customer |
| bob | bob-demo-pass | customer |
| admin | admin-demo-pass | admin |

All names, addresses, orders and card digits are invented. The card numbers are four digits
only and belong to nobody.

## Deploying

`vercel.json` and `requirements.txt` are set up for Vercel's Python runtime:

```bash
vercel --prod
```

Any host that runs a WSGI app works too (Render, Railway, Fly, a plain VM with gunicorn).
The database lives in `/tmp`, so on a serverless host each instance starts from the seed data
and writes are per-instance. That is fine for a demo; it is another reason not to store
anything real.

## Files

```
app.py           the whole application: routes, templates, seed data
requirements.txt Flask
vercel.json      Vercel Python build and routes
```

## Why this exists

It is a study aid and an interview demo. Showing a bug you can trigger, explain, and then fix
is a different conversation from describing one.

## License

MIT
