# AppSec Lab

A small web application with six deliberate security bugs, built so each bug can be shown
next to its fix: the vulnerable code, the request that exploits it, and the fixed version
running on the same site.

**Live demo:** https://appsec-lab.vercel.app

> **Intentionally vulnerable.** This app exists to demonstrate security bugs. Everything in it
> is fake. Do not put real data in it, do not reuse the code as-is, and do not run it as a
> production service.

## What is in it

| # | Bug | Where | Payload that proves it | Fix |
| --- | --- | --- | --- | --- |
| 1 | SQL injection | `/lab/sqli` login form | username `' OR 1=1 --`, any password | Parameterised query |
| 2 | IDOR | `/lab/idor/order/3` | sign in as alice, open order 3 (it belongs to bob) | Scope every read to the session user |
| 3 | Stored XSS | `/lab/xss` guestbook | `<img src=x onerror="alert(document.cookie)">` | Escape output on render |
| 4 | CSRF | `/lab/csrf` email change | open `/lab/csrf/attacker` while signed in | Session-bound token checked on POST |
| 5 | Unrestricted file upload | `/lab/upload` | upload `proof.html` with a script in it | Extension and type allowlist, generated name, no sniffing |
| 6 | SSRF | `/lab/ssrf` link preview | `?url=http://127.0.0.1:5000/internal/status` | Scheme allowlist, resolved address must be public |

Each lab page shows:

- **The vulnerable code** - the few lines that cause the bug.
- **How to exploit it** - the exact input or URL, and why it works.
- **The fix** - the corrected code, and a link to a working fixed version of the same page
  (`/lab/sqli/fixed`, `/lab/idor/fixed`, `/lab/xss/fixed`, `/lab/csrf/fixed`,
  `/lab/upload/fixed`, `/lab/ssrf/fixed`) so the same payload can be tried against both.

## The fixes, in one line each

1. **SQL injection** - send the values as query parameters (`?`) instead of building the SQL
   string, so input is always data and never syntax.
2. **IDOR** - put the session user id in the `WHERE` clause, and return 404 when the row is not
   that user's, so an object you do not own does not exist for you.
3. **Stored XSS** - escape on output (`html.escape`) so a stored message can only ever render as
   text, whatever was typed into it.
4. **CSRF** - issue a random token bound to the session, embed it in the form, and reject any
   POST that does not send it back; a page on another site cannot read the token.
5. **File upload** - allowlist the extension and the content type, generate the stored filename
   yourself, and serve uploads with `X-Content-Type-Options: nosniff` so a mislabelled file is
   never run as HTML.
6. **SSRF** - allow only `http` and `https`, resolve the hostname first, and refuse the request
   when the address is loopback, private, link-local or reserved.

## Run it locally

```bash
pip install -r requirements.txt
python app.py
```

Then open http://localhost:5000.

> **The SSRF lab needs this local run.** It works by making the app fetch its own loopback
> address, and the deployed copy on Vercel runs on a serverless host with no 127.0.0.1 to reach,
> so the fetch comes back empty there. Locally, `pip install -r requirements.txt` then
> `python app.py`, and open http://127.0.0.1:5000/lab/ssrf to see it work.

Python 3.9 or newer is enough. Flask runs the app and `requests` is used by the SSRF lab to
fetch the URL you give it. The SQLite database is created in `/tmp/appsec-lab.db` on first start
and seeded with fake users, orders and messages. Uploads go to `/tmp/appsec-lab-uploads`.
`/reset` drops the database and seeds it again, which is handy mid-demo.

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

## Trying each bug by hand

| Lab | Do this | What you should see |
| --- | --- | --- |
| SQL injection | log in with `' OR 1=1 --` as the username | signed in as alice without the password |
| IDOR | sign in as alice, open `/lab/idor/order/3` | bob's order, including his card digits |
| Stored XSS | post a comment with `<script>alert(document.cookie)</script>` | the script runs when the page renders |
| CSRF | sign in, then open `/lab/csrf/attacker` | the email changes without you touching the form |
| Upload | upload `proof.html` containing `<script>alert(1)</script>` and open it | the script runs from the app's own origin |
| SSRF | open `/lab/ssrf?url=http://127.0.0.1:5000/internal/status` (local run only, see above) | the internal page, which `/internal/status` refuses to show you directly |

Every fixed page answers the same attempt with a refusal: a failed login, a 404, escaped text,
a 403, a 400, or "Refused before the request was made".

## Deploying

`vercel.json` and `requirements.txt` are set up for Vercel's Python runtime:

```bash
vercel --prod
```

Any host that runs a WSGI app works too (Render, Railway, Fly, a plain VM with gunicorn).

Two things to know about a serverless host:

- The database and the uploads directory live in `/tmp`, so each instance starts from the seed
  data and sees only its own uploads. Fine for a demo, another reason not to store anything real.
- The SSRF lab points at the app's own loopback address, which a serverless function does not
  have in the same way. The lab is written to show the bug and the fix on a normal host; run it
  locally for the full demonstration.

## Files

```
app.py           the whole application: routes, templates, seed data
requirements.txt Flask and requests
vercel.json      Vercel Python build and routes
```

## Why this exists

It is a study aid and an interview demo. Showing a bug you can trigger, explain, and then fix
is a different conversation from describing one.
