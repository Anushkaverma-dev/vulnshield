"""
Intentionally vulnerable lab app for testing VULNSHIELD.
Synthetic data only. Bind to 127.0.0.1. Never deploy this.
"""
import sqlite3

from flask import Flask, make_response, request

app = Flask(__name__)

db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
INSERT INTO products VALUES (1, 'Laptop Stand', 29.99), (2, 'USB Hub', 15.50);
""")


@app.route("/")
def index():
    html = """<!doctype html><html><head><title>Lab Shop</title></head><body>
<h1>Lab Shop (intentionally vulnerable, synthetic data)</h1>
<ul>
  <li><a href="/product?id=1">Product 1</a></li>
  <li><a href="/product?id=2">Product 2</a></li>
</ul>
<form method="get" action="/search"><input name="q"><button>Search</button></form>
<form method="post" action="/feedback"><input name="message"><button>Send</button></form>
</body></html>"""
    resp = make_response(html)
    resp.set_cookie("session_id", "lab123")  # deliberately no HttpOnly or SameSite
    return resp


@app.route("/product")
def product():
    pid = request.args.get("id", "1")
    try:
        # Deliberately built with string concatenation (SQL injection)
        row = db.execute(f"SELECT name, price FROM products WHERE id = {pid}").fetchone()
    except sqlite3.Error as exc:
        return f"<pre>sqlite3.OperationalError: {exc}</pre>", 500
    if row is None:
        return "<p>Not found</p>", 404
    return f"<h1>{row[0]}</h1><p>Price: {row[1]}</p>"


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # Deliberately unescaped output (reflected XSS)
    return f"<h1>Results for {q}</h1><p>No products matched.</p>"


@app.route("/feedback", methods=["GET", "POST"])
def feedback():
    # Form has no anti-CSRF token (CSRF finding)
    return "<p>Thanks for your feedback.</p>"


@app.route("/.env")
def env_file():
    body = "SECRET_KEY=lab-fake-secret\nDB_PASSWORD=lab-fake-password\n"
    return body, 200, {"Content-Type": "text/plain"}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
