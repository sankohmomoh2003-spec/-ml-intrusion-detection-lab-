"""Small intentionally-vulnerable web app (lab victim). Never expose outside the isolated lab network."""
import sqlite3
from flask import Flask, request, make_response

app = Flask(__name__)
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""CREATE TABLE items(id INTEGER, name TEXT);
INSERT INTO items VALUES (1,'router'),(2,'switch'),(3,'firewall');
CREATE TABLE users(name TEXT, pw TEXT); INSERT INTO users VALUES ('admin','s3cret');""")


@app.get("/")
def index():
    return "<h1>Lab shop</h1><a href='/item?id=1'>item</a> <a href='/search?q=router'>search</a>"


@app.get("/search")                       # reflected XSS: input echoed unescaped
def search():
    return f"<p>Results for: {request.args.get('q', '')}</p>"


@app.get("/item")                         # SQL injection: string concatenation
def item():
    try:
        rows = db.execute("SELECT name FROM items WHERE id=" + request.args.get("id", "1")).fetchall()
    except sqlite3.Error as e:
        return f"db error: {e}", 500
    return str(rows)


@app.post("/login")                       # brute-forceable login
def login():
    ok = db.execute("SELECT 1 FROM users WHERE name=? AND pw=?",
                    (request.form.get("user"), request.form.get("pw"))).fetchone()
    return ("welcome", 200) if ok else ("denied", 401)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80, threaded=True)
