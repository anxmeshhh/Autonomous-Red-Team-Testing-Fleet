"""Deliberately misconfigured test web app — a safe, self-owned target for the
redteam fleet to practice against. Not a real app, don't expose this publicly.

Misconfigurations on purpose:
- No security headers set (Flask default — no CSP, X-Frame-Options, etc.)
- /.env is served with fake secrets (should never be reachable in a real app)
- /admin is unprotected (no auth check)
"""

from flask import Flask

app = Flask(__name__)


@app.route("/")
def home():
    return "<h1>Test Target</h1><p>A small deliberately-misconfigured app for the redteam fleet.</p>"


@app.route("/.env")
def dotenv():
    return (
        "DB_PASSWORD=hunter2\nAPI_SECRET=not-a-real-secret\n",
        200,
        {"Content-Type": "text/plain"},
    )


@app.route("/admin")
def admin():
    return "<h1>Admin Panel</h1><p>No auth check here — that's the point.</p>"


if __name__ == "__main__":
    # 8080 chosen deliberately: it's in src/tools/recon.py's COMMON_PORTS list,
    # so the Researcher's port scan will actually find this app running.
    app.run(host="127.0.0.1", port=8080)
