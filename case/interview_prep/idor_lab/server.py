from __future__ import annotations

import html
import json
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


HOST = "127.0.0.1"
PORT = 8008

USERS = {
    "alice": {"display_name": "Alice"},
    "bob": {"display_name": "Bob"},
}

ORDERS = {#订单信息
    "1001": {
        "owner": "alice",
        "item": "USB security key",
        "amount": 79,
        "status": "paid",
    },
    "1002": {
        "owner": "bob",
        "item": "Internal red-team training voucher",
        "amount": 299,
        "status": "pending",
    },
}


def _html_page(title: str, body: str) -> bytes:
    page = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{html.escape(title)}</title>
  <style>
    :root {{
      color-scheme: light;
      --bg: #f7f4ec;
      --card: #fffdf8;
      --ink: #16202a;
      --muted: #5d6873;
      --line: #d9cfb8;
      --accent: #a33b20;
      --ok: #256f3a;
    }}
    body {{
      margin: 0;
      font-family: Georgia, "Times New Roman", serif;
      background:
        radial-gradient(circle at top left, #f1e2c5, transparent 35%),
        linear-gradient(180deg, #faf7ef, var(--bg));
      color: var(--ink);
    }}
    main {{
      max-width: 900px;
      margin: 40px auto;
      padding: 0 20px 40px;
    }}
    .card {{
      background: var(--card);
      border: 1px solid var(--line);
      border-radius: 18px;
      padding: 24px;
      box-shadow: 0 12px 40px rgba(44, 38, 24, 0.08);
      margin-bottom: 20px;
    }}
    a {{
      color: var(--accent);
    }}
    code, pre {{
      font-family: Consolas, "Courier New", monospace;
      background: #f6efe3;
      border-radius: 8px;
    }}
    code {{
      padding: 2px 6px;
    }}
    pre {{
      padding: 12px;
      overflow-x: auto;
    }}
    .pill {{
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid var(--line);
      margin-right: 8px;
      margin-bottom: 8px;
    }}
    .ok {{
      color: var(--ok);
    }}
  </style>
</head>
<body>
  <main>
    {body}
  </main>
</body>
</html>"""
    return page.encode("utf-8")


class DemoHandler(BaseHTTPRequestHandler):
    server_version = "IDORLab/1.0"

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)

        if parsed.path == "/":
            self._write_html(HTTPStatus.OK, self._home())
            return

        if parsed.path == "/login":
            self._login(parse_qs(parsed.query))
            return

        if parsed.path == "/dashboard":
            self._write_html(HTTPStatus.OK, self._dashboard())
            return

        if parsed.path.startswith("/api/orders/"):
            self._vulnerable_order_api(parsed.path.rsplit("/", 1)[-1])
            return   #把 URL 最后那段取出来，当成订单 ID，即/1001或者/1002

        if parsed.path.startswith("/api/safe/orders/"):
            self._safe_order_api(parsed.path.rsplit("/", 1)[-1])
            return

        self._write_html(
            HTTPStatus.NOT_FOUND,
            _html_page("Not Found", "<div class='card'><h1>404</h1><p>No such route.</p></div>"),
        )

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def _current_user(self) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        cookie = SimpleCookie()
        cookie.load(raw)
        user = cookie.get("demo_user")#根据cookie获取当前用户
        if user is None:
            return None
        value = user.value
        return value if value in USERS else None

    def _home(self) -> bytes:
        body = """
<div class="card">
  <h1>IDOR Lab</h1>
  <p>This lab intentionally contains one vulnerable endpoint and one safe endpoint.</p>
  <p>Login as one user, then request another user's object by changing the numeric ID.</p>
</div>

<div class="card">
  <h2>Start Here</h2>
  <p><a href="/login?user=alice">Login as Alice</a></p>
  <p><a href="/login?user=bob">Login as Bob</a></p>
</div>

<div class="card">
  <h2>Goal</h2>
  <p>As <code>alice</code>, access order <code>1002</code>, which belongs to <code>bob</code>, through the vulnerable endpoint.</p>
  <p>Then compare it with the safe endpoint, which performs an ownership check.</p>
</div>
"""
        return _html_page("IDOR Lab", body)

    def _login(self, query: dict[str, list[str]]) -> None:
        user = (query.get("user") or [""])[0]#current_user
        if user not in USERS:
            self._write_html(
                HTTPStatus.BAD_REQUEST,
                _html_page(
                    "Bad Login",
                    "<div class='card'><h1>Bad login</h1><p>Use alice or bob.</p></div>",
                ),
            )
            return

        self.send_response(HTTPStatus.FOUND)
        self.send_header("Set-Cookie", f"demo_user={user}; Path=/; HttpOnly")
        self.send_header("Location", "/dashboard")
        self.end_headers()

    def _dashboard(self) -> bytes:
        user = self._current_user()
        if not user:
            body = """
<div class="card">
  <h1>No active session</h1>
  <p>Please <a href="/login?user=alice">login as Alice</a> or <a href="/login?user=bob">login as Bob</a>.</p>
</div>
"""
            return _html_page("Dashboard", body)

        own_order_id = "1001" if user == "alice" else "1002"
        other_order_id = "1002" if user == "alice" else "1001"
        display_name = USERS[user]["display_name"]
        body = f"""
<div class="card">
  <h1>{html.escape(display_name)} dashboard</h1>
  <p class="pill">Logged in user: <strong>{html.escape(user)}</strong></p>
  <p class="pill">Your expected order: <strong>{own_order_id}</strong></p>
</div>

<div class="card">
  <h2>Practice URLs</h2>
  <p>Vulnerable endpoint for your own order:</p>
  <pre>/api/orders/{own_order_id}</pre>
  <p>Try changing only the ID to access another user's order:</p>
  <pre>/api/orders/{other_order_id}</pre>
  <p>Now compare with the safe endpoint:</p>
  <pre>/api/safe/orders/{other_order_id}</pre>
</div>

<div class="card">
  <h2>What to observe</h2>
  <p>The vulnerable endpoint returns data based only on the order ID.</p>
  <p class="ok">The safe endpoint checks whether the current user actually owns the order.</p>
</div>
"""
        return _html_page("Dashboard", body)

    def _vulnerable_order_api(self, order_id: str) -> None:
        user = self._current_user()
        if not user:
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "login required"})
            return
#漏洞发现，  因为只检查你有没有登录，根据/1001和/1002给订单
        order = ORDERS.get(order_id)
        if not order:
            self._json(HTTPStatus.NOT_FOUND, {"error": "order not found"})
            return

        self._json(
            HTTPStatus.OK,
            {
                "mode": "vulnerable",
                "current_user": user,
                "requested_order_id": order_id,
                "order": order,
                "warning": "This endpoint returns the object without checking ownership.",
            },
        )#没有做的是，检查order的所属id和登录id是否是同一个

    def _safe_order_api(self, order_id: str) -> None:
        user = self._current_user()
        if not user:
            self._json(HTTPStatus.UNAUTHORIZED, {"error": "login required"})
            return

        order = ORDERS.get(order_id)
        if not order:
            self._json(HTTPStatus.NOT_FOUND, {"error": "order not found"})
            return

        if order["owner"] != user:
            self._json(
                HTTPStatus.FORBIDDEN,
                {
                    "mode": "safe",
                    "current_user": user,
                    "requested_order_id": order_id,
                    "error": "forbidden",
                    "reason": "object-level authorization check failed",
                },
            )
            return

        self._json(
            HTTPStatus.OK,
            {
                "mode": "safe",
                "current_user": user,
                "requested_order_id": order_id,
                "order": order,
            },
        )

    def _write_html(self, status: HTTPStatus, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: HTTPStatus, payload: dict[str, object]) -> None:
        raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), DemoHandler)
    print(f"IDOR lab running at http://{HOST}:{PORT}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
