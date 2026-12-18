"""Synthetic test application for Surface Atlas – Attack Surface Mapper smoke tests (localhost only, fake data)."""
import json, re, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOME = b"""<html><body><h1>Acme Homes</h1>
<a href="/home/rooms/17">Room 17</a> <a href="/home/rooms/203">Room 203</a> <a href="/home/floors">Floors</a>
<a href="/account/login">Login</a> <script src="/static/app.js"></script></body></html>"""
LOGIN = b"""<html><body><form method="post" action="/account/login">
<input name="user"><input type="password" name="password"><button>Sign in</button></form></body></html>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body=b"", ctype="application/json", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(min(n, 1 << 20))
    def do_GET(self):
        p = self.path.split("?")[0]
        if p in ("/", "/home"): return self.send(200, HOME, "text/html")
        if m := re.fullmatch(r"/home/rooms/(\d+)", p): return self.send(200, json.dumps({"id": int(m[1]), "name": "Room"}).encode())
        if p == "/home/floors": return self.send(200, b'[{"level":1},{"level":2}]')
        if p == "/account/login": return self.send(200, LOGIN, "text/html")
        if p == "/account/profile": return self.send(200, b'{"user":"alice","email":"alice@example.test"}')
        if m := re.fullmatch(r"/api/v1/users/(\d+)", p): return self.send(200, json.dumps({"id": int(m[1])}).encode())
        if p == "/api/v1/orders": return self.send(200, b'[]')
        if p == "/static/app.js": return self.send(200, b'fetch("/api/v1/orders")', "application/javascript")
        if p == "/slow": return None  # never answers -> "no response"
        return self.send(404, b'{"error":"not found"}')
    def do_POST(self):
        p = self.path.split("?")[0]; self.body()
        if p == "/account/login": return self.send(302, b"", "text/html", {"Location": "/account/profile", "Set-Cookie": "sid=fake-session; HttpOnly"})
        if p == "/api/v1/orders": return self.send(201, b'{"id":5001}')
        if p == "/api/graphql": return self.send(200, b'{"data":{}}')
        return self.send(404, b'{}')
    def do_PATCH(self):
        self.body()
        return self.send(200, b'{"ok":true}') if re.fullmatch(r"/home/rooms/\d+", self.path) else self.send(404)

ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
