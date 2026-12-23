#!/usr/bin/env python3
"""Serve the soft-simulation bench and the firmware bench on one port."""

import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

WEB = Path(__file__).resolve().parent
ROOT = WEB.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(WEB))

from firmware.server import handle as firmware_handle
from soft.server import handle as soft_handle

HOST = "0.0.0.0"
PORT = 8765
MAX_BODY = 80 * 1024 * 1024


def accepted_body_length(header, limit):
    """拒绝负数和超限的 Content-Length。read(-1) 会一直读到连接关闭。"""
    try:
        length = int(header or 0)
    except (TypeError, ValueError):
        return None
    if length < 0 or length > limit:
        return None
    return length

GATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ChipLeak 漏能台</title>
  <link rel="stylesheet" href="/gate.css">
</head>
<body>
  <main>
    <p class="eyebrow">ChipLeak</p>
    <h1>漏能台</h1>
    <div class="cards">
      <a href="/soft/">
        <span>侧信道</span>
        <strong>轨迹分析台</strong>
        <em>导入 NPZ。预处理、能耗波形，以及 CPA、DPA、SPA 和模板攻击。</em>
      </a>
      <a href="/firmware/">
        <span>固件</span>
        <strong>六种芯片仿真</strong>
        <em>加解密、签名验签，以及能耗轨迹。不做侧信道攻击。</em>
      </a>
    </div>
  </main>
</body>
</html>
"""

GATE_CSS = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body {
  margin: 0;
  min-height: 100vh;
  display: grid;
  place-items: center;
  background: #14110e;
  color: #f3eadf;
  font-family: "Iowan Old Style", Palatino, serif;
}
main { width: min(880px, calc(100% - 32px)); }
.eyebrow { letter-spacing: 0.18em; text-transform: uppercase; color: #c45c32; font-family: ui-monospace, monospace; font-size: 12px; }
h1 { font-weight: 560; font-size: 48px; margin: 8px 0 28px; }
.cards { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
a {
  display: block;
  text-decoration: none;
  color: inherit;
  background: #f4ecdf;
  color: #241910;
  padding: 22px;
  border-radius: 18px;
  min-height: 180px;
}
a span { font-family: ui-monospace, monospace; font-size: 12px; letter-spacing: 0.12em; color: #8d3b1e; }
a strong { display: block; font-size: 28px; margin: 10px 0; }
a em { font-style: normal; color: #5c5148; }
@media (max-width: 720px) {
  .cards { grid-template-columns: 1fr; }
  h1 { font-size: 36px; }
}
"""


def _route(path):
    if path in ("/", "/index.html"):
        return 200, "text/html; charset=utf-8", GATE.encode("utf-8")
    if path == "/gate.css":
        return 200, "text/css; charset=utf-8", GATE_CSS.encode("utf-8")
    if path == "/api/health":
        body = b'{"ok": true, "benches": ["soft", "firmware"]}'
        return 200, "application/json; charset=utf-8", body
    for prefix, handler in (("/soft", soft_handle), ("/firmware", firmware_handle)):
        if path == prefix or path.startswith(prefix + "/"):
            local = "/" if path == prefix else path[len(prefix):]
            if local == "":
                local = "/"
            return handler
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _write(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _dispatch(self, method):
        path = urlparse(self.path).path
        routed = _route(path)
        if routed is None:
            self._write(404, "application/json; charset=utf-8", '{"error":"未找到页面"}'.encode("utf-8"))
            return
        if not callable(routed):
            self._write(*routed)
            return
        length = accepted_body_length(self.headers.get("Content-Length", "0"), MAX_BODY) if method == "POST" else 0
        if method == "POST" and length is None:
            self._write(413, "application/json; charset=utf-8", '{"error":"请求体过大"}'.encode("utf-8"))
            return
        raw = self.rfile.read(length) if length else b""
        full = urlparse(self.path)
        local = full.path[len("/firmware"):] if full.path.startswith("/firmware") else full.path[len("/soft"):]
        if local == "":
            local = "/"
        if full.query:
            local = local + "?" + full.query
        headers = {key.lower(): value for key, value in self.headers.items()}
        status, content_type, body = routed(method, local, raw, headers)
        self._write(status, content_type, body)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


def main():
    host = os.environ.get("CHIPLEAK_HOST", HOST)
    port = int(os.environ.get("CHIPLEAK_PORT", str(PORT)))
    server = ThreadingHTTPServer((host, port), Handler)
    if host in ("0.0.0.0", "::"):
        print(f"ChipLeak  监听 {host}:{port}  本机 http://127.0.0.1:{port}/", flush=True)
    else:
        print(f"ChipLeak  http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
