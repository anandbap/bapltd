"""A small MCP server (Streamable HTTP, JSON answers) with three tools. It does no sign-in of its own:
the BAP gateway in front of it does that."""
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOOLS = {
    "get_time": lambda who: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "read_note": lambda who: f"A note for {who}.",
    "delete_note": lambda who: "Deleted.",  # no access rule in mcp.json allows this one
}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if "id" not in message:  # a notification
            return self.answer(202, None)
        method, params = message.get("method"), message.get("params") or {}
        if method == "initialize":
            result = {
                "protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "bap-sample", "version": "1"},
            }
        elif method == "tools/list":
            result = {"tools": [{"name": n, "description": n, "inputSchema": {"type": "object"}} for n in TOOLS]}
        elif method == "tools/call" and params.get("name") in TOOLS:
            text = TOOLS[params["name"]](self.headers.get("X-BAP-User", "unknown"))
            result = {"content": [{"type": "text", "text": text}]}
        elif method == "ping":
            result = {}
        else:
            return self.answer(200, {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": "unknown"}})
        self.answer(200, {"jsonrpc": "2.0", "id": message["id"], "result": result})

    def do_GET(self):
        self.answer(405, None)

    def answer(self, status, body):
        raw = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
