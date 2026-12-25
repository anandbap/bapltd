"""Call an MCP server that BAP protects. Standard library only.

    client = BAPMCPClient("http://localhost:8090/mcp", client_id="demo")
    client.sign_in()                                   # opens the browser
    client.call("tools/call", {"name": "get_time"})
"""
import base64
import hashlib
import json
import secrets
import threading
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer


class BAPMCPError(Exception):
    def __init__(self, status, message):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


class BAPMCPClient:
    def __init__(self, url, client_id):
        self.url, self.client_id = url, client_id
        self.token = None
        self._id = 0

    def sign_in(self, open_browser=webbrowser.open, timeout=300):
        """Authorization code with PKCE, as the MCP authorization specification describes it."""
        parts = urllib.parse.urlsplit(self.url)
        resource_meta = _get_json(f"{parts.scheme}://{parts.netloc}/.well-known/oauth-protected-resource{parts.path}")
        issuer = resource_meta["authorization_servers"][0].rstrip("/")
        meta = _get_json(issuer + "/.well-known/oauth-authorization-server")
        if meta.get("issuer") != issuer or "S256" not in meta.get("code_challenge_methods_supported", []):
            raise BAPMCPError(0, "the authorization server metadata cannot be trusted")

        verifier, state = secrets.token_urlsafe(48), secrets.token_urlsafe(24)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        answer = {}

        class Callback(BaseHTTPRequestHandler):
            def do_GET(self):
                url = urllib.parse.urlsplit(self.path)
                if url.path != "/callback":
                    self.send_error(404)
                    return
                answer.update(urllib.parse.parse_qsl(url.query))
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"Signed in. You can close this tab.")

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Callback)
        server.timeout = 1
        redirect = f"http://127.0.0.1:{server.server_port}/callback"
        ask = {"response_type": "code", "client_id": self.client_id, "redirect_uri": redirect, "state": state,
               "code_challenge": challenge, "code_challenge_method": "S256", "resource": self.url}
        opener = threading.Thread(target=open_browser, args=(meta["authorization_endpoint"] + "?" + urllib.parse.urlencode(ask),), daemon=True)
        opener.start()
        try:
            for _ in range(timeout):
                server.handle_request()
                if answer:
                    break
        finally:
            server.server_close()
        if answer.get("state") != state or answer.get("iss") != issuer:
            raise BAPMCPError(0, "sign-in did not finish, or the answer is not from this server")
        if "code" not in answer:
            raise BAPMCPError(0, answer.get("error_description") or answer.get("error", "sign-in refused"))
        form = {"grant_type": "authorization_code", "code": answer["code"], "client_id": self.client_id,
                "redirect_uri": redirect, "code_verifier": verifier, "resource": self.url}
        self.token = _get_json(meta["token_endpoint"], urllib.parse.urlencode(form).encode())["access_token"]

    def call(self, method, params=None):
        """One JSON-RPC request; returns its result."""
        self._id += 1
        body = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}}
        request = urllib.request.Request(self.url, json.dumps(body).encode(), {
            "Content-Type": "application/json", "Accept": "application/json", "Authorization": f"Bearer {self.token}"})
        answer = _open(request)
        if "error" in answer:
            raise BAPMCPError(200, answer["error"].get("message", "error"))
        return answer["result"]


def _open(request):
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as err:
        raise BAPMCPError(err.code, err.read(2000).decode(errors="replace")) from None


def _get_json(url, data=None):
    return _open(urllib.request.Request(url, data))
