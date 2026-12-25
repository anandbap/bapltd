"""Runs the whole demo without a person: signs in as the demo user and calls the tools.
Exits non-zero if anything that should work fails, or anything that should be refused works."""
import html.parser
import http.cookiejar
import os
import sys
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python-agent"))
from bap_sdk.mcp import BAPMCPClient, BAPMCPError  # noqa: E402


class Form(html.parser.HTMLParser):
    """The first form of a page: where it posts and its hidden fields."""

    def __init__(self, page):
        super().__init__()
        self.action, self.fields = None, {}
        self.feed(page)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and self.action is None:
            self.action = attrs.get("action")
        if tag == "input" and attrs.get("type") == "hidden":
            self.fields[attrs["name"]] = attrs.get("value", "")


def person(url):
    """Does what the person in the browser does: allow the client, then type the demo password."""
    # Keycloak marks its cookies Secure even on http://localhost, which browsers treat as secure.
    jar = http.cookiejar.CookieJar(http.cookiejar.DefaultCookiePolicy(secure_protocols=("https", "http")))
    browser = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def submit(response, extra):
        form = Form(response.read().decode())
        data = urllib.parse.urlencode({**form.fields, **extra}).encode()
        return browser.open(urllib.parse.urljoin(response.url, form.action), data, timeout=30)

    consent = browser.open(url, timeout=30)
    login = submit(consent, {})
    submit(login, {"username": "dev", "password": "quickstart-dev"})


def main():
    client = BAPMCPClient("http://localhost:8090/mcp", client_id="demo")
    for attempt in range(90):
        try:
            client.sign_in(open_browser=person, timeout=30)
            break
        except Exception as err:  # services still starting
            if attempt == 89:
                raise
            print(f"waiting: {err}")
            time.sleep(3)
    client.call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1"}})
    print("signed in; tools:", [t["name"] for t in client.call("tools/list")["tools"]])
    print(client.call("tools/call", {"name": "read_note"})["content"][0]["text"])
    for method, params in [("tools/call", {"name": "delete_note"}), ("resources/list", {})]:
        try:
            client.call(method, params)
        except BAPMCPError as err:
            if err.status != 403:
                raise
            print("refused as expected:", method, params.get("name", ""))
        else:
            sys.exit(f"FAIL: {method} {params} was allowed")
    client.token = "bap_mcp_not-a-token"
    try:
        client.call("ping")
    except BAPMCPError as err:
        if err.status != 401:
            raise
    else:
        sys.exit("FAIL: a made-up token was accepted")
    print("PASS")


if __name__ == "__main__":
    main()
