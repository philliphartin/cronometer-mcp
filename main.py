"""Single-account Laravel Cloud entrypoint. Local stdio and OAuth stay unchanged."""

import os
import secrets
import sys
from urllib.parse import urlsplit

import uvicorn
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import PlainTextResponse

from cronometer_mcp.server import mcp


def create_app():
    # Nothing in the MCP transport should need to survive a Cloud cold start.
    public = urlsplit(os.getenv("APP_URL", ""))
    mcp.settings.stateless_http = True
    mcp.settings.session_idle_timeout = None
    mcp.settings.json_response = True
    mcp.settings.transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[public.netloc, f"{public.hostname}:443"] if public.hostname else [],
        allowed_origins=[f"https://{public.netloc}"] if public.hostname else [],
    )
    server = mcp.streamable_http_app()
    token = os.getenv("MCP_BEARER_TOKEN", "")
    configured = len(token) >= 32 and token.isascii() and not any(c.isspace() for c in token)
    expected = ("Bearer " + token).encode() if configured else None

    async def app(scope, receive, send):
        if scope["type"] == "lifespan":
            return await server(scope, receive, send)
        if scope["type"] == "websocket":
            return await send({"type": "websocket.close", "code": 1008})

        path = scope["path"]
        headers = {"Cache-Control": "no-store"}
        if path in ("/", "/health") and scope["method"] in ("GET", "HEAD"):
            response = PlainTextResponse("ok", headers=headers)
        elif path != "/mcp":
            response = PlainTextResponse("Not found", 404, headers=headers)
        else:
            values = [v for k, v in scope["headers"] if k.lower() == b"authorization"]
            if not expected or len(values) != 1 or not secrets.compare_digest(values[0], expected):
                headers["WWW-Authenticate"] = "Bearer"
                response = PlainTextResponse("Unauthorized", 401, headers=headers)
            elif not (public.hostname and os.getenv("CRONOMETER_USERNAME")
                      and os.getenv("CRONOMETER_PASSWORD")):
                response = PlainTextResponse("Service not configured", 503, headers=headers)
            else:
                return await server(scope, receive, send)
        await response(scope, receive, send)

    return app


def check():
    """Exercise authentication and tool discovery without contacting Cronometer."""
    from unittest.mock import patch
    from starlette.testclient import TestClient

    token = secrets.token_hex(32)
    url = "https://test.example"
    env = {"APP_URL": url, "MCP_BEARER_TOKEN": token,
           "CRONOMETER_USERNAME": "test", "CRONOMETER_PASSWORD": "unused"}
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    with patch.dict(os.environ, env, clear=True):
        with TestClient(create_app(), base_url=url) as client:
            assert client.get("/health").status_code == 200
            assert client.get("/mcp").status_code == 401
            assert client.post("/mcp").status_code == 401
            bad = {"Authorization": "Bearer invalid"}
            assert client.post("/mcp", headers=bad).status_code == 401
            rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            response = client.post("/mcp", headers=headers, json=rpc)
            response.raise_for_status()
            names = {tool["name"] for tool in response.json()["result"]["tools"]}
            assert {"get_daily_nutrition", "add_food_entry", "list_nutrients"} <= names
            print(f"Cloud access checks passed, {len(names)} tools available")


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        check()
    else:
        uvicorn.run(create_app(), host="::", port=int(os.environ.get("PORT", "3000")),
                    access_log=False, ws="none")
