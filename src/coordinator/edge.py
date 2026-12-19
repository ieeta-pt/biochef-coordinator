"""What every request passes before a route: a limit on its size, and the browser's CORS."""

from fastapi import HTTPException
from starlette.middleware.cors import CORSMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

RESEARCHER = "/api/v1/"
MAX_JSON_BYTES = 8 * 1024 * 1024


class BodyLimit:
    """Refuses a larger body as it arrives, before anything parses it. Not for partials: the
    route that takes them has a limit of its own."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"].endswith("/partial"):
            return await self.app(scope, receive, send)
        seen = 0

        async def limited() -> Message:
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > MAX_JSON_BYTES:
                raise HTTPException(413, f"A body has at most {MAX_JSON_BYTES} bytes.")
            return message

        await self.app(scope, limited, send)


class EditorCors:
    """Lets the editor's pages call the researcher API. Agents are no browsers, so their API
    answers no preflight. The origins are settings, which exist only once the app started."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope["path"].startswith(RESEARCHER):
            return await self.app(scope, receive, send)
        cors = CORSMiddleware(
            self.app,
            allow_origins=scope["app"].state.settings.cors_origins,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type"],
            max_age=600,
        )
        await cors(scope, receive, send)
