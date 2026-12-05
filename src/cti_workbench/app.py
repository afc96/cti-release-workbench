"""Private analyst session and approval-bound download."""

from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from secrets import token_urlsafe
from time import monotonic

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from .engine import (CONDITIONS, MAX_BYTES, POLICY, RULE, Candidate, Rejected, Settings, Source,
                     check_release, digest, generate, parse, scope_label)
from .evidence import Catalogue, decision

DIST = Path(__file__).resolve().parents[2] / "web" / "dist"
COOKIE = "cti_session"
IDLE_SECONDS = 1800
PURPOSES = {"blocking", "correlation"}


@dataclass
class Session:
    source: Source | None = None
    purpose: str = "blocking"
    recipient: str = ""
    scope: str = ""
    condition: str = "C1"
    candidate: Candidate | None = None
    approval: str | None = None
    review: str | None = None
    touched: float = field(default_factory=monotonic)
    audit: deque = field(default_factory=lambda: deque(maxlen=24))

    def invalidate(self):
        self.candidate = self.approval = self.review = None

    def record(self, code):
        self.audit.append({"event": token_urlsafe(8), "code": code})


async def body(request, limit):
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > limit:
            raise Rejected("TOO_LARGE", "The request exceeds the local size limit.")
        data.extend(chunk)
    return bytes(data)


def create_app(port: int, scope_key: bytes, evidence: Catalogue | None = None):
    origin = f"http://127.0.0.1:{port}"
    sessions: dict[str, Session] = {}
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def current_session(request):
        session = sessions.get(request.cookies.get(COOKIE, ""))
        if session is None or monotonic() - session.touched >= IDLE_SECONDS:
            raise Rejected("SESSION_REQUIRED", "Reload the workbench to start a local session.")
        session.touched = monotonic()
        return session

    @app.middleware("http")
    async def local_only(request, call_next):
        if request.headers.get("host") != f"127.0.0.1:{port}":
            return JSONResponse({"code": "LOCAL_HOST_REQUIRED", "message": "Use the local workbench address."}, 403)
        if request.method == "POST" and request.headers.get("origin") != origin:
            return JSONResponse({"code": "ORIGIN_REQUIRED", "message": "Use the workbench page for this action."}, 403)
        response = await call_next(request)
        response.headers.update({
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        })
        return response

    @app.exception_handler(Rejected)
    async def rejected(_request, exc):
        statuses = {"SESSION_REQUIRED": 403, "TOO_LARGE": 413, "APPROVAL_REQUIRED": 409, "STALE_REVIEW": 409}
        return JSONResponse({"code": exc.code, "message": str(exc)}, statuses.get(exc.code, 422))

    @app.get("/")
    async def index(request: Request):
        if request.headers.get("sec-fetch-site") == "cross-site":
            return Response(status_code=403)
        now = monotonic()
        for key in list(sessions):
            if now - sessions[key].touched >= IDLE_SECONDS or key == request.cookies.get(COOKIE):
                del sessions[key]
        if len(sessions) >= 8:
            oldest = min(sessions, key=lambda key: sessions[key].touched)
            del sessions[oldest]
        key = token_urlsafe(32)
        sessions[key] = Session()
        response = FileResponse(DIST / "index.html")
        response.set_cookie(COOKIE, key, httponly=True, samesite="strict", max_age=IDLE_SECONDS)
        return response

    def load_source(session, raw):
        session.source = Source.load(raw)
        return {"digest": digest(raw), "count": len(session.source.bundle["objects"]),
                "types": session.source.summary(), "inventory": session.source.inventory()}

    @app.post("/api/import")
    async def import_source(request: Request):
        session = current_session(request)
        session.source = None
        session.invalidate()
        raw = await body(request, MAX_BYTES)
        if current_session(request) is not session:
            raise Rejected("SESSION_REQUIRED", "Reload the workbench to start a local session.")
        # Clear any review created in another tab while the file was streaming.
        session.source = None
        session.invalidate()
        return load_source(session, raw)

    @app.post("/api/sample")
    async def sample(request: Request):
        session = current_session(request)
        session.source = None
        session.invalidate()
        path = DIST.parents[1] / "fixtures" / "inputs" / "d01.json"
        return load_source(session, path.read_bytes())

    @app.post("/api/purpose")
    async def purpose(request: Request):
        values = parse(await body(request, 1024))
        session = current_session(request)
        if not isinstance(values, dict) or values.get("purpose") not in tuple(PURPOSES):
            raise Rejected("UNKNOWN_PURPOSE", "Choose a listed purpose.")
        recipient = values.get("recipient")
        if not isinstance(recipient, str) or len(recipient.strip()) > 100:
            raise Rejected("INVALID_RECIPIENT", "Use at most 100 characters for the recipient.")
        scope = values.get("scope", "D01")
        condition = values.get("condition", "C1")
        if not isinstance(scope, str) or len(scope.strip()) > 100 or condition not in CONDITIONS:
            raise Rejected("INVALID_RELEASE_SETTINGS", "Use a short release scope and a supported condition.")
        recipient, scope = scope_label(recipient), scope_label(scope)
        context = (values["purpose"], recipient, scope, condition)
        if (session.purpose, session.recipient, session.scope, session.condition) != context:
            session.invalidate()
            reason = "PURPOSE_CHANGED" if context[0] != session.purpose else (
                "CONDITION_CHANGED" if condition != session.condition else "SCOPE_CHANGED"
            )
            session.record(reason)
        session.purpose, session.recipient, session.scope, session.condition = context
        return {"purpose": session.purpose}

    @app.post("/api/preview")
    async def preview(request: Request):
        session = current_session(request)
        session.invalidate()
        if session.source is None:
            raise Rejected("SOURCE_REQUIRED", "Import a source bundle first.")
        try:
            settings = Settings(session.condition, session.recipient, session.scope, scope_key)
            candidate = generate(session.source, settings)
        except Rejected as exc:
            session.record(exc.code)
            raise
        decision = None
        try:
            check_release(candidate, session.purpose)
        except Rejected as exc:
            session.record(exc.code)
            decision = {"code": exc.code, "message": str(exc)}
        session.candidate = candidate
        session.review = token_urlsafe(24)
        return {
            "id": session.review, "digest": digest(candidate.raw), "policy": POLICY, "rule": RULE,
            "condition": candidate.condition, "purpose": session.purpose, "decision": decision,
            "repeatedTokens": candidate.repeated_tokens, "collisions": candidate.generalisation_collisions,
            "changes": [{"record": row.record, "path": row.path, "candidate": row.candidate} for row in candidate.changes],
        }

    async def reviewed(request):
        data = parse(await body(request, 256))
        session = current_session(request)
        if not session.candidate or not isinstance(data, dict) or data.get("id") != session.review:
            session.record("STALE_REVIEW")
            raise Rejected("STALE_REVIEW", "Generate and review a current candidate.")
        return session

    @app.post("/api/reveal")
    async def reveal(request: Request):
        session = await reviewed(request)
        return {"originals": [row.original for row in session.candidate.changes]}

    @app.post("/api/approve")
    async def approve(request: Request):
        session = await reviewed(request)
        check_release(session.candidate, session.purpose)
        session.approval = digest(session.candidate.raw)
        session.record("APPROVED")
        return {"digest": session.approval}

    @app.post("/api/export")
    async def export(request: Request):
        session = await reviewed(request)
        candidate = session.candidate
        check_release(candidate, session.purpose)
        if session.approval != digest(candidate.raw):
            session.record("APPROVAL_REQUIRED")
            raise Rejected("APPROVAL_REQUIRED", "Approve this candidate before exporting.")
        session.record("EXPORTED")
        return Response(candidate.raw, media_type="application/json",
                        headers={"Content-Disposition": 'attachment; filename="approved-bundle.json"'})

    @app.get("/api/audit")
    async def audit(request: Request):
        return list(current_session(request).audit)

    @app.get("/api/evidence")
    async def benchmark_evidence(request: Request):
        session = current_session(request)
        field = request.query_params.get("field")
        if field not in ("host", "ip", "email"):
            raise Rejected("EVIDENCE_FIELD", "Choose a supported evidence field.")
        return decision(evidence, field, session.purpose)

    @app.post("/api/reset")
    async def reset(request: Request):
        current_session(request)
        sessions[request.cookies[COOKIE]] = Session()
        return Response(status_code=204)

    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")
    return app
