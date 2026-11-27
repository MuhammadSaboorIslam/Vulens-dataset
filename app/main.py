from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import audit, config, services
from .config import BASE_DIR
from .db import init_db, read_conn
from .routers import admin, analyses, auth, dashboard, samples

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

FRONTEND = BASE_DIR / "frontend"


@asynccontextmanager
async def lifespan(_):
    init_db()
    if config.RETENTION_DAYS > 0:
        from .db import get_conn
        with get_conn() as conn:
            n = services.purge_raw_pages(conn, config.RETENTION_DAYS)
            if n:
                audit.record(conn, action="sample.purge", actor="system", role="system", details={"older_than_days": config.RETENTION_DAYS, "purged": n})
    status = services.load_model()
    logging.getLogger("vulens").info("startup complete, model status=%s", status)
    yield


app = FastAPI(title="Vulens", version="1.1.0", lifespan=lifespan, redoc_url=None, docs_url="/api/docs" if config.API_DOCS else None, openapi_url="/api/openapi.json" if config.API_DOCS else None)


@app.exception_handler(RequestValidationError)
async def invalid_input(request: Request, exc: RequestValidationError):
    fields = sorted({".".join(str(p) for p in e.get("loc", []) if p != "body") for e in exc.errors()})
    return JSONResponse({"detail": "The request contains invalid input.", "fields": fields}, status_code=422)


@app.exception_handler(Exception)
async def crash(request: Request, exc: Exception):
    ref = uuid.uuid4().hex[:12]
    logging.getLogger("vulens").exception("Unhandled error ref=%s", ref)
    audit.record_separately(action="system.error", outcome="failure", target=f"{request.method} {request.url.path}", ip=request.client.host if request.client else None, details={"ref": ref, "type": type(exc).__name__})
    return JSONResponse({"detail": "Something went wrong. The error has been logged.", "ref": ref}, status_code=500)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if config.COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if not request.url.path.startswith("/api/docs"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


app.include_router(auth.router)
app.include_router(samples.router)
app.include_router(analyses.router)
app.include_router(admin.router)
app.include_router(dashboard.router)


@app.get("/api/health")
def health():
    with read_conn() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok", "model": services.model_info().get("status")}


app.mount("/static", StaticFiles(directory=FRONTEND), name="static")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(FRONTEND / "index.html")
