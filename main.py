"""SCAN inference server.

All ML inference happens here, never on the phone. The Android app sends its
Supabase JWT; unauthenticated and blocked users are rejected here as well as in
the database.
"""
from __future__ import annotations

import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from .config import settings
from .errors import APIError, error_body, install_error_handlers
from .registry import registry
from .routers import detectors, meta, profile

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("scam")


def _rate_key(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    if auth:
        return auth[-32:]
    return get_remote_address(request)


limiter = Limiter(key_func=_rate_key, default_limits=[settings.rate_limit])


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("loading model registry from %s", settings.models_dir)
    registry.discover()
    registry.load_enabled()
    log.info("server ready with models: %s", sorted(registry.predictors))
    yield
    registry.predictors.clear()


app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url=None,
)

app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.exception_handler(RateLimitExceeded)
async def _rate_limit(_: Request, exc: RateLimitExceeded):
    from fastapi.responses import JSONResponse

    return JSONResponse(
        status_code=429,
        content=error_body("RATE_LIMITED", "Too many requests. Please wait a moment."),
    )


@app.middleware("http")
async def request_logger(request: Request, call_next):
    started = time.perf_counter()
    try:
        response = await call_next(request)
    except APIError:
        raise
    took = (time.perf_counter() - started) * 1000
    log.info("%s %s -> %s (%.0f ms)", request.method, request.url.path, response.status_code, took)
    response.headers["X-Process-Time-Ms"] = f"{took:.0f}"
    return response


install_error_handlers(app)
app.include_router(meta.router)
app.include_router(profile.router)
app.include_router(detectors.router)


@app.get("/")
async def root():
    return {"name": settings.app_name, "docs": "/docs", "health": "/api/v1/health"}
