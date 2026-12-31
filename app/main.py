"""FastAPI application entrypoint with lifespan, correlation IDs, and security headers."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.router import api_v1_router
from app.core.config import get_settings
from app.core.logging import configure_logging, get_logger, scrub_text

settings = get_settings()
configure_logging(settings.log_level)
logger = get_logger("cyberguard.app")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    logger.info(
        "Starting SACHET backend",
        extra={"extra_fields": {"env": settings.app_env, "use_mock_ai": settings.use_mock_ai}},
    )
    yield
    logger.info("Shutting down SACHET backend")


app = FastAPI(
    title="SACHET API",
    version="0.1.0",
    docs_url="/docs" if settings.app_env != "production" else None,
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_origin_regex=r"^chrome-extension://[a-p]{32}$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Request-Id"],
)


@app.middleware("http")
async def correlation_and_headers_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    request_id = request.headers.get("X-Request-Id") or f"req_{uuid4().hex[:12]}"
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-Id"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "code": "UNAUTHORIZED" if exc.status_code in {401, 403} else "HTTP_ERROR",
            "message": scrub_text(str(exc.detail)),
            "status": exc.status_code,
            "retryable": exc.status_code >= 500 or exc.status_code == 429,
            "requestId": getattr(request.state, "request_id", None),
        },
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    safe_errors = [
        {
            "loc": err.get("loc"),
            "msg": scrub_text(str(err.get("msg", "Invalid input"))),
            "type": err.get("type"),
        }
        for err in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content={
            "code": "VALIDATION_ERROR",
            "message": "Request validation failed.",
            "errors": safe_errors,
            "status": 422,
            "retryable": False,
            "requestId": getattr(request.state, "request_id", None),
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.error(
        "Unhandled server exception",
        extra={
            "request_id": getattr(request.state, "request_id", None),
            "extra_fields": {"error_type": type(exc).__name__},
        },
    )
    return JSONResponse(
        status_code=500,
        content={
            "code": "HTTP_ERROR",
            "message": "Internal server error.",
            "status": 500,
            "retryable": True,
            "requestId": getattr(request.state, "request_id", None),
        },
    )


@app.get("/health", tags=["health"])
async def health() -> dict[str, str]:
    return {"status": "ok", "service": settings.app_name}


@app.get("/ready", tags=["health"])
async def readiness() -> dict[str, object]:
    return {
        "status": "ready",
        "env": settings.app_env,
        "useMockAi": settings.use_mock_ai,
    }


app.include_router(api_v1_router, prefix=settings.api_v1_prefix)
