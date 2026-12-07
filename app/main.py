from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import audit, auth, ops, users
from app.core.config import get_settings
from app.core.errors import AppError
from app.middleware import RequestContextMiddleware

settings = get_settings()
app = FastAPI(title="ClubRH API", version="0.1.0",
              docs_url=None if settings.environment == "production" else "/docs",
              redoc_url=None, openapi_url=None if settings.environment == "production" else "/openapi.json")
app.add_middleware(RequestContextMiddleware)
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=True,
                   allow_methods=["GET", "POST", "PUT", "PATCH"], allow_headers=["Content-Type", "X-CSRF-Token"])


@app.exception_handler(AppError)
async def app_error(_: Request, exc: AppError):
    return JSONResponse({"code": exc.code, "detail": exc.message}, status_code=exc.status)


@app.exception_handler(RequestValidationError)
async def validation_error(_: Request, exc: RequestValidationError):
    # Never echo submitted values back (they may contain passwords).
    errors = [{"field": ".".join(str(p) for p in e["loc"][1:]), "message": e["msg"]} for e in exc.errors()]
    return JSONResponse({"code": "validation_error", "detail": "Données invalides.", "errors": errors}, status_code=422)


@app.exception_handler(Exception)
async def unhandled(_: Request, exc: Exception):
    import logging
    logging.getLogger("clubrh").exception("Unhandled error", exc_info=exc)
    return JSONResponse({"code": "internal_error", "detail": "Erreur interne."}, status_code=500)


@app.get("/health")
def health():
    return {"status": "ok"}


for r in (auth.router, users.router, audit.router, ops.router):
    app.include_router(r, prefix="/api")
