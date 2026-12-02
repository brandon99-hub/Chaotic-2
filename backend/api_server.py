"""
Authority API. Only the Frappe app calls it, with the X-Chaotic-Key header.

    python backend/api_server.py            # listens on 127.0.0.1:8088
"""

import hmac
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

_BACKEND = Path(__file__).resolve().parent
for _path in (_BACKEND, _BACKEND.parent):
    if str(_path) not in sys.path:
        sys.path.append(str(_path))

from fastapi import FastAPI, Request                    # noqa: E402
from fastapi.responses import JSONResponse              # noqa: E402
from prometheus_fastapi_instrumentator import Instrumentator  # noqa: E402
from pydantic import BaseModel, Field                   # noqa: E402

import db_store                                         # noqa: E402
import zksnark_utils                                    # noqa: E402
from auth_service import AuthError, AuthService         # noqa: E402
from database import Base, engine                       # noqa: E402  (loads .env)
from settings import load_settings                      # noqa: E402


class ChallengeRequest(BaseModel):
    user: str = Field(max_length=254)
    purpose: str


class AnswerRequest(BaseModel):
    challenge_id: str = Field(max_length=64)
    proof: Dict[str, Any]
    public_signals: List[str] = Field(max_length=4)
    quote: Dict[str, Any]
    label: str = Field(default="", max_length=200)


class RevokeRequest(BaseModel):
    user: str = Field(max_length=254)
    device_id: str = Field(max_length=64)


def create_app(proof_verifier=None) -> FastAPI:
    settings = load_settings()
    Base.metadata.create_all(bind=engine)
    service = AuthService(settings, proof_verifier or zksnark_utils.verify_proof)

    app = FastAPI(title="Chaotic authority", docs_url=None, redoc_url=None, openapi_url=None)
    Instrumentator().instrument(app).expose(app)

    @app.middleware("http")
    async def require_api_key(request: Request, call_next):
        supplied = request.headers.get("x-chaotic-key", "")
        if not hmac.compare_digest(supplied.encode("utf-8"), settings.api_key.encode("utf-8")):
            return JSONResponse({"success": False, "error": "unauthorised"}, status_code=401)
        return await call_next(request)

    @app.exception_handler(AuthError)
    async def auth_error(_, error: AuthError):
        return JSONResponse({"success": False, "error": error.error}, status_code=error.status)

    @app.exception_handler(zksnark_utils.ZkSnarkDependencyError)
    async def missing_proof_system(_, error):
        print(f"[proof system] {error}")
        return JSONResponse({"success": False, "error": "unavailable"}, status_code=503)

    # Plain functions: FastAPI runs them in a thread pool, so proof
    # verification does not block other requests.
    @app.get("/api/health")
    def health():
        return {
            "status": "healthy",
            "verification_key_present": zksnark_utils.VERIFICATION_KEY_PATH.exists(),
            **db_store.counts(),
        }

    @app.post("/api/challenge")
    def challenge(body: ChallengeRequest):
        return {"success": True, **service.new_challenge(body.user, body.purpose)}

    @app.post("/api/login")
    def login(body: AnswerRequest):
        return service.login(body.challenge_id, body.proof, body.public_signals, body.quote)

    @app.post("/api/enroll")
    def enroll(body: AnswerRequest):
        return service.enroll(body.challenge_id, body.proof, body.public_signals,
                              body.quote, body.label)

    @app.post("/api/reset")
    def reset(body: AnswerRequest):
        return service.reset(body.challenge_id, body.proof, body.public_signals,
                             body.quote, body.label)

    @app.get("/api/devices")
    def devices(user: str):
        return {"success": True, "devices": service.devices(user)}

    @app.post("/api/devices/revoke")
    def revoke(body: RevokeRequest):
        return service.revoke(body.user, body.device_id)

    @app.get("/api/benchmarks")
    def benchmarks():
        return {"success": True, "stats": db_store.statistics()}

    @app.get("/api/audit/verify")
    def verify_ledger():
        return {"success": True, "integrity_valid": service.ledger.verify_ledger_integrity()}

    return app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(create_app(), host=os.environ.get("CHAOTIC_BIND", "127.0.0.1"),
                port=int(os.environ.get("CHAOTIC_PORT", "8088")))
