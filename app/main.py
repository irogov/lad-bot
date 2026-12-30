import sys
from pathlib import Path

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import asyncio
import hmac
import json
import logging
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.responses import JSONResponse
except ImportError:  # pragma: no cover - allows pure unit tests without FastAPI installed
    FastAPI = Any  # type: ignore[misc,assignment]
    HTTPException = Exception  # type: ignore[misc,assignment]
    Request = Any  # type: ignore[misc,assignment]
    JSONResponse = Any  # type: ignore[misc,assignment]

from app.config import Settings
from app.db import Database
from app.handlers import BotApplication
from app.max_client import MaxBotClient, build_runtime_ca_bundle
from app.scheduler import BackgroundScheduler
from app.yookassa_client import YooKassaClient

DEFAULT_UPDATE_TYPES: List[str] = [
    "bot_started",
    "message_created",
    "message_edited",
    "message_callback",
    "bot_added",
    "bot_removed",
    "user_added",
    "chat_title_changed",
    "comment_created",
    "comment_edited",
]

logger = logging.getLogger("maxguard.main")


def verify_max_webhook_secret(
    expected_secret: str,
    header_secret: Optional[str],
    *,
    allow_empty: bool = False,
) -> bool:
    """
    Constant-time verification of X-Max-Bot-Api-Secret header.
    FAIL-CLOSED by default: an empty expected_secret rejects all requests unless allow_empty=True.
    """
    if not expected_secret:
        return bool(allow_empty)
    if not header_secret:
        return False
    return hmac.compare_digest(expected_secret.encode("utf-8"), header_secret.encode("utf-8"))


def extract_client_ip(
    headers: Dict[str, str],
    remote_host: str,
    trust_proxy: bool = True,
    proxy_hops: int = 1,
) -> str:
    """
    Safely extracts real client IP behind reverse proxies (e.g., Bothost.ru / nginx).
    Prevents X-Forwarded-For left-side spoofing:
      1. Prefers X-Real-IP (overwritten by trusted ingress proxy).
      2. For X-Forwarded-For, picks the N-th IP from the RIGHT (appended by trusted proxies).
    """
    if trust_proxy:
        lower = {k.lower(): v for k, v in headers.items()}
        real_ip = lower.get("x-real-ip", "").strip()
        if real_ip and "," not in real_ip:
            return real_ip
        xff = lower.get("x-forwarded-for", "").strip()
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            if parts:
                hops = max(1, proxy_hops)
                idx = max(0, len(parts) - hops)
                return parts[idx]
    return (remote_host or "").strip()


def parse_limited_json_bytes(raw: bytes, max_bytes: int = 262_144) -> Tuple[int, Any]:
    """Validates payload size and parses JSON. Returns (http_status, data_or_error)."""
    if len(raw) > max_bytes:
        return 413, {"ok": False, "error": "payload_too_large"}
    try:
        return 200, json.loads(raw.decode("utf-8"))
    except Exception:
        return 400, {"ok": False, "error": "invalid_json"}


async def _polling_loop(bot_app: BotApplication, stop_event: asyncio.Event) -> None:
    """Fallback long-polling loop for local development (BOT_MODE=polling)."""
    marker: Optional[int] = None
    logger.info("Starting MAX long-polling loop...")
    while not stop_event.is_set():
        try:
            resp = await bot_app.max.get_updates(marker=marker, timeout=25, limit=100)
            updates = resp.get("updates") or []
            if resp.get("marker") is not None:
                marker = int(resp["marker"])
            for upd in updates:
                await bot_app.handle_update(upd)
        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.warning("Polling error (retrying in 3s): %s", exc)
            await asyncio.sleep(3.0)


def create_app(settings: Optional[Settings] = None):
    from fastapi import FastAPI as _FastAPI, HTTPException as _HTTPException, Request as _Request
    from fastapi.responses import JSONResponse as _JSONResponse

    cfg = settings or Settings.from_env()
    logging.basicConfig(
        level=getattr(logging, cfg.log_level, logging.INFO),
        format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
    )

    errors = cfg.validate_for_runtime()
    if errors:
        logger.warning("Configuration warnings: %s", "; ".join(errors))

    db = Database(cfg.db_path)
    recovered = db.recover_stuck_publishing_posts()
    if recovered:
        logger.info("Recovered %d interrupted scheduled posts on startup.", recovered)

    effective_ca = (
        build_runtime_ca_bundle(
            data_dir=cfg.data_dir,
            extra_ca_path=cfg.ca_bundle_path,
            auto_fetch_ru_ca=cfg.auto_fetch_ru_ca,
        )
        if cfg.max_ssl_verify
        else None
    )
    max_client = MaxBotClient(
        token=cfg.max_bot_token,
        base_url=cfg.max_api_base_url,
        ca_bundle_path=effective_ca,
        ssl_verify=cfg.max_ssl_verify,
    )
    yk_client = (
        YooKassaClient(
            shop_id=cfg.yookassa_shop_id,
            secret_key=cfg.yookassa_secret_key,
            send_receipt=cfg.yookassa_send_receipt,
            vat_code=cfg.yookassa_vat_code,
            tax_system_code=cfg.yookassa_tax_system_code,
        )
        if cfg.yookassa_enabled
        else None
    )
    bot_app = BotApplication(cfg, db, max_client, yk_client)
    scheduler = BackgroundScheduler(bot_app, interval_sec=10.0)
    polling_stop = asyncio.Event()
    polling_task: Optional[asyncio.Task] = None
    bg_tasks: Set[asyncio.Task] = set()
    update_sem = asyncio.Semaphore(50)

    def _spawn_update(upd: Dict[str, Any]) -> None:
        async def _runner() -> None:
            async with update_sem:
                await bot_app.handle_update(upd)

        task = asyncio.create_task(_runner(), name="max-webhook-update")
        bg_tasks.add(task)
        task.add_done_callback(bg_tasks.discard)

    @asynccontextmanager
    async def lifespan(app: _FastAPI):
        nonlocal polling_task
        await max_client.start_workers()
        if cfg.max_bot_token:
            await bot_app.initialize_bot_identity()
            if cfg.bot_mode == "webhook" and cfg.max_webhook_url:
                if not cfg.max_webhook_secret:
                    logger.error("MAX_WEBHOOK_SECRET is empty! Refusing to register insecure webhook.")
                else:
                    try:
                        await max_client.subscribe_webhook(
                            url=cfg.max_webhook_url,
                            update_types=DEFAULT_UPDATE_TYPES,
                            secret=cfg.max_webhook_secret,
                        )
                        logger.info("Registered MAX webhook: %s", cfg.max_webhook_url)
                    except Exception as exc:
                        logger.error("Failed to auto-register MAX webhook: %s", exc)
            elif cfg.bot_mode == "polling":
                polling_task = asyncio.create_task(_polling_loop(bot_app, polling_stop), name="max-polling")
        await scheduler.start()
        try:
            yield
        finally:
            polling_stop.set()
            if polling_task:
                polling_task.cancel()
                try:
                    await polling_task
                except asyncio.CancelledError:
                    pass
            if bg_tasks:
                logger.info("Draining %d in-flight webhook updates before shutdown...", len(bg_tasks))
                await asyncio.wait(list(bg_tasks), timeout=8.0)
            await scheduler.stop()
            await max_client.close()
            if yk_client:
                await yk_client.close()
            db.close()

    app = _FastAPI(title="MAXGuard Bot Server", version="3.0.1", lifespan=lifespan)
    app.state.bot_app = bot_app
    app.state.settings = cfg

    async def _read_json_safe(request: _Request) -> Any:
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > cfg.max_webhook_body_bytes:
            raise _HTTPException(status_code=413, detail="Payload too large")
        chunks: List[bytes] = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > cfg.max_webhook_body_bytes:
                raise _HTTPException(status_code=413, detail="Payload too large")
            chunks.append(chunk)
        status, parsed = parse_limited_json_bytes(b"".join(chunks), cfg.max_webhook_body_bytes)
        if status != 200:
            raise _HTTPException(status_code=status, detail=parsed.get("error", "Invalid JSON"))
        return parsed

    @app.get("/health")
    async def health() -> Dict[str, Any]:
        ok = db.health_check()
        return {
            "status": "ok" if ok else "degraded",
            "mode": cfg.bot_mode,
            "db_ok": ok,
            "webhook_secret_configured": bool(cfg.max_webhook_secret),
            "yookassa_enabled": cfg.yookassa_enabled,
            "pending_deletes": max_client.pending_deletes_count(),
            "bot_username": bot_app.bot_username,
        }

    @app.post("/webhook/max")
    async def max_webhook(request: _Request):
        if not cfg.max_webhook_secret:
            logger.error("Rejected /webhook/max because MAX_WEBHOOK_SECRET is not configured")
            raise _HTTPException(status_code=503, detail="MAX_WEBHOOK_SECRET is not configured")
        header_secret = request.headers.get("X-Max-Bot-Api-Secret")
        if not verify_max_webhook_secret(cfg.max_webhook_secret, header_secret):
            logger.warning("Rejected /webhook/max with invalid X-Max-Bot-Api-Secret header")
            raise _HTTPException(status_code=403, detail="Invalid MAX webhook secret")
        payload = await _read_json_safe(request)

        if isinstance(payload, dict) and isinstance(payload.get("updates"), list):
            types = [str(u.get("update_type")) for u in payload["updates"] if isinstance(u, dict)]
            logger.info("Received MAX webhook batch (%d updates): %s", len(types), types[:10])
            for upd in payload["updates"]:
                if isinstance(upd, dict):
                    _spawn_update(upd)
        elif isinstance(payload, dict):
            logger.info("Received MAX webhook update_type=%s", payload.get("update_type"))
            _spawn_update(payload)
        return {"ok": True}

    @app.post("/webhook/yookassa")
    async def yookassa_webhook(request: _Request):
        payload = await _read_json_safe(request)
        if not isinstance(payload, dict):
            raise _HTTPException(status_code=400, detail="Expected JSON object")
        remote_host = request.client.host if request.client else ""
        client_ip = extract_client_ip(
            dict(request.headers),
            remote_host,
            trust_proxy=cfg.trust_proxy_headers,
            proxy_hops=cfg.trusted_proxy_hops,
        )
        status_code, body = await bot_app.handle_yookassa_webhook(payload, client_ip=client_ip)
        return _JSONResponse(status_code=status_code, content=body)

    return app


def main() -> None:
    import uvicorn

    cfg = Settings.from_env()
    app = create_app(cfg)
    uvicorn.run(
        app,
        host=cfg.host,
        port=cfg.port,
        proxy_headers=cfg.trust_proxy_headers,
        forwarded_allow_ips="*",
    )


if __name__ == "__main__":
    main()
