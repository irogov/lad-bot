from __future__ import annotations

import asyncio
import logging
import re
import ssl
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Sequence

logger = logging.getLogger("maxguard.max_client")

MAX_TEXT_LENGTH = 4000
MAX_DELETE_MIN_INTERVAL = 0.56


_DANGLING_ENTITY_RE = re.compile(r"&(?:[a-zA-Z]{1,10}|#\d{1,7}|#x[0-9a-fA-F]{1,6})?$")


def _trim_dangling_html(s: str) -> str:
    """Trims any partially cut HTML tag ('<b') or HTML entity ('&am') at the tail."""
    last_lt = s.rfind("<")
    last_gt = s.rfind(">")
    if last_lt > last_gt:
        s = s[:last_lt]
    m = _DANGLING_ENTITY_RE.search(s)
    if m:
        s = s[: m.start()]
    return s


def truncate_html_safe(text: str, limit: int = MAX_TEXT_LENGTH) -> str:
    if not text or len(text) <= limit:
        return text or ""
    cut = _trim_dangling_html(text[: limit - 1])

    def _compute_closing(s: str) -> str:
        open_tags: List[str] = []
        for match in re.finditer(r"<(/?)(b|i|u|s|code|a)(?:\s[^>]*)?>", s, re.IGNORECASE):
            is_close = bool(match.group(1))
            tag = match.group(2).lower()
            if not is_close:
                open_tags.append(tag)
            else:
                for idx in range(len(open_tags) - 1, -1, -1):
                    if open_tags[idx] == tag:
                        open_tags.pop(idx)
                        break
        return "".join(f"</{t}>" for t in reversed(open_tags))

    closing = _compute_closing(cut)
    max_body = max(0, limit - len(closing) - 1)
    if len(cut) > max_body:
        cut = _trim_dangling_html(cut[:max_body])
        closing = _compute_closing(cut)
    return f"{cut}…{closing}"


def build_inline_keyboard(rows: Sequence[Sequence[Dict[str, Any]]]) -> Dict[str, Any]:
    clean_rows = [list(r) for r in rows if r]
    return {
        "type": "inline_keyboard",
        "payload": {"buttons": clean_rows},
    }


def cb_button(text: str, payload: str, intent: str = "default") -> Dict[str, Any]:
    btn: Dict[str, Any] = {"type": "callback", "text": text[:64], "payload": payload[:128]}
    if intent in {"positive", "negative"}:
        btn["intent"] = intent
    return btn


def link_button(text: str, url: str) -> Dict[str, Any]:
    return {"type": "link", "text": text[:64], "url": url}


class MaxApiError(RuntimeError):
    def __init__(self, status_code: int, message: str, body: str = "") -> None:
        super().__init__(f"MAX API error {status_code}: {message}")
        self.status_code = status_code
        self.body = body


@dataclass
class DeleteTask:
    chat_id: int
    message_id: str
    comment_id: Optional[str] = None


class MaxClientProtocol(Protocol):
    async def get_me(self) -> Dict[str, Any]: ...
    async def subscribe_webhook(self, url: str, update_types: List[str], secret: str = "") -> Dict[str, Any]: ...
    async def get_subscriptions(self) -> List[Dict[str, Any]]: ...
    async def delete_subscription(self, url: str) -> Dict[str, Any]: ...
    async def get_updates(self, marker: Optional[int] = None, timeout: int = 30, limit: int = 100) -> Dict[str, Any]: ...
    async def send_message(
        self,
        text: str,
        *,
        chat_id: Optional[int] = None,
        user_id: Optional[int] = None,
        buttons: Optional[List[List[Dict[str, Any]]]] = None,
        disable_link_preview: bool = True,
        notify: bool = True,
    ) -> Dict[str, Any]: ...
    async def edit_message(
        self,
        message_id: str,
        text: str,
        *,
        buttons: Optional[List[List[Dict[str, Any]]]] = None,
        notify: bool = False,
    ) -> Dict[str, Any]: ...
    async def delete_message(self, message_id: str) -> bool: ...
    async def enqueue_delete(self, chat_id: int, message_id: str, comment_id: Optional[str] = None) -> None: ...
    async def answer_callback(
        self,
        callback_id: str,
        *,
        notification: Optional[str] = None,
        text: Optional[str] = None,
        buttons: Optional[List[List[Dict[str, Any]]]] = None,
        disable_link_preview: bool = True,
    ) -> Dict[str, Any]: ...
    async def get_chats(self, count: int = 100) -> List[Dict[str, Any]]: ...
    async def get_chat(self, chat_id: int) -> Dict[str, Any]: ...
    async def get_chat_admins(self, chat_id: int) -> Optional[List[Dict[str, Any]]]: ...
    async def is_chat_member(self, chat_id: int, user_id: int) -> bool: ...
    async def remove_chat_member(self, chat_id: int, user_id: int, block: bool = False) -> bool: ...
    async def send_comment(
        self,
        message_id: str,
        text: str,
        *,
        buttons: Optional[List[List[Dict[str, Any]]]] = None,
        disable_link_preview: bool = True,
    ) -> Dict[str, Any]: ...
    async def delete_comment(self, message_id: str, comment_id: str) -> bool: ...
    async def start_workers(self) -> None: ...
    async def close(self) -> None: ...
    def pending_deletes_count(self) -> int: ...


class RateLimitedDeletionQueue:
    """
    Fair per-chat throttled deletion scheduler.
    Enforces MAX's 2 deletes/sec per-chat limit WITHOUT head-of-line blocking:
    a spam raid in Chat A never delays deletions in Chat B.
    """

    def __init__(
        self,
        delete_msg_fn,
        delete_comment_fn,
        min_interval: float = MAX_DELETE_MIN_INTERVAL,
        max_total_tasks: int = 5000,
    ) -> None:
        self._delete_msg_fn = delete_msg_fn
        self._delete_comment_fn = delete_comment_fn
        self._min_interval = min_interval
        self._max_total_tasks = max_total_tasks
        self._per_chat: Dict[int, deque] = defaultdict(deque)
        self._last_delete_by_chat: Dict[int, float] = defaultdict(float)
        self._total_pending = 0
        self._wakeup = asyncio.Event()
        self._worker_task: Optional[asyncio.Task] = None
        self._running = False

    def pending_count(self) -> int:
        return self._total_pending

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._worker_task = asyncio.create_task(self._run(), name="max-deletion-worker")

    async def stop(self) -> None:
        self._running = False
        self._wakeup.set()
        if self._worker_task:
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
            self._worker_task = None

    async def enqueue(self, task: DeleteTask) -> None:
        if self._total_pending >= self._max_total_tasks:
            logger.warning("Deletion queue full, dropping task for chat=%s mid=%s", task.chat_id, task.message_id)
            return
        self._per_chat[task.chat_id].append(task)
        self._total_pending += 1
        self._wakeup.set()

    def _pop_next_ready(self) -> tuple[Optional[DeleteTask], float]:
        now = time.monotonic()
        earliest_wait: Optional[float] = None
        for chat_id in list(self._per_chat.keys()):
            q = self._per_chat[chat_id]
            if not q:
                del self._per_chat[chat_id]
                continue
            elapsed = now - self._last_delete_by_chat[chat_id]
            if elapsed >= self._min_interval:
                task = q.popleft()
                self._total_pending -= 1
                if not q:
                    del self._per_chat[chat_id]
                return task, 0.0
            wait = self._min_interval - elapsed
            if earliest_wait is None or wait < earliest_wait:
                earliest_wait = wait
        return None, (earliest_wait if earliest_wait is not None else -1.0)

    async def _execute_task(self, task: DeleteTask) -> None:
        try:
            if task.comment_id:
                await self._delete_comment_fn(task.message_id, task.comment_id)
            else:
                await self._delete_msg_fn(task.message_id)
        except Exception as exc:
            logger.warning("Queued delete failed (chat=%s, mid=%s, cid=%s): %s", task.chat_id, task.message_id, task.comment_id, exc)
        finally:
            now_done = time.monotonic()
            self._last_delete_by_chat[task.chat_id] = now_done
            if len(self._last_delete_by_chat) > 2000:
                stale_cutoff = now_done - 600.0
                for cid in [k for k, v in self._last_delete_by_chat.items() if v < stale_cutoff and k not in self._per_chat]:
                    del self._last_delete_by_chat[cid]

    async def drain_now(self) -> None:
        while self._total_pending > 0:
            task, wait = self._pop_next_ready()
            if task is not None:
                await self._execute_task(task)
            elif wait > 0:
                await asyncio.sleep(wait)

    async def _run(self) -> None:
        while self._running:
            task, wait = self._pop_next_ready()
            if task is not None:
                await self._execute_task(task)
                continue
            self._wakeup.clear()
            if wait > 0:
                try:
                    await asyncio.wait_for(self._wakeup.wait(), timeout=wait)
                except asyncio.TimeoutError:
                    pass
            else:
                await self._wakeup.wait()



RU_CA_URLS = (
    ("russian_trusted_root_ca.crt", "https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt"),
    ("russian_trusted_sub_ca.crt", "https://gu-st.ru/content/lending/russian_trusted_sub_ca_pem.crt"),
)


def _read_valid_pem(path: Path) -> str:
    try:
        data = path.read_text(encoding="utf-8", errors="ignore")
        if "BEGIN CERTIFICATE" in data and "END CERTIFICATE" in data:
            return data.strip()
    except Exception:
        pass
    return ""


def _fetch_ru_ca_certs(certs_dir: Path, timeout: float = 10.0) -> None:
    """Downloads official Russian Trusted Root & Sub CA (Минцифры) PEM certs if missing."""
    import urllib.request

    certs_dir.mkdir(parents=True, exist_ok=True)
    for filename, url in RU_CA_URLS:
        dst = certs_dir / filename
        if dst.exists() and _read_valid_pem(dst):
            continue
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "MAXGuard/3.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
            if "BEGIN CERTIFICATE" in raw and "END CERTIFICATE" in raw:
                dst.write_text(raw.strip() + "\n", encoding="utf-8")
                logger.info("Downloaded Russian Trusted CA certificate: %s", dst)
        except Exception as exc:
            logger.warning("Could not auto-fetch %s from %s: %s", filename, url, exc)


def build_runtime_ca_bundle(
    data_dir: Path,
    extra_ca_path: Optional[str] = None,
    auto_fetch_ru_ca: bool = True,
) -> Optional[str]:
    """
    Combines certifi + system CAs + custom/Russian Trusted CAs into a single PEM bundle.
    Works on Bothost.ru Python template even when Dockerfile is not executed.
    """
    certs_dir = data_dir / "certs"
    if auto_fetch_ru_ca:
        _fetch_ru_ca_certs(certs_dir)

    pem_parts: List[str] = []
    sources: List[Path] = []

    try:
        import certifi
        sources.append(Path(certifi.where()))
    except Exception:
        pass

    for sys_ca in (
        Path("/etc/ssl/certs/ca-certificates.crt"),
        Path("/etc/ssl/cert.pem"),
        Path("/etc/pki/tls/certs/ca-bundle.crt"),
    ):
        if sys_ca.exists():
            sources.append(sys_ca)

    if extra_ca_path:
        p = Path(extra_ca_path)
        if p.exists():
            sources.append(p)

    # Also include any .crt / .pem placed in repo ./certs or DATA_DIR/certs
    repo_certs = Path(__file__).resolve().parent.parent / "certs"
    for d in (repo_certs, certs_dir):
        if d.is_dir():
            for fp in sorted(d.iterdir()):
                if fp.is_file() and fp.suffix.lower() in {".crt", ".pem"}:
                    sources.append(fp)

    seen_paths = set()
    for src in sources:
        try:
            resolved = src.resolve()
        except Exception:
            resolved = src
        if resolved in seen_paths:
            continue
        seen_paths.add(resolved)
        pem = _read_valid_pem(src)
        if pem:
            pem_parts.append(pem)

    if not pem_parts:
        return extra_ca_path

    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        out_path = data_dir / "combined_ca_bundle.pem"
        out_path.write_text("\n\n".join(pem_parts) + "\n", encoding="utf-8")
        # Validate bundle loads cleanly into ssl context before returning it
        ssl.create_default_context(cafile=str(out_path))
        return str(out_path)
    except Exception as exc:
        logger.warning("Failed to build combined CA bundle: %s", exc)
        return extra_ca_path


class MaxBotClient:
    def __init__(
        self,
        token: str,
        base_url: str = "https://platform-api2.max.ru",
        ca_bundle_path: Optional[str] = None,
        ssl_verify: bool = True,
        timeout: float = 20.0,
    ) -> None:
        import httpx

        self.base_url = base_url.rstrip("/")
        self._token = token

        verify: Any = True
        if not ssl_verify:
            logger.warning("MAX_SSL_VERIFY=false: SSL certificate verification for MAX API is DISABLED!")
            verify = False
        elif ca_bundle_path:
            ctx = ssl.create_default_context(cafile=ca_bundle_path)
            verify = ctx

        self._client = httpx.AsyncClient(
            base_url=self.base_url,
            headers={"Authorization": token, "Content-Type": "application/json"},
            timeout=timeout,
            verify=verify,
        )
        self._global_sem = asyncio.Semaphore(20)
        self._deletion_queue = RateLimitedDeletionQueue(self.delete_message, self.delete_comment)

    async def start_workers(self) -> None:
        await self._deletion_queue.start()

    async def close(self) -> None:
        await self._deletion_queue.stop()
        await self._client.aclose()

    def pending_deletes_count(self) -> int:
        return self._deletion_queue.pending_count()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        max_retries: int = 3,
    ) -> Dict[str, Any]:
        import httpx

        clean_params = {k: v for k, v in (params or {}).items() if v is not None}
        for attempt in range(max_retries):
            async with self._global_sem:
                try:
                    resp = await self._client.request(
                        method,
                        path,
                        params=clean_params or None,
                        json=json_body,
                    )
                except (httpx.TimeoutException, httpx.ConnectError) as exc:
                    if attempt == max_retries - 1:
                        raise MaxApiError(0, f"Сетевая ошибка при обращении к MAX API: {exc}") from exc
                    await asyncio.sleep(0.5 * (2**attempt))
                    continue

            if resp.status_code == 429:
                retry_after = float(resp.headers.get("Retry-After", 1.0 * (attempt + 1)))
                logger.warning("MAX API 429 rate limit on %s %s, sleeping %.2fs", method, path, retry_after)
                await asyncio.sleep(min(retry_after, 10.0))
                continue

            if resp.status_code >= 500 and attempt < max_retries - 1:
                await asyncio.sleep(0.6 * (2**attempt))
                continue

            if resp.status_code >= 400:
                raise MaxApiError(resp.status_code, resp.reason_phrase or "API error", resp.text[:400])

            if not resp.content:
                return {"success": True}
            try:
                return resp.json()
            except ValueError:
                return {"raw": resp.text}

        raise MaxApiError(429, "Превышен лимит повторных попыток MAX API")

    async def get_me(self) -> Dict[str, Any]:
        return await self._request("GET", "/me")

    async def subscribe_webhook(self, url: str, update_types: List[str], secret: str = "") -> Dict[str, Any]:
        body: Dict[str, Any] = {"url": url, "update_types": update_types}
        if secret:
            body["secret"] = secret
        return await self._request("POST", "/subscriptions", json_body=body)

    async def get_subscriptions(self) -> List[Dict[str, Any]]:
        data = await self._request("GET", "/subscriptions")
        return list(data.get("subscriptions") or [])

    async def delete_subscription(self, url: str) -> Dict[str, Any]:
        return await self._request("DELETE", "/subscriptions", params={"url": url})

    async def get_updates(
        self,
        marker: Optional[int] = None,
        timeout: int = 30,
        limit: int = 100,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"timeout": timeout, "limit": limit}
        if marker is not None:
            params["marker"] = marker
        return await self._request("GET", "/updates", params=params, max_retries=2)

    async def send_message(
        self,
        text: str,
        *,
        chat_id: Optional[int] = None,
        user_id: Optional[int] = None,
        buttons: Optional[List[List[Dict[str, Any]]]] = None,
        disable_link_preview: bool = True,
        notify: bool = True,
    ) -> Dict[str, Any]:
        if chat_id is None and user_id is None:
            raise ValueError("Нужно указать chat_id или user_id")
        params: Dict[str, Any] = {}
        if chat_id is not None:
            params["chat_id"] = chat_id
        else:
            params["user_id"] = user_id
        if disable_link_preview:
            params["disable_link_preview"] = "true"

        body: Dict[str, Any] = {
            "text": truncate_html_safe(text),
            "format": "html",
            "notify": notify,
        }
        if buttons:
            body["attachments"] = [build_inline_keyboard(buttons)]
        return await self._request("POST", "/messages", params=params, json_body=body)

    async def edit_message(
        self,
        message_id: str,
        text: str,
        *,
        buttons: Optional[List[List[Dict[str, Any]]]] = None,
        notify: bool = False,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "text": truncate_html_safe(text),
            "format": "html",
            "notify": notify,
        }
        if buttons is not None:
            body["attachments"] = [build_inline_keyboard(buttons)] if buttons else []
        return await self._request("PUT", "/messages", params={"message_id": message_id}, json_body=body)

    async def delete_message(self, message_id: str) -> bool:
        try:
            await self._request("DELETE", "/messages", params={"message_id": message_id}, max_retries=2)
            return True
        except MaxApiError as exc:
            if exc.status_code in {403, 404}:
                return False
            raise

    async def enqueue_delete(self, chat_id: int, message_id: str, comment_id: Optional[str] = None) -> None:
        if not message_id:
            return
        await self._deletion_queue.enqueue(DeleteTask(chat_id=chat_id, message_id=message_id, comment_id=comment_id))

    async def answer_callback(
        self,
        callback_id: str,
        *,
        notification: Optional[str] = None,
        text: Optional[str] = None,
        buttons: Optional[List[List[Dict[str, Any]]]] = None,
        disable_link_preview: bool = True,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"callback_id": callback_id}
        if disable_link_preview and text is not None:
            params["disable_link_preview"] = "true"
        body: Dict[str, Any] = {}
        if notification is not None:
            body["notification"] = notification[:200]
        if text is not None:
            msg_body: Dict[str, Any] = {
                "text": truncate_html_safe(text),
                "format": "html",
            }
            if buttons is not None:
                msg_body["attachments"] = [build_inline_keyboard(buttons)] if buttons else []
            body["message"] = msg_body
        return await self._request("POST", "/answers", params=params, json_body=body, max_retries=2)

    async def get_chats(self, count: int = 100) -> List[Dict[str, Any]]:
        try:
            data = await self._request("GET", "/chats", params={"count": max(1, min(100, count))}, max_retries=2)
            chats = data.get("chats")
            return list(chats) if isinstance(chats, list) else []
        except MaxApiError as exc:
            logger.warning("get_chats failed: %s", exc)
            return []

    async def get_chat(self, chat_id: int) -> Dict[str, Any]:
        return await self._request("GET", f"/chats/{chat_id}")

    async def get_chat_admins(self, chat_id: int) -> Optional[List[Dict[str, Any]]]:
        try:
            data = await self._request("GET", f"/chats/{chat_id}/members/admins", max_retries=2)
            return list(data.get("members") or [])
        except MaxApiError as exc:
            logger.warning("get_chat_admins failed for chat=%s: %s", chat_id, exc)
            return None

    async def is_chat_member(self, chat_id: int, user_id: int) -> bool:
        try:
            data = await self._request(
                "GET",
                f"/chats/{chat_id}/members",
                params={"user_ids": str(user_id)},
                max_retries=2,
            )
            members = data.get("members") or []
            return any(int(m.get("user_id", 0)) == int(user_id) for m in members)
        except MaxApiError as exc:
            logger.warning("is_chat_member failed chat=%s user=%s: %s", chat_id, user_id, exc)
            return False

    async def remove_chat_member(self, chat_id: int, user_id: int, block: bool = False) -> bool:
        try:
            await self._request(
                "DELETE",
                f"/chats/{chat_id}/members",
                params={"user_id": user_id, "block": "true" if block else "false"},
                max_retries=2,
            )
            return True
        except MaxApiError as exc:
            if exc.status_code in {400, 403, 404}:
                logger.info("remove_chat_member skipped chat=%s user=%s status=%s", chat_id, user_id, exc.status_code)
                return False
            raise

    async def send_comment(
        self,
        message_id: str,
        text: str,
        *,
        buttons: Optional[List[List[Dict[str, Any]]]] = None,
        disable_link_preview: bool = True,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {}
        if disable_link_preview:
            params["disable_link_preview"] = "true"
        body: Dict[str, Any] = {
            "text": truncate_html_safe(text),
            "format": "html",
        }
        if buttons:
            body["attachments"] = [build_inline_keyboard(buttons)]
        return await self._request("POST", f"/messages/{message_id}/comments", params=params, json_body=body)

    async def delete_comment(self, message_id: str, comment_id: str) -> bool:
        try:
            await self._request(
                "DELETE",
                f"/messages/{message_id}/comments",
                params={"comment_id": comment_id},
                max_retries=2,
            )
            return True
        except MaxApiError as exc:
            if exc.status_code in {403, 404}:
                return False
            raise
