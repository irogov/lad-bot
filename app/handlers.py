from __future__ import annotations

import ipaddress
import json
import logging
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from app.antispam import AntiSpamEngine
from app.config import FREE_LIMITS, PRO_LIMITS, TARIFF_PLANS, Settings
from app.db import ChatSettings, Database, GiveawayRecord, UserRecord, now_ts
from app.max_client import MaxClientProtocol, cb_button
from app.ui import (
    DEFAULT_SPAM_PACK,
    esc,
    fmt_dt,
    render_antispam_panel,
    render_autocomment_panel,
    render_billing_menu,
    render_cancel_keyboard,
    render_chat_panel,
    render_chats_list,
    render_domains_panel,
    render_giveaway_admin_detail,
    render_giveaway_finished_post,
    render_giveaway_public_post,
    render_giveaways_list,
    render_help_setup,
    render_home,
    render_owner_admin_stats,
    render_payment_invoice,
    render_pick_chat,
    render_scheduled_posts_list,
    render_stopwords_full_list,
    render_stopwords_panel,
    render_welcome_panel,
)
from app.yookassa_client import YooKassaClientProtocol, YooKassaError, is_valid_payment_id, is_yookassa_ip

logger = logging.getLogger("maxguard.handlers")

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_URL_SCHEME_RE = re.compile(r'^https?://[^\s<>"\']+$', re.IGNORECASE)


def is_safe_public_url(url: str) -> bool:
    """Validates button URLs: http/https, public domain with dot, no localhost/private IPs."""
    if not url or not _URL_SCHEME_RE.match(url):
        return False
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").lower().strip(".")
    if not host or "." not in host:
        return False
    if host in {"localhost"} or host.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            return False
    except ValueError:
        pass
    return True
_DOMAIN_RE = re.compile(r"^[a-z0-9а-яё.-]+\.[a-zа-яё]{2,}$", re.IGNORECASE)
_ADMIN_CACHE_TTL = 180.0
_ADMIN_EMPTY_CACHE_TTL = 15.0
_GW_COUNTER_EDIT_COOLDOWN = 2.5
_WARN_NOTICE_COOLDOWN = 15.0


def _safe_int(val: Any) -> Optional[int]:
    try:
        return int(str(val).strip())
    except (ValueError, TypeError):
        return None


def _extract_user_info(user_obj: Optional[Dict[str, Any]]) -> Tuple[int, str, str]:
    if not isinstance(user_obj, dict):
        return 0, "", ""
    uid = _safe_int(user_obj.get("user_id")) or 0
    first = str(user_obj.get("first_name") or "").strip()
    last = str(user_obj.get("last_name") or "").strip()
    name = str(user_obj.get("name") or f"{first} {last}".strip() or "").strip()
    username = str(user_obj.get("username") or "").strip().lstrip("@")
    return uid, name, username


def _extract_message_id(resp: Dict[str, Any]) -> str:
    if not isinstance(resp, dict):
        return ""
    msg = resp.get("message") if isinstance(resp.get("message"), dict) else resp
    body = msg.get("body") if isinstance(msg.get("body"), dict) else {}
    return str(body.get("mid") or msg.get("mid") or resp.get("message_id") or "")


def parse_user_datetime(raw: str, tz_offset_hours: int) -> Optional[int]:
    """
    Parses Russian user datetime formats:
      - 'ДД.ММ.ГГГГ ЧЧ:ММ' (e.g. '31.12.2026 18:30')
      - 'ДД.ММ ЧЧ:ММ' (current or next year)
      - '+30м', '+2ч', '+3д' (relative shortcuts)
    Returns UTC unix timestamp or None if invalid.
    """
    s = (raw or "").strip().lower()
    if not s:
        return None
    rel = re.match(r"^\+\s*(\d+)\s*([мmчhдd])$", s)
    if rel:
        val = int(rel.group(1))
        unit = rel.group(2)
        if val <= 0 or val > 3650:
            return None
        mult = 60 if unit in {"м", "m"} else (3600 if unit in {"ч", "h"} else 86400)
        return now_ts() + val * mult

    tz = timezone(timedelta(hours=tz_offset_hours))
    now_local = datetime.now(tz)
    for fmt in ("%d.%m.%Y %H:%M", "%d.%m.%y %H:%M"):
        try:
            dt = datetime.strptime(s, fmt).replace(tzinfo=tz)
            return int(dt.timestamp())
        except ValueError:
            pass
    try:
        dt = datetime.strptime(s, "%d.%m %H:%M").replace(year=now_local.year, tzinfo=tz)
        if dt.timestamp() < now_ts() - 60:
            dt = dt.replace(year=now_local.year + 1)
        return int(dt.timestamp())
    except ValueError:
        return None


class BotApplication:
    """Core update dispatcher, business logic, moderation, giveaways, posts & YooKassa billing."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        max_client: MaxClientProtocol,
        yookassa: Optional[YooKassaClientProtocol] = None,
        antispam: Optional[AntiSpamEngine] = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.max = max_client
        self.yookassa = yookassa
        self.antispam = antispam or AntiSpamEngine()
        self.bot_id: int = 0
        self.bot_username: str = ""
        self._admins_cache: Dict[int, Tuple[float, float, Set[int]]] = {}  # chat_id -> (expires_at, updated_at, ids)
        self._gw_last_edit: Dict[int, float] = {}
        self._dirty_giveaways: Set[int] = set()
        self._gw_limit_notified: Set[int] = set()
        self._warn_notice_cooldown: Dict[Tuple[int, int], float] = {}
        self._sysrand = secrets.SystemRandom()

    async def initialize_bot_identity(self) -> None:
        try:
            me = await self.max.get_me()
            self.bot_id = _safe_int(me.get("user_id")) or 0
            self.bot_username = str(me.get("username") or "").lstrip("@")
            logger.info("Bot initialized: id=%s username=@%s", self.bot_id, self.bot_username)
        except Exception as exc:
            logger.warning("Failed to fetch /me at startup: %s", exc)

    # =========================================================================
    # Admin & Permission Helpers
    # =========================================================================

    def is_bot_owner(self, user_id: int) -> bool:
        return user_id in self.settings.owner_user_ids

    async def get_chat_admin_ids(self, chat_id: int, force_refresh: bool = False) -> Set[int]:
        now = time.monotonic()
        cached = self._admins_cache.get(chat_id)
        if not force_refresh and cached and now < cached[0]:
            return cached[2]

        try:
            admins_raw = await self.max.get_chat_admins(chat_id)
        except Exception as exc:
            logger.warning("get_chat_admins raised for chat=%s: %s", chat_id, exc)
            admins_raw = None

        ids: Set[int] = set()
        if isinstance(admins_raw, list):
            for a in admins_raw:
                uid = _safe_int(a.get("user_id")) or 0
                if uid:
                    ids.add(uid)

        if ids:
            self._admins_cache[chat_id] = (now + _ADMIN_CACHE_TTL, now, ids)
            self.db.sync_chat_managers(chat_id, list(ids))
            return ids

        # API blip or empty response: NEVER overwrite known admins with empty set for 3 minutes!
        fallback: Set[int] = set(self.db.get_chat_manager_ids(chat_id))
        if cached:
            fallback.update(cached[2])
        self._admins_cache[chat_id] = (now + _ADMIN_EMPTY_CACHE_TTL, now, fallback)
        return fallback

    async def can_manage_chat(self, user_id: int, chat: ChatSettings) -> bool:
        if self.is_bot_owner(user_id):
            return True
        admins = await self.get_chat_admin_ids(chat.chat_id)
        if admins:
            return user_id in admins
        return chat.owner_user_id == user_id

    async def is_chat_privileged(self, chat: ChatSettings, user_id: int) -> bool:
        if not user_id:
            return False
        if user_id == self.bot_id:
            return True
        admins = await self.get_chat_admin_ids(chat.chat_id)
        if admins:
            return user_id in admins
        return user_id == chat.owner_user_id

    def _get_chat_owner_user(self, chat: ChatSettings) -> Optional[UserRecord]:
        if not chat.owner_user_id:
            return None
        return self.db.get_user(chat.owner_user_id)

    def _is_chat_pro(self, chat: ChatSettings) -> bool:
        owner = self._get_chat_owner_user(chat)
        return bool(owner and owner.is_pro)

    def _get_chat_pro_context(self, chat: ChatSettings) -> Tuple[bool, Dict[str, Any]]:
        is_pro = self._is_chat_pro(chat)
        return is_pro, (PRO_LIMITS if is_pro else FREE_LIMITS)

    # =========================================================================
    # Top-Level Update Router
    # =========================================================================

    async def handle_update(self, update: Dict[str, Any]) -> None:
        if not isinstance(update, dict):
            return
        utype = str(update.get("update_type") or "").strip()
        if not utype:
            return

        try:
            event_key = self._make_event_key(utype, update)
            if event_key and not self.db.mark_event_if_new(event_key):
                logger.debug("Duplicate update skipped: %s", event_key)
                return

            if utype == "bot_started":
                await self._on_bot_started(update)
            elif utype == "bot_added":
                await self._on_bot_added(update)
            elif utype == "bot_removed":
                await self._on_bot_removed(update)
            elif utype == "chat_title_changed":
                await self._on_chat_title_changed(update)
            elif utype == "user_added":
                await self._on_user_added(update)
            elif utype == "message_created":
                await self._on_message(update, is_edit=False)
            elif utype == "message_edited":
                await self._on_message(update, is_edit=True)
            elif utype in {"comment_created", "comment_edited"}:
                await self._on_comment(update, is_edit=(utype == "comment_edited"))
            elif utype == "message_callback":
                await self._on_callback(update)
            else:
                logger.debug("Unhandled update_type=%s", utype)
        except Exception:
            logger.exception("Unhandled error processing update_type=%s", utype)

    @staticmethod
    def _as_dict(val: Any) -> Dict[str, Any]:
        return val if isinstance(val, dict) else {}

    @classmethod
    def _make_event_key(cls, utype: str, update: Dict[str, Any]) -> str:
        ts = update.get("timestamp") or 0
        if utype == "message_callback":
            cb = cls._as_dict(update.get("callback"))
            cid = cb.get("callback_id") or ""
            return f"cb:{cid}" if cid else ""
        if utype == "message_created":
            msg = cls._as_dict(update.get("message"))
            mid = cls._as_dict(msg.get("body")).get("mid") or ""
            return f"mc:{mid}" if mid else ""
        if utype == "message_edited":
            msg = cls._as_dict(update.get("message"))
            mid = cls._as_dict(msg.get("body")).get("mid") or ""
            return f"me:{mid}:{ts}" if mid else ""
        if utype in {"comment_created", "comment_edited"}:
            raw_cm = update.get("comment") if isinstance(update.get("comment"), dict) else update.get("message")
            comment = cls._as_dict(raw_cm)
            cid = comment.get("comment_id") or cls._as_dict(comment.get("body")).get("mid") or ""
            return f"{utype}:{cid}:{ts}" if cid else ""
        if utype in {"bot_added", "bot_removed", "user_added"}:
            chat_id = update.get("chat_id") or 0
            uid = cls._as_dict(update.get("user")).get("user_id") or 0
            return f"{utype}:{chat_id}:{uid}:{ts}"
        return ""

    # =========================================================================
    # Lifecycle Events: bot_started, bot_added, bot_removed, user_added
    # =========================================================================

    async def _on_bot_started(self, update: Dict[str, Any]) -> None:
        uid, name, username = _extract_user_info(update.get("user"))
        if not uid:
            return
        user = self.db.upsert_user(uid, name, username)
        self.db.clear_fsm(uid)
        await self._send_home_dm(user)

    async def _on_bot_added(self, update: Dict[str, Any]) -> None:
        chat_id = _safe_int(update.get("chat_id")) or 0
        if not chat_id:
            return
        inviter_id, inviter_name, inviter_username = _extract_user_info(update.get("user"))
        if not inviter_id:
            inviter_id = _safe_int(update.get("user_id") or update.get("inviter_id")) or 0
        is_channel = bool(update.get("is_channel"))

        title = str(update.get("title") or "").strip()
        chat_type = "channel" if is_channel else "chat"
        info: Dict[str, Any] = {}
        info_owner_id = 0
        try:
            info = await self.max.get_chat(chat_id) or {}
            if info.get("title"):
                title = str(info["title"])
            if info.get("type") in {"channel", "chat"}:
                chat_type = str(info["type"])
            info_owner_id = _safe_int(info.get("owner_id")) or 0
        except Exception as exc:
            logger.warning("get_chat failed on bot_added chat=%s: %s", chat_id, exc)

        if not inviter_id and info_owner_id:
            inviter_id = info_owner_id

        logger.info(
            "bot_added chat=%s type=%s is_channel=%s inviter=%s info_owner=%s update_keys=%s info_keys=%s",
            chat_id,
            chat_type,
            is_channel,
            inviter_id,
            info_owner_id,
            sorted(update.keys()),
            sorted(info.keys()) if isinstance(info, dict) else [],
        )

        if inviter_id:
            self.db.upsert_user(inviter_id, inviter_name, inviter_username)

        # Fetch raw admins so we can also identify channel owner if MAX omits update.user
        raw_admins = await self.max.get_chat_admins(chat_id)
        current_admins: Set[int] = set()
        fallback_owner_obj: Optional[Dict[str, Any]] = None
        if isinstance(raw_admins, list):
            for a in raw_admins:
                if not isinstance(a, dict):
                    continue
                aid = _safe_int(a.get("user_id")) or 0
                if aid:
                    current_admins.add(aid)
                    if aid != self.bot_id:
                        if a.get("is_owner") or a.get("is_creator"):
                            fallback_owner_obj = a
                        elif fallback_owner_obj is None:
                            fallback_owner_obj = a
        if current_admins:
            now_m = time.monotonic()
            self._admins_cache[chat_id] = (now_m + _ADMIN_CACHE_TTL, now_m, current_admins)
            self.db.sync_chat_managers(chat_id, list(current_admins))

        if not inviter_id and fallback_owner_obj:
            fb_uid, fb_name, fb_uname = _extract_user_info(fallback_owner_obj)
            if fb_uid:
                inviter_id = fb_uid
                self.db.upsert_user(fb_uid, fb_name, fb_uname)

        existing = self.db.get_chat(chat_id)
        preserve_owner = bool(
            existing
            and existing.owner_user_id
            and (not current_admins or existing.owner_user_id in current_admins)
        )
        effective_owner_id = existing.owner_user_id if preserve_owner else inviter_id
        effective_owner = self.db.get_user(effective_owner_id) if effective_owner_id else None

        over_limit = False
        if effective_owner:
            active_cnt = self.db.count_user_active_chats(effective_owner.user_id)
            if (not existing or not existing.active) and active_cnt >= effective_owner.limits["max_chats"]:
                over_limit = True

        chat = self.db.register_chat(
            chat_id,
            title or "Без названия",
            chat_type,
            inviter_id,
            preserve_existing_owner=preserve_owner,
        )
        owner = effective_owner
        if over_limit:
            chat = self.db.update_chat_fields(chat_id, antispam_enabled=False) or chat

        if inviter_id and owner:
            kind = "канал" if chat.chat_type == "channel" else "группу"
            if over_limit:
                msg = (
                    f"⚠️ Бот добавлен в {kind} <b>{esc(chat.title)}</b>, но достигнут лимит "
                    f"бесплатного тарифа ({owner.limits['max_chats']} площадка).\n\n"
                    "Антиспам на новой площадке поставлен на паузу. Оформите <b>Pro</b> (или активируйте "
                    f"{self.settings.trial_days}-дневный пробный период), чтобы включить защиту на всех чатах."
                )
                btns = [
                    [cb_button("⭐ Открыть Pro", "billing:menu", intent="positive")],
                    [cb_button("⚙️ Открыть настройки чата", f"chat:{chat_id}")],
                ]
            else:
                msg = (
                    f"✅ Бот успешно подключён в {kind} <b>{esc(chat.title)}</b>!\n\n"
                    "Базовый антиспам уже включён (блокировка внешних ссылок, инвайтов и флуда). "
                    "Убедитесь, что выдали боту права администратора на чтение и удаление сообщений."
                )
                btns = [
                    [cb_button("⚙️ Настроить площадку", f"chat:{chat_id}", intent="positive")],
                    [cb_button("🎁 Запустить розыгрыш", f"gw:new:{chat_id}")],
                ]
            try:
                await self.max.send_message(msg, user_id=inviter_id, buttons=btns)
            except Exception as exc:
                logger.info("Could not DM inviter %s on bot_added: %s", inviter_id, exc)

    async def _on_bot_removed(self, update: Dict[str, Any]) -> None:
        chat_id = _safe_int(update.get("chat_id")) or 0
        if not chat_id:
            return
        self.db.deactivate_chat(chat_id)
        self._admins_cache.pop(chat_id, None)
        logger.info("Bot removed from chat=%s, deactivated.", chat_id)

    async def _on_chat_title_changed(self, update: Dict[str, Any]) -> None:
        chat_id = _safe_int(update.get("chat_id")) or 0
        title = str(update.get("title") or "").strip()
        if chat_id and title:
            self.db.update_chat_title(chat_id, title)

    async def _on_user_added(self, update: Dict[str, Any]) -> None:
        chat_id = _safe_int(update.get("chat_id")) or 0
        if not chat_id:
            return
        uid, name, _ = _extract_user_info(update.get("user"))
        if not uid or uid == self.bot_id:
            return
        chat = self.db.get_chat(chat_id)
        if not chat or not chat.active or chat.chat_type == "channel":
            return
        if await self.is_chat_privileged(chat, uid):
            return

        display_name = name or "новый участник"
        if chat.captcha_enabled:
            mins = max(1, chat.captcha_timeout_sec // 60)
            cap_text = (
                f"👋 Привет, <b>{esc(display_name)}</b>!\n"
                f"Нажмите кнопку ниже в течение <b>{mins} мин.</b>, чтобы подтвердить, что вы не бот.\n"
                "<i>До подтверждения ваши сообщения в чате будут автоматически удаляться.</i>"
            )
            if not (chat.hide_branding and self._is_chat_pro(chat)):
                cap_text += f"\n\n<i>Защита: {esc(self.settings.bot_brand_name)}</i>"
            btns = [[cb_button("✅ Я не бот", f"cap:{chat_id}:{uid}", intent="positive")]]
            try:
                resp = await self.max.send_message(cap_text, chat_id=chat_id, buttons=btns)
                mid = _extract_message_id(resp)
                self.db.create_captcha(chat_id, uid, display_name, mid, chat.captcha_timeout_sec)
            except Exception as exc:
                logger.warning("Failed to send captcha chat=%s user=%s: %s", chat_id, uid, exc)
        elif chat.welcome_enabled:
            await self._send_welcome_message(chat, display_name)

    async def _send_welcome_message(self, chat: ChatSettings, display_name: str) -> None:
        rendered = chat.welcome_text.replace("{name}", display_name)
        text = esc(rendered)
        if not (chat.hide_branding and self._is_chat_pro(chat)):
            text += f"\n\n<i>{esc(self.settings.bot_brand_name)}</i>"
        try:
            resp = await self.max.send_message(text, chat_id=chat.chat_id)
            mid = _extract_message_id(resp)
            if mid and chat.welcome_ttl_sec > 0:
                self.db.schedule_temp_message_delete(chat.chat_id, mid, chat.welcome_ttl_sec)
        except Exception as exc:
            logger.warning("Failed to send welcome chat=%s: %s", chat.chat_id, exc)

    # =========================================================================
    # Messages & Comments Moderation + DM Router
    # =========================================================================

    async def _on_message(self, update: Dict[str, Any], is_edit: bool = False) -> None:
        msg = self._as_dict(update.get("message"))
        if not msg:
            return
        recipient = self._as_dict(msg.get("recipient"))
        body = self._as_dict(msg.get("body"))
        sender = self._as_dict(msg.get("sender"))

        chat_type = str(recipient.get("chat_type") or "")
        chat_id = _safe_int(recipient.get("chat_id")) or 0
        mid = str(body.get("mid") or "")
        text = str(body.get("text") or "")
        sender_id, sender_name, sender_username = _extract_user_info(sender)

        if sender_id and sender_id == self.bot_id:
            return

        if chat_type == "dialog":
            if not is_edit and sender_id:
                await self._on_dm_message(sender_id, sender_name, sender_username, text)
            return

        if not chat_id:
            return

        # One-time channel/group bind code: works even if MAX omitted update.user / owner_id and returned 403 on admins
        if not is_edit and text.strip().lower().startswith("/bind "):
            parts_b = text.strip().split(maxsplit=1)
            if len(parts_b) == 2:
                bind_uid = self.db.consume_bind_token(parts_b[1])
                if bind_uid:
                    await self._complete_manual_bind(chat_id, chat_type, mid, bind_uid)
                    return

        chat = self.db.get_chat(chat_id)
        if not chat or not chat.active:
            return

        # Channel post published -> Pro auto-first-comment (only on creation)
        if chat.chat_type == "channel" or chat_type == "channel":
            if not is_edit and chat.auto_comment_enabled and chat.auto_comment_text.strip() and mid:
                if self._is_chat_pro(chat):
                    try:
                        await self.max.send_comment(mid, esc(chat.auto_comment_text.strip()))
                    except Exception as exc:
                        logger.warning("Auto-comment failed chat=%s mid=%s: %s", chat_id, mid, exc)
            return

        if not sender_id:
            return

        if await self.is_chat_privileged(chat, sender_id):
            cmd = text.strip().lower()
            if not is_edit and cmd in {"/sync", "/manage"}:
                await self.get_chat_admin_ids(chat_id, force_refresh=True)
                if cmd == "/manage":
                    if mid:
                        await self.max.enqueue_delete(chat_id, mid)
                    adm_user = self.db.upsert_user(sender_id, sender_name, sender_username)
                    t, b = render_chat_panel(chat, adm_user, chat_is_pro=self._is_chat_pro(chat))
                    try:
                        await self.max.send_message(t, user_id=sender_id, buttons=b)
                    except Exception:
                        bot_ref = f"@{esc(self.bot_username)}" if self.bot_username else esc(self.settings.bot_brand_name)
                        hint = (
                            f"👋 <b>{esc(sender_name or 'Администратор')}</b>, сначала откройте личный диалог с ботом "
                            f"<b>{bot_ref}</b> и нажмите «Начать», чтобы я мог прислать панель управления."
                        )
                        try:
                            resp = await self.max.send_message(hint, chat_id=chat_id, notify=False)
                            hmid = _extract_message_id(resp)
                            if hmid:
                                self.db.schedule_temp_message_delete(chat_id, hmid, 20)
                        except Exception:
                            pass
            return

        # Unverified captcha user -> delete any message until captcha passed
        if self.db.get_captcha(chat_id, sender_id):
            await self.max.enqueue_delete(chat_id, mid)
            return

        link = msg.get("link") or {}
        is_forward = isinstance(link, dict) and link.get("type") == "forward"
        full_text = self._collect_inspectable_text(text, body.get("attachments"))

        res = self.antispam.check_message(
            chat,
            user_id=sender_id,
            text=full_text,
            is_forward=is_forward,
            is_edit=is_edit,
            allow_whitelist=self._is_chat_pro(chat),
        )
        if not res.is_spam:
            return

        await self.max.enqueue_delete(chat_id, mid)
        self.db.increment_chat_stat(chat_id, deleted_spam=1)

        warns = self.db.add_warning(chat_id, sender_id, res.reason)
        display_name = sender_name or f"ID {sender_id}"

        if warns >= chat.warn_limit:
            kicked = await self.max.remove_chat_member(chat_id, sender_id, block=True)
            self.db.reset_warnings(chat_id, sender_id)
            if kicked:
                self.db.increment_chat_stat(chat_id, kicked=1)
                notice = (
                    f"🚫 <b>{esc(display_name)}</b> удалён и заблокирован за повторные нарушения "
                    f"({warns}/{chat.warn_limit}: {esc(res.reason)})."
                )
            else:
                notice = (
                    f"⚠️ Сообщение <b>{esc(display_name)}</b> удалено ({esc(res.reason)}). "
                    "<i>Чтобы бот мог блокировать спамеров, выдайте ему право «Удаление участников».</i>"
                )
        else:
            notice = (
                f"⚠️ <b>{esc(display_name)}</b>, сообщение удалено ({esc(res.reason)}).\n"
                f"Предупреждение: <b>{warns} / {chat.warn_limit}</b>."
            )

        now_mono = time.monotonic()
        cd_key = (chat_id, sender_id)
        last_sent = self._warn_notice_cooldown.get(cd_key, 0.0)
        is_ban_notice = warns >= chat.warn_limit and "заблокирован" in notice
        if is_ban_notice or (now_mono - last_sent) >= _WARN_NOTICE_COOLDOWN:
            self._warn_notice_cooldown[cd_key] = now_mono
            if len(self._warn_notice_cooldown) > 5000:
                cutoff = now_mono - 120.0
                self._warn_notice_cooldown = {k: v for k, v in self._warn_notice_cooldown.items() if v >= cutoff}
            try:
                resp = await self.max.send_message(notice, chat_id=chat_id, notify=False)
                warn_mid = _extract_message_id(resp)
                if warn_mid and chat.warn_ttl_sec > 0:
                    self.db.schedule_temp_message_delete(chat_id, warn_mid, chat.warn_ttl_sec)
            except Exception as exc:
                logger.warning("Failed to send moderation warning chat=%s: %s", chat_id, exc)

    async def _on_comment(self, update: Dict[str, Any], is_edit: bool = False) -> None:
        raw_cm = update.get("comment") if isinstance(update.get("comment"), dict) else update.get("message")
        comment = self._as_dict(raw_cm)
        if not comment:
            return
        recipient = self._as_dict(comment.get("recipient"))
        body = self._as_dict(comment.get("body"))
        sender = self._as_dict(comment.get("sender") if isinstance(comment.get("sender"), dict) else update.get("user"))

        chat_id = _safe_int(update.get("chat_id") or recipient.get("chat_id")) or 0
        parent_mid = str(update.get("message_id") or comment.get("parent_message_id") or "")
        comment_id = str(comment.get("comment_id") or body.get("mid") or "")
        text = str(body.get("text") or comment.get("text") or "")
        sender_id, _, _ = _extract_user_info(sender)

        if not chat_id or not parent_mid or not comment_id:
            return
        if sender_id and sender_id == self.bot_id:
            return

        chat = self.db.get_chat(chat_id)
        if not chat or not chat.active or not chat.antispam_enabled or not chat.moderate_comments:
            return
        if not self._is_chat_pro(chat):
            return
        if sender_id and await self.is_chat_privileged(chat, sender_id):
            return

        full_text = self._collect_inspectable_text(text, body.get("attachments"))
        res = self.antispam.check_message(
            chat,
            user_id=sender_id or 0,
            text=full_text,
            is_forward=False,
            is_edit=is_edit,
            allow_whitelist=True,
        )
        if res.is_spam:
            await self.max.enqueue_delete(chat_id, parent_mid, comment_id=comment_id)
            self.db.increment_chat_stat(chat_id, deleted_spam=1)

    @staticmethod
    def _collect_inspectable_text(text: str, attachments: Any) -> str:
        parts = [text or ""]
        if isinstance(attachments, list):
            for att in attachments:
                if not isinstance(att, dict):
                    continue
                payload = att.get("payload") or {}
                if isinstance(payload, dict):
                    for key in ("url", "title", "text"):
                        if payload.get(key):
                            parts.append(str(payload[key]))
        return " ".join(p for p in parts if p)

    # =========================================================================
    # DM Commands & FSM Text Input
    # =========================================================================

    async def _on_dm_message(self, user_id: int, name: str, username: str, text: str) -> None:
        user = self.db.upsert_user(user_id, name, username)
        clean = (text or "").strip()
        cmd = clean.split()[0].lower() if clean else ""

        if cmd in {"/start", "/menu", "меню", "главная"}:
            self.db.clear_fsm(user_id)
            await self._send_home_dm(user)
            return

        if cmd in {"/cancel", "отмена"}:
            self.db.clear_fsm(user_id)
            await self._send_home_dm(user, prefix="❌ Действие отменено.\n\n")
            return

        if cmd in {"/help", "помощь"}:
            self.db.clear_fsm(user_id)
            t, b = render_help_setup(self.settings, self.bot_username)
            await self.max.send_message(t, user_id=user_id, buttons=b)
            return

        if cmd == "/admin" and self.is_bot_owner(user_id):
            self.db.clear_fsm(user_id)
            t, b = render_owner_admin_stats(self.db.get_global_stats(), self.settings.bot_brand_name)
            await self.max.send_message(t, user_id=user_id, buttons=b)
            return

        if cmd == "/grant_pro" and self.is_bot_owner(user_id):
            await self._handle_owner_grant_pro(user_id, clean)
            return

        if cmd == "/revoke_pro" and self.is_bot_owner(user_id):
            await self._handle_owner_revoke_pro(user_id, clean)
            return

        fsm = self.db.get_fsm(user_id)
        if fsm:
            state, data = fsm
            await self._handle_fsm_text(user, state, data, clean)
            return

        await self._send_home_dm(user)

    async def _handle_owner_revoke_pro(self, owner_id: int, raw: str) -> None:
        parts = raw.split()
        if len(parts) != 2 or not parts[1].isdigit():
            await self.max.send_message("Формат: <code>/revoke_pro USER_ID</code>", user_id=owner_id)
            return
        target_uid = int(parts[1])
        revoked = self.db.revoke_pro(target_uid)
        msg = (
            f"✅ Тариф Pro у пользователя <code>{target_uid}</code> отозван."
            if revoked
            else f"ℹ️ Пользователь <code>{target_uid}</code> не найден."
        )
        await self.max.send_message(msg, user_id=owner_id)

    async def _handle_owner_grant_pro(self, owner_id: int, raw: str) -> None:
        parts = raw.split()
        if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit():
            await self.max.send_message("Формат: <code>/grant_pro USER_ID DAYS</code> (0 = отозвать)", user_id=owner_id)
            return
        target_uid = int(parts[1])
        raw_days = int(parts[2])
        if raw_days == 0:
            self.db.revoke_pro(target_uid)
            await self.max.send_message(f"✅ Тариф Pro у пользователя <code>{target_uid}</code> отозван (0 дн.).", user_id=owner_id)
            return
        days = min(raw_days, 3650)
        new_until = self.db.extend_pro(target_uid, days)
        await self.max.send_message(
            f"✅ Пользователю <code>{target_uid}</code> выдан Pro на <b>{days} дн.</b> "
            f"(до {fmt_dt(new_until, self.settings.timezone_offset_hours)}).",
            user_id=owner_id,
        )
        try:
            await self.max.send_message(
                f"🎉 Вам активирован тариф <b>Pro</b> на {days} дн. "
                f"(до {fmt_dt(new_until, self.settings.timezone_offset_hours)})!",
                user_id=target_uid,
                buttons=[[cb_button("🏠 Открыть панель", "home")]],
            )
        except Exception:
            pass

    def _user_has_any_pro_chat(self, chats: List[ChatSettings]) -> bool:
        return any(self._is_chat_pro(c) for c in chats)

    async def _send_home_dm(self, user: UserRecord, prefix: str = "") -> None:
        chats = self.db.get_user_chats(user.user_id)
        chat_ids = [c.chat_id for c in chats]
        active_gw = len(self.db.list_accessible_giveaways(user.user_id, chat_ids=chat_ids, status="active", limit=100))
        pending_posts = len(self.db.list_accessible_scheduled_posts(user.user_id, chat_ids=chat_ids, status="pending", limit=100))
        text, buttons = render_home(user, chats, active_gw, pending_posts, self.settings)
        await self.max.send_message(prefix + text, user_id=user.user_id, buttons=buttons)

    # =========================================================================
    # FSM Text Handlers
    # =========================================================================

    @staticmethod
    def _fsm_back_cb(state: str, data: Dict[str, Any]) -> str:
        cid = data.get("chat_id")
        if state in {"sw_add", "sw_del"} and cid:
            return f"sw:{cid}"
        if state == "dom_set" and cid:
            return f"dom:{cid}"
        if state == "wc_text" and cid:
            return f"wc:{cid}"
        if state == "ac_text" and cid:
            return f"ac:{cid}"
        if state == "billing_email":
            return "billing:menu"
        if state.startswith("gw_"):
            return "gw:list"
        if state.startswith("post_"):
            return "posts:list"
        return "home"

    async def _handle_fsm_text(self, user: UserRecord, state: str, data: Dict[str, Any], text: str) -> None:
        uid = user.user_id
        if not text:
            await self.max.send_message(
                "Пожалуйста, отправьте текстовое сообщение или нажмите «Отмена».",
                user_id=uid,
                buttons=render_cancel_keyboard(self._fsm_back_cb(state, data)),
            )
            return

        if state == "sw_add":
            chat_id = int(data["chat_id"])
            chat = self.db.get_chat(chat_id)
            if not chat or not await self.can_manage_chat(uid, chat):
                self.db.clear_fsm(uid)
                await self.max.send_message("⛔ Площадка недоступна.", user_id=uid, buttons=[[cb_button("🏠 Главная", "home")]])
                return
            chat_pro, chat_limits = self._get_chat_pro_context(chat)
            raw_incoming = [w.strip().lower() for w in re.split(r"[,;\n]+", text) if w.strip()]
            incoming = [w for w in raw_incoming if len(w) >= 2]
            skipped_short = len(raw_incoming) - len(incoming)
            if not incoming:
                await self.max.send_message(
                    "❌ Стоп-слова должны содержать минимум 2 символа (однобуквенные слова удаляли бы обычные сообщения).\n"
                    "Попробуйте ещё раз:",
                    user_id=uid,
                    buttons=render_cancel_keyboard(f"sw:{chat_id}"),
                )
                return
            max_sw = chat_limits["max_stopwords"]
            merged = list(dict.fromkeys(chat.stopwords + incoming))
            trimmed = len(merged) > max_sw
            merged = merged[:max_sw]
            chat = self.db.update_chat_fields(chat_id, stopwords=merged) or chat
            self.db.clear_fsm(uid)
            t, b = render_stopwords_panel(chat, user, chat_is_pro=chat_pro)
            notes: List[str] = []
            if trimmed:
                notes.append(f"⚠️ Достигнут лимит тарифа ({max_sw} слов), лишние не добавлены.")
            if skipped_short:
                notes.append(f"ℹ️ Пропущено слишком коротких слов (&lt;2 симв.): {skipped_short}.")
            if not notes:
                notes.append("✅ Стоп-слова сохранены.")
            await self.max.send_message("\n".join(notes) + "\n\n" + t, user_id=uid, buttons=b)
            return

        if state == "sw_del":
            chat_id = int(data["chat_id"])
            chat = self.db.get_chat(chat_id)
            if not chat or not await self.can_manage_chat(uid, chat):
                self.db.clear_fsm(uid)
                await self.max.send_message("⛔ Площадка недоступна.", user_id=uid, buttons=[[cb_button("🏠 Главная", "home")]])
                return
            to_remove = {w.strip().lower() for w in re.split(r"[,;\n]+", text) if w.strip()}
            remaining = [w for w in chat.stopwords if w.lower() not in to_remove]
            removed_cnt = len(chat.stopwords) - len(remaining)
            chat_pro, _ = self._get_chat_pro_context(chat)
            chat = self.db.update_chat_fields(chat_id, stopwords=remaining) or chat
            self.db.clear_fsm(uid)
            t, b = render_stopwords_panel(chat, user, chat_is_pro=chat_pro)
            note = f"✅ Удалено слов: <b>{removed_cnt}</b>.\n\n" if removed_cnt else "ℹ️ Указанные слова не найдены в списке.\n\n"
            await self.max.send_message(note + t, user_id=uid, buttons=b)
            return

        if state == "dom_set":
            chat_id = int(data["chat_id"])
            chat = self.db.get_chat(chat_id)
            if not chat or not await self.can_manage_chat(uid, chat):
                self.db.clear_fsm(uid)
                await self.max.send_message("⛔ Площадка недоступна.", user_id=uid, buttons=[[cb_button("🏠 Главная", "home")]])
                return
            raw_items = [x.strip().lower() for x in re.split(r"[,;\s\n]+", text) if x.strip()]
            cleaned: List[str] = []
            for item in raw_items:
                item = re.sub(r"^https?://", "", item).split("/")[0].lstrip(".")
                if item.startswith("www."):
                    item = item[4:]
                if _DOMAIN_RE.match(item):
                    cleaned.append(item)
            if not cleaned:
                await self.max.send_message(
                    "❌ Не удалось распознать домены. Пример: <code>max.ru, vk.com, youtube.com</code>",
                    user_id=uid,
                    buttons=render_cancel_keyboard(f"dom:{chat_id}"),
                )
                return
            chat_pro, _ = self._get_chat_pro_context(chat)
            chat = self.db.update_chat_fields(chat_id, allowed_domains=list(dict.fromkeys(cleaned))[:50]) or chat
            self.db.clear_fsm(uid)
            t, b = render_domains_panel(chat, user, chat_is_pro=chat_pro)
            await self.max.send_message("✅ Белый список доменов обновлён.\n\n" + t, user_id=uid, buttons=b)
            return

        if state == "wc_text":
            chat_id = int(data["chat_id"])
            chat = self.db.get_chat(chat_id)
            if not chat or not await self.can_manage_chat(uid, chat):
                self.db.clear_fsm(uid)
                await self.max.send_message("⛔ Площадка недоступна.", user_id=uid, buttons=[[cb_button("🏠 Главная", "home")]])
                return
            chat = self.db.update_chat_fields(chat_id, welcome_text=text[:1000], welcome_enabled=True) or chat
            self.db.clear_fsm(uid)
            t, b = render_welcome_panel(chat)
            await self.max.send_message("✅ Текст приветствия обновлён и включён.\n\n" + t, user_id=uid, buttons=b)
            return

        if state == "ac_text":
            chat_id = int(data["chat_id"])
            chat = self.db.get_chat(chat_id)
            if not chat or not await self.can_manage_chat(uid, chat):
                self.db.clear_fsm(uid)
                await self.max.send_message("⛔ Площадка недоступна.", user_id=uid, buttons=[[cb_button("🏠 Главная", "home")]])
                return
            chat_pro, _ = self._get_chat_pro_context(chat)
            chat = self.db.update_chat_fields(chat_id, auto_comment_text=text[:1500]) or chat
            self.db.clear_fsm(uid)
            t, b = render_autocomment_panel(chat, user, chat_is_pro=chat_pro)
            await self.max.send_message("✅ Текст автокомментария сохранён.\n\n" + t, user_id=uid, buttons=b)
            return

        if state == "billing_email":
            if not _EMAIL_RE.match(text):
                await self.max.send_message(
                    "❌ Похоже, это не e-mail. Введите корректный адрес, например: <code>name@mail.ru</code>",
                    user_id=uid,
                    buttons=render_cancel_keyboard("billing:menu"),
                )
                return
            self.db.set_user_email(uid, text)
            user = self.db.get_user(uid) or user
            plan_code = data.get("plan_code")
            self.db.clear_fsm(uid)
            if plan_code and plan_code in TARIFF_PLANS:
                await self._start_yookassa_payment(user, plan_code, callback_id=None)
            else:
                t, b = render_billing_menu(user, self.settings)
                await self.max.send_message("✅ E-mail для чеков сохранён.\n\n" + t, user_id=uid, buttons=b)
            return

        if state == "gw_title":
            if len(text) < 2 or len(text) > 180:
                await self.max.send_message(
                    "Название должно быть от 2 до 180 символов. Попробуйте ещё раз:",
                    user_id=uid,
                    buttons=render_cancel_keyboard("gw:list"),
                )
                return
            data["title"] = text
            self.db.set_fsm(uid, "gw_desc", data)
            await self.max.send_message(
                "📝 <b>Шаг 2 из 5: Описание приза и условий</b>\n\n"
                "Напишите описание розыгрыша (или нажмите «Пропустить»):",
                user_id=uid,
                buttons=[
                    [cb_button("⏭ Пропустить описание", "gw_wiz:skip_desc")],
                    [cb_button("❌ Отмена", "fsm:cancel:gw:list")],
                ],
            )
            return

        if state == "gw_desc":
            data["description"] = text[:1200]
            self.db.set_fsm(uid, "gw_winners", data)
            await self._prompt_gw_winners(uid)
            return

        if state == "gw_winners":
            if not text.isdigit() or not (1 <= int(text) <= 50):
                await self.max.send_message(
                    "Введите целое число победителей от 1 до 50 (или выберите кнопкой):",
                    user_id=uid,
                    buttons=self._gw_winners_buttons(),
                )
                return
            data["winners_count"] = int(text)
            self.db.set_fsm(uid, "gw_end", data)
            await self._prompt_gw_end(uid)
            return

        if state == "gw_end":
            ts = parse_user_datetime(text, self.settings.timezone_offset_hours)
            if not ts or ts <= now_ts() + 60:
                await self.max.send_message(
                    "❌ Неверный формат или время уже прошло.\n"
                    "Пример: <code>31.12.2026 18:00</code> или <code>+24ч</code> (или выберите кнопкой):",
                    user_id=uid,
                    buttons=self._gw_duration_buttons(),
                )
                return
            data["ends_at"] = ts
            data.setdefault("require_subscription", True)
            self.db.set_fsm(uid, "gw_confirm", data)
            await self._prompt_gw_confirm(uid, data)
            return

        if state == "post_text":
            if len(text) > 3800 or len(esc(text)) > 3900:
                await self.max.send_message(
                    "Текст поста слишком длинный (с учётом спецсимволов превышает лимит MAX 3900 знаков). Сократите и отправьте снова:",
                    user_id=uid,
                    buttons=render_cancel_keyboard("posts:list"),
                )
                return
            data["text"] = text
            self.db.set_fsm(uid, "post_btn", data)
            await self.max.send_message(
                "🔗 <b>Шаг 2 из 3: Кнопка со ссылкой (необязательно)</b>\n\n"
                "Отправьте в формате <code>Текст кнопки | https://example.ru</code>\n"
                "или нажмите «Без кнопки»:",
                user_id=uid,
                buttons=[
                    [cb_button("⏭ Без кнопки", "post_wiz:no_btn")],
                    [cb_button("❌ Отмена", "fsm:cancel:posts:list")],
                ],
            )
            return

        if state == "post_btn":
            if "|" not in text:
                await self.max.send_message(
                    "Используйте разделитель <code>|</code>. Пример: <code>Наш сайт | https://example.ru</code>",
                    user_id=uid,
                    buttons=[[cb_button("⏭ Без кнопки", "post_wiz:no_btn")], [cb_button("❌ Отмена", "fsm:cancel:posts:list")]],
                )
                return
            btext, burl = [p.strip() for p in text.split("|", 1)]
            if not btext or not is_safe_public_url(burl):
                await self.max.send_message(
                    "❌ Укажите корректную публичную ссылку вида <code>https://example.ru</code> (локальные адреса запрещены).",
                    user_id=uid,
                    buttons=[[cb_button("⏭ Без кнопки", "post_wiz:no_btn")], [cb_button("❌ Отмена", "fsm:cancel:posts:list")]],
                )
                return
            data["button_text"] = btext[:64]
            data["button_url"] = burl[:500]
            self.db.set_fsm(uid, "post_time", data)
            await self._prompt_post_time(uid)
            return

        if state == "post_time":
            ts = parse_user_datetime(text, self.settings.timezone_offset_hours)
            if not ts or ts <= now_ts() + 30:
                await self.max.send_message(
                    "❌ Укажите будущее время. Пример: <code>31.12.2026 12:00</code> или <code>+2ч</code>:",
                    user_id=uid,
                    buttons=self._post_time_buttons(),
                )
                return
            popped = self.db.pop_fsm(uid, expected_state="post_time")
            if not popped:
                return
            await self._finalize_scheduled_post(user, popped[1], ts, callback_id=None)
            return

    # =========================================================================
    # Callback Router
    # =========================================================================

    async def _on_callback(self, update: Dict[str, Any]) -> None:
        cb = self._as_dict(update.get("callback"))
        if not cb:
            return
        callback_id = str(cb.get("callback_id") or "")
        payload = str(cb.get("payload") or "").strip()
        uid, name, username = _extract_user_info(cb.get("user"))
        if not callback_id or not payload or not uid:
            return

        if payload.startswith("cap:"):
            await self._cb_captcha(callback_id, payload, uid)
            return

        if payload.startswith("gw_join:"):
            await self._cb_giveaway_join(callback_id, payload, uid, name, username)
            return

        user = self.db.upsert_user(uid, name, username)
        parts = payload.split(":")
        action = parts[0]

        if action == "home":
            self.db.clear_fsm(uid)
            chats = self.db.get_user_chats(uid)
            chat_ids = [c.chat_id for c in chats]
            t, b = render_home(
                user,
                chats,
                len(self.db.list_accessible_giveaways(uid, chat_ids=chat_ids, status="active", limit=100)),
                len(self.db.list_accessible_scheduled_posts(uid, chat_ids=chat_ids, status="pending", limit=100)),
                self.settings,
            )
            await self.max.answer_callback(callback_id, text=t, buttons=b)
            return

        if action == "fsm" and len(parts) >= 3 and parts[1] == "cancel":
            self.db.clear_fsm(uid)
            back_payload = ":".join(parts[2:])
            # Guard against infinite recursion on malicious payload
            if back_payload.startswith("fsm:"):
                back_payload = "home"
            fake = {"callback": {"callback_id": callback_id, "payload": back_payload, "user": cb.get("user")}}
            await self._on_callback(fake)
            return

        if action == "help" and len(parts) >= 2 and parts[1] == "setup":
            t, b = render_help_setup(self.settings, self.bot_username)
            await self.max.answer_callback(callback_id, text=t, buttons=b)
            return

        if action == "owner" and len(parts) >= 2 and parts[1] == "stats":
            if not self.is_bot_owner(uid):
                await self.max.answer_callback(callback_id, notification="⛔ Только для владельца бота.")
                return
            t, b = render_owner_admin_stats(self.db.get_global_stats(), self.settings.bot_brand_name)
            await self.max.answer_callback(callback_id, text=t, buttons=b)
            return

        if action == "chats" and len(parts) >= 2 and parts[1] == "list":
            self.db.clear_fsm(uid)
            page = int(parts[2]) if len(parts) >= 3 and parts[2].isdigit() else 0
            chats = self.db.get_user_chats(uid)
            t, b = render_chats_list(user, chats, page=page)
            await self.max.answer_callback(callback_id, text=t, buttons=b)
            return

        if action == "chats" and len(parts) >= 2 and parts[1] == "sync":
            self.db.clear_fsm(uid)
            await self._cb_sync_user_chats(callback_id, user)
            return

        if action == "chats" and len(parts) >= 2 and parts[1] == "bind":
            self.db.clear_fsm(uid)
            code = self.db.create_bind_token(uid, ttl_sec=600)
            t = (
                "🔗 <b>Привязка канала или группы по коду</b>\n\n"
                "Если вы уже добавили бота администратором в канал, но он не появился в списке автоматически:\n\n"
                f"1️⃣ Скопируйте и опубликуйте в этом канале сообщение:\n<code>/bind {code}</code>\n"
                "2️⃣ Бот сам <b>сразу удалит</b> это сообщение и привяжет канал к вашему аккаунту.\n"
                "3️⃣ Код действует 10 минут и срабатывает один раз."
            )
            b = [
                [cb_button("🔄 Проверить список", "chats:list")],
                [cb_button("🏠 Главная", "home")],
            ]
            await self.max.answer_callback(callback_id, text=t, buttons=b)
            return

        if action == "chat":
            if len(parts) == 2 and _safe_int(parts[1]) is not None:
                await self._cb_open_chat(callback_id, user, int(parts[1]))
                return
            if len(parts) == 3 and parts[1] == "sync" and _safe_int(parts[2]) is not None:
                chat_id = int(parts[2])
                chat = await self._require_managed_chat(callback_id, uid, chat_id)
                if not chat:
                    return
                await self.get_chat_admin_ids(chat_id, force_refresh=True)
                try:
                    info = await self.max.get_chat(chat_id)
                    if info.get("title"):
                        chat = self.db.update_chat_fields(chat_id, title=str(info["title"])) or chat
                except Exception:
                    pass
                t, b = render_chat_panel(chat, user, chat_is_pro=self._is_chat_pro(chat))
                await self.max.answer_callback(callback_id, notification="✅ Права и название обновлены", text=t, buttons=b)
                return

        if action == "as" and len(parts) == 2 and _safe_int(parts[1]) is not None:
            chat = await self._require_managed_chat(callback_id, uid, int(parts[1]))
            if chat:
                chat_pro, _ = self._get_chat_pro_context(chat)
                t, b = render_antispam_panel(chat, user, chat_is_pro=chat_pro)
                await self.max.answer_callback(callback_id, text=t, buttons=b)
            return

        if action == "toggle" and len(parts) == 3 and _safe_int(parts[1]) is not None:
            await self._cb_toggle_field(callback_id, user, int(parts[1]), parts[2])
            return

        if action == "cycle" and len(parts) == 3 and _safe_int(parts[1]) is not None:
            await self._cb_cycle_field(callback_id, user, int(parts[1]), parts[2])
            return

        if action == "warns" and len(parts) == 3 and parts[1] == "clear" and _safe_int(parts[2]) is not None:
            chat = await self._require_managed_chat(callback_id, uid, int(parts[2]))
            if chat:
                chat_pro, _ = self._get_chat_pro_context(chat)
                cleared = self.db.clear_chat_warnings(chat.chat_id)
                t, b = render_antispam_panel(chat, user, chat_is_pro=chat_pro)
                await self.max.answer_callback(
                    callback_id,
                    notification=f"🧹 Сброшено предупреждений: {cleared}",
                    text=t,
                    buttons=b,
                )
            return

        if action == "sw":
            await self._cb_stopwords(callback_id, user, parts)
            return

        if action == "dom":
            await self._cb_domains(callback_id, user, parts)
            return

        if action == "wc":
            await self._cb_welcome(callback_id, user, parts)
            return

        if action == "ac":
            await self._cb_autocomment(callback_id, user, parts)
            return

        if action == "gw":
            await self._cb_giveaways(callback_id, user, parts)
            return

        if action == "gw_wiz":
            await self._cb_gw_wizard(callback_id, user, parts)
            return

        if action in {"posts", "post", "post_wiz"}:
            await self._cb_posts(callback_id, user, parts)
            return

        if action == "billing":
            await self._cb_billing(callback_id, user, parts)
            return

        await self.max.answer_callback(callback_id, notification="Команда не распознана.")

    async def _require_managed_chat(self, callback_id: str, user_id: int, chat_id: int) -> Optional[ChatSettings]:
        chat = self.db.get_chat(chat_id)
        if not chat or not chat.active:
            await self.max.answer_callback(callback_id, notification="⚠️ Площадка не найдена или бот удалён из неё.")
            return None
        if not await self.can_manage_chat(user_id, chat):
            await self.max.answer_callback(callback_id, notification="⛔ У вас нет прав администратора на этой площадке.")
            return None
        return chat

    async def _complete_manual_bind(self, chat_id: int, msg_chat_type: str, mid: str, bind_uid: int) -> None:
        if mid:
            await self.max.enqueue_delete(chat_id, mid)

        title = ""
        chat_type = "channel" if msg_chat_type == "channel" else "chat"
        try:
            info = await self.max.get_chat(chat_id) or {}
            if info.get("title"):
                title = str(info["title"])
            if info.get("type") in {"channel", "chat"}:
                chat_type = str(info["type"])
        except Exception as exc:
            logger.warning("get_chat failed on manual bind chat=%s: %s", chat_id, exc)

        existing = self.db.get_chat(chat_id)
        if not title and existing:
            title = existing.title
        preserve_owner = bool(existing and existing.owner_user_id)
        user = self.db.upsert_user(bind_uid, "", "")

        over_limit = False
        if not preserve_owner:
            active_cnt = self.db.count_user_active_chats(bind_uid)
            if (not existing or not existing.active or existing.owner_user_id != bind_uid) and active_cnt >= user.limits["max_chats"]:
                over_limit = True

        chat = self.db.register_chat(
            chat_id,
            title or "Без названия",
            chat_type,
            bind_uid,
            preserve_existing_owner=preserve_owner,
        )
        if over_limit:
            chat = self.db.update_chat_fields(chat_id, antispam_enabled=False) or chat

        # Ensure bound admin can see & manage the chat even if MAX returns 403 on /members/admins
        existing_mgrs = self.db.get_chat_manager_ids(chat_id)
        if existing_mgrs or (chat.owner_user_id and chat.owner_user_id != bind_uid):
            if chat.owner_user_id:
                self.db.add_chat_manager(chat_id, chat.owner_user_id)
            self.db.add_chat_manager(chat_id, bind_uid)

        kind = "канал" if chat.chat_type == "channel" else "группу"
        msg = (
            f"✅ <b>Готово!</b> Вы привязали {kind} <b>{esc(chat.title)}</b>.\n\n"
            "Площадка теперь отображается в разделе «💬 Чаты и каналы»."
        )
        if over_limit:
            msg += (
                f"\n\n⚠️ Достигнут лимит бесплатного тарифа ({user.limits['max_chats']} площадка) — "
                "антиспам на новой площадке поставлен на паузу."
            )
        btns = [
            [cb_button("⚙️ Настроить площадку", f"chat:{chat_id}", intent="positive")],
            [cb_button("💬 Все чаты и каналы", "chats:list")],
        ]
        try:
            await self.max.send_message(msg, user_id=bind_uid, buttons=btns)
        except Exception as exc:
            logger.warning("Could not DM user %s after manual bind chat=%s: %s", bind_uid, chat_id, exc)

    async def _cb_sync_user_chats(self, callback_id: str, user: UserRecord) -> None:
        uid = user.user_id
        candidate_map: Dict[int, Dict[str, Any]] = {}

        try:
            remote_chats = await self.max.get_chats(count=100)
        except Exception as exc:
            logger.warning("sync get_chats failed: %s", exc)
            remote_chats = []

        for rc in remote_chats:
            if not isinstance(rc, dict):
                continue
            cid = _safe_int(rc.get("chat_id")) or 0
            ctype = str(rc.get("type") or "")
            status = str(rc.get("status") or "active")
            if cid and ctype in {"chat", "channel"} and status != "removed":
                candidate_map[cid] = rc

        for orphan in self.db.get_unowned_active_chats():
            if orphan.chat_id not in candidate_map:
                try:
                    info = await self.max.get_chat(orphan.chat_id) or {}
                    candidate_map[orphan.chat_id] = info
                except Exception:
                    candidate_map[orphan.chat_id] = {"chat_id": orphan.chat_id, "title": orphan.title, "type": orphan.chat_type}

        linked = 0
        for cid, info in candidate_map.items():
            owner_id = _safe_int(info.get("owner_id")) or 0
            title = str(info.get("title") or "").strip() or "Без названия"
            ctype = "channel" if str(info.get("type") or "") == "channel" else "chat"

            is_owner = (owner_id == uid)
            is_admin = False
            admins_raw = await self.max.get_chat_admins(cid)
            admin_ids: Set[int] = set()
            if isinstance(admins_raw, list):
                for a in admins_raw:
                    if isinstance(a, dict):
                        aid = _safe_int(a.get("user_id")) or 0
                        if aid:
                            admin_ids.add(aid)
                            if aid == uid:
                                is_admin = True
                                if a.get("is_owner") or a.get("is_creator"):
                                    is_owner = True
            if admin_ids:
                now_m = time.monotonic()
                self._admins_cache[cid] = (now_m + _ADMIN_CACHE_TTL, now_m, admin_ids)
                self.db.sync_chat_managers(cid, list(admin_ids))

            if is_owner or is_admin:
                existing = self.db.get_chat(cid)
                had_access = bool(existing and existing.active and existing.owner_user_id == uid)
                preserve = bool(existing and existing.owner_user_id and not is_owner)
                self.db.register_chat(cid, title, ctype, uid, preserve_existing_owner=preserve)
                if not had_access:
                    linked += 1

        chats = self.db.get_user_chats(uid)
        t, b = render_chats_list(user, chats, page=0)
        if linked > 0:
            note = f"✅ Найдено и подключено площадок: {linked}"
        else:
            note = "Новых площадок не найдено. Для канала используйте «🔗 Привязать канал»."
        await self.max.answer_callback(callback_id, notification=note, text=t, buttons=b)

    async def _cb_open_chat(self, callback_id: str, user: UserRecord, chat_id: int) -> None:
        chat = await self._require_managed_chat(callback_id, user.user_id, chat_id)
        if not chat:
            return
        t, b = render_chat_panel(chat, user, chat_is_pro=self._is_chat_pro(chat))
        await self.max.answer_callback(callback_id, text=t, buttons=b)

    async def _cb_toggle_field(self, callback_id: str, user: UserRecord, chat_id: int, field_name: str) -> None:
        chat = await self._require_managed_chat(callback_id, user.user_id, chat_id)
        if not chat:
            return

        allowed = {
            "antispam_enabled",
            "block_links",
            "block_bots_invites",
            "block_forwards",
            "flood_enabled",
            "moderate_comments",
            "welcome_enabled",
            "captcha_enabled",
            "auto_comment_enabled",
            "hide_branding",
        }
        if field_name not in allowed:
            await self.max.answer_callback(callback_id, notification="Неизвестная настройка.")
            return

        current_val = bool(getattr(chat, field_name))
        new_val = not current_val
        chat_pro, chat_limits = self._get_chat_pro_context(chat)

        pro_only = {
            "moderate_comments": "Модерация комментариев в каналах",
            "auto_comment_enabled": "Автокомментарий под постами",
            "hide_branding": "Скрытие подписи бота",
        }
        if field_name in pro_only and new_val and not chat_pro:
            await self.max.answer_callback(
                callback_id,
                notification=f"🔒 {pro_only[field_name]} требует тариф Pro у владельца площадки.",
            )
            return

        if field_name == "auto_comment_enabled" and new_val and not chat.auto_comment_text.strip():
            await self.max.answer_callback(
                callback_id,
                notification="Сначала задайте текст автокомментария кнопкой «Задать текст».",
            )
            return

        if field_name == "antispam_enabled" and new_val and not chat_pro:
            owner_id = chat.owner_user_id or user.user_id
            enabled_others = [
                c for c in self.db.get_user_chats(owner_id)
                if c.owner_user_id == owner_id and c.chat_id != chat_id and c.antispam_enabled
            ]
            if len(enabled_others) >= chat_limits["max_chats"]:
                await self.max.answer_callback(
                    callback_id,
                    notification=f"🔒 На Бесплатном тарифе защита работает в {chat_limits['max_chats']} чате. Оформите Pro.",
                )
                return

        chat = self.db.update_chat_fields(chat_id, **{field_name: new_val}) or chat

        if field_name in {"welcome_enabled", "captcha_enabled"}:
            t, b = render_welcome_panel(chat)
        elif field_name == "auto_comment_enabled":
            t, b = render_autocomment_panel(chat, user, chat_is_pro=chat_pro)
        elif field_name == "hide_branding":
            t, b = render_chat_panel(chat, user, chat_is_pro=self._is_chat_pro(chat))
        else:
            t, b = render_antispam_panel(chat, user, chat_is_pro=chat_pro)

        await self.max.answer_callback(callback_id, notification="✅ Сохранено", text=t, buttons=b)

    async def _cb_cycle_field(self, callback_id: str, user: UserRecord, chat_id: int, field_name: str) -> None:
        chat = await self._require_managed_chat(callback_id, user.user_id, chat_id)
        if not chat:
            return
        chat_pro, _ = self._get_chat_pro_context(chat)
        if field_name == "warn_limit":
            options = [1, 2, 3, 5]
            nxt = options[(options.index(chat.warn_limit) + 1) % len(options)] if chat.warn_limit in options else 3
            chat = self.db.update_chat_fields(chat_id, warn_limit=nxt) or chat
            t, b = render_antispam_panel(chat, user, chat_is_pro=chat_pro)
            await self.max.answer_callback(callback_id, notification=f"Варнов до бана: {nxt}", text=t, buttons=b)
        elif field_name == "flood_preset":
            presets = [(3, 10), (5, 10), (8, 10), (10, 15)]
            cur = (chat.flood_max_msgs, chat.flood_window_sec)
            nxt = presets[(presets.index(cur) + 1) % len(presets)] if cur in presets else (5, 10)
            chat = self.db.update_chat_fields(chat_id, flood_max_msgs=nxt[0], flood_window_sec=nxt[1]) or chat
            t, b = render_antispam_panel(chat, user, chat_is_pro=chat_pro)
            await self.max.answer_callback(callback_id, notification=f"Антифлуд: {nxt[0]} сообщ. / {nxt[1]}с", text=t, buttons=b)
        elif field_name == "captcha_timeout":
            options = [120, 300, 600]
            nxt = options[(options.index(chat.captcha_timeout_sec) + 1) % len(options)] if chat.captcha_timeout_sec in options else 300
            chat = self.db.update_chat_fields(chat_id, captcha_timeout_sec=nxt) or chat
            t, b = render_welcome_panel(chat)
            await self.max.answer_callback(callback_id, notification=f"Таймаут капчи: {nxt // 60} мин.", text=t, buttons=b)
        else:
            await self.max.answer_callback(callback_id, notification="Неизвестный параметр.")

    async def _cb_stopwords(self, callback_id: str, user: UserRecord, parts: List[str]) -> None:
        if len(parts) == 2 and _safe_int(parts[1]) is not None:
            chat = await self._require_managed_chat(callback_id, user.user_id, int(parts[1]))
            if chat:
                chat_pro, _ = self._get_chat_pro_context(chat)
                t, b = render_stopwords_panel(chat, user, chat_is_pro=chat_pro)
                await self.max.answer_callback(callback_id, text=t, buttons=b)
            return
        if len(parts) == 4 and parts[1] in {"page", "view"} and _safe_int(parts[2]) is not None:
            sub, chat_id = parts[1], int(parts[2])
            page = int(parts[3]) if parts[3].isdigit() else 0
            chat = await self._require_managed_chat(callback_id, user.user_id, chat_id)
            if not chat:
                return
            if sub == "page":
                chat_pro, _ = self._get_chat_pro_context(chat)
                t, b = render_stopwords_panel(chat, user, chat_is_pro=chat_pro, page=page)
            else:
                t, b = render_stopwords_full_list(chat, page=page)
            await self.max.answer_callback(callback_id, text=t, buttons=b)
            return
        if len(parts) == 3 and _safe_int(parts[2]) is not None:
            sub, chat_id = parts[1], int(parts[2])
            chat = await self._require_managed_chat(callback_id, user.user_id, chat_id)
            if not chat:
                return
            if sub == "add":
                self.db.set_fsm(user.user_id, "sw_add", {"chat_id": chat_id})
                await self.max.answer_callback(
                    callback_id,
                    text=(
                        f"📝 <b>Добавление стоп-слов • {esc(chat.title)}</b>\n\n"
                        "Отправьте слова или фразы через запятую или с новой строки.\n"
                        "<i>Пример: казино, ставки, криптосигналы</i>"
                    ),
                    buttons=render_cancel_keyboard(f"sw:{chat_id}"),
                )
                return
            if sub == "pack":
                chat_pro, chat_limits = self._get_chat_pro_context(chat)
                max_sw = chat_limits["max_stopwords"]
                merged = list(dict.fromkeys(chat.stopwords + DEFAULT_SPAM_PACK))[:max_sw]
                chat = self.db.update_chat_fields(chat_id, stopwords=merged) or chat
                t, b = render_stopwords_panel(chat, user, chat_is_pro=chat_pro)
                await self.max.answer_callback(callback_id, notification="📦 Базовый спам-пак добавлен", text=t, buttons=b)
                return
            if sub == "del":
                if not chat.stopwords:
                    await self.max.answer_callback(callback_id, notification="Список стоп-слов уже пуст.")
                    return
                self.db.set_fsm(user.user_id, "sw_del", {"chat_id": chat_id})
                preview_words = ", ".join(f"<code>{esc(w)}</code>" for w in chat.stopwords[:40])
                more = f"\n<i>…и ещё {len(chat.stopwords) - 40} (см. «📋 Весь список»)</i>" if len(chat.stopwords) > 40 else ""
                await self.max.answer_callback(
                    callback_id,
                    text=(
                        f"➖ <b>Удаление стоп-слов • {esc(chat.title)}</b>\n\n"
                        f"<b>Сейчас в списке ({len(chat.stopwords)}):</b>\n{preview_words}{more}\n\n"
                        "Отправьте слова, которые нужно убрать из списка (через запятую или с новой строки):"
                    ),
                    buttons=render_cancel_keyboard(f"sw:{chat_id}"),
                )
                return
            if sub == "clear_ask":
                if not chat.stopwords:
                    await self.max.answer_callback(callback_id, notification="Список стоп-слов уже пуст.")
                    return
                await self.max.answer_callback(
                    callback_id,
                    text=(
                        f"⚠️ <b>Подтверждение очистки • {esc(chat.title)}</b>\n\n"
                        f"Вы действительно хотите удалить все <b>{len(chat.stopwords)}</b> стоп-слов?"
                    ),
                    buttons=[
                        [cb_button("✅ Да, очистить", f"sw:clear:{chat_id}", intent="negative")],
                        [cb_button("❌ Отмена", f"sw:{chat_id}")],
                    ],
                )
                return
            if sub == "clear":
                chat_pro, _ = self._get_chat_pro_context(chat)
                chat = self.db.update_chat_fields(chat_id, stopwords=[]) or chat
                t, b = render_stopwords_panel(chat, user, chat_is_pro=chat_pro)
                await self.max.answer_callback(callback_id, notification="🗑 Список стоп-слов очищен", text=t, buttons=b)
                return
        await self.max.answer_callback(callback_id, notification="Неизвестная команда.")

    async def _cb_domains(self, callback_id: str, user: UserRecord, parts: List[str]) -> None:
        if len(parts) == 2 and _safe_int(parts[1]) is not None:
            chat = await self._require_managed_chat(callback_id, user.user_id, int(parts[1]))
            if chat:
                chat_pro, _ = self._get_chat_pro_context(chat)
                t, b = render_domains_panel(chat, user, chat_is_pro=chat_pro)
                await self.max.answer_callback(callback_id, text=t, buttons=b)
            return
        if len(parts) == 3 and _safe_int(parts[2]) is not None:
            sub, chat_id = parts[1], int(parts[2])
            chat = await self._require_managed_chat(callback_id, user.user_id, chat_id)
            if not chat:
                return
            chat_pro, _ = self._get_chat_pro_context(chat)
            if not chat_pro:
                await self.max.answer_callback(callback_id, notification="🔒 Белый список доменов требует тариф Pro у владельца площадки.")
                return
            if sub == "set":
                self.db.set_fsm(user.user_id, "dom_set", {"chat_id": chat_id})
                await self.max.answer_callback(
                    callback_id,
                    text=(
                        f"🌐 <b>Белый список доменов • {esc(chat.title)}</b>\n\n"
                        "Отправьте разрешённые домены через запятую.\n"
                        "<i>Пример: max.ru, vk.com, youtube.com, ozon.ru</i>"
                    ),
                    buttons=render_cancel_keyboard(f"dom:{chat_id}"),
                )
                return
            if sub == "reset":
                chat = self.db.update_chat_fields(chat_id, allowed_domains=["max.ru"]) or chat
                t, b = render_domains_panel(chat, user, chat_is_pro=chat_pro)
                await self.max.answer_callback(callback_id, notification="♻️ Сброшено на max.ru", text=t, buttons=b)
                return
        await self.max.answer_callback(callback_id, notification="Неизвестная команда.")

    async def _cb_welcome(self, callback_id: str, user: UserRecord, parts: List[str]) -> None:
        if len(parts) == 2 and _safe_int(parts[1]) is not None:
            chat = await self._require_managed_chat(callback_id, user.user_id, int(parts[1]))
            if chat:
                t, b = render_welcome_panel(chat)
                await self.max.answer_callback(callback_id, text=t, buttons=b)
            return
        if len(parts) == 3 and parts[1] == "text" and _safe_int(parts[2]) is not None:
            chat_id = int(parts[2])
            chat = await self._require_managed_chat(callback_id, user.user_id, chat_id)
            if not chat:
                return
            self.db.set_fsm(user.user_id, "wc_text", {"chat_id": chat_id})
            await self.max.answer_callback(
                callback_id,
                text=(
                    f"✏️ <b>Текст приветствия • {esc(chat.title)}</b>\n\n"
                    "Отправьте новый текст. Используйте <code>{name}</code> для имени новичка."
                ),
                buttons=render_cancel_keyboard(f"wc:{chat_id}"),
            )
            return
        await self.max.answer_callback(callback_id, notification="Неизвестная команда.")

    async def _cb_autocomment(self, callback_id: str, user: UserRecord, parts: List[str]) -> None:
        if len(parts) == 2 and _safe_int(parts[1]) is not None:
            chat = await self._require_managed_chat(callback_id, user.user_id, int(parts[1]))
            if chat:
                chat_pro, _ = self._get_chat_pro_context(chat)
                t, b = render_autocomment_panel(chat, user, chat_is_pro=chat_pro)
                await self.max.answer_callback(callback_id, text=t, buttons=b)
            return
        if len(parts) == 3 and parts[1] == "text" and _safe_int(parts[2]) is not None:
            chat_id = int(parts[2])
            chat = await self._require_managed_chat(callback_id, user.user_id, chat_id)
            if not chat:
                return
            chat_pro, _ = self._get_chat_pro_context(chat)
            if not chat_pro:
                await self.max.answer_callback(callback_id, notification="🔒 Автокомментарий требует тариф Pro у владельца площадки.")
                return
            self.db.set_fsm(user.user_id, "ac_text", {"chat_id": chat_id})
            await self.max.answer_callback(
                callback_id,
                text=(
                    f"💬 <b>Текст автокомментария • {esc(chat.title)}</b>\n\n"
                    "Отправьте текст, который бот будет автоматически оставлять под каждым новым постом канала:"
                ),
                buttons=render_cancel_keyboard(f"ac:{chat_id}"),
            )
            return
        await self.max.answer_callback(callback_id, notification="Неизвестная команда.")

    # =========================================================================
    # Captcha Verification Callback
    # =========================================================================

    async def _cb_captcha(self, callback_id: str, payload: str, clicker_id: int) -> None:
        parts = payload.split(":")
        if len(parts) != 3 or _safe_int(parts[1]) is None or _safe_int(parts[2]) is None:
            await self.max.answer_callback(callback_id, notification="Некорректная кнопка.")
            return
        chat_id, target_uid = int(parts[1]), int(parts[2])
        if clicker_id != target_uid:
            await self.max.answer_callback(
                callback_id,
                notification="⛔ Эта кнопка предназначена для другого участника.",
            )
            return
        rec = self.db.delete_captcha(chat_id, target_uid)
        if not rec:
            await self.max.answer_callback(callback_id, notification="Проверка уже пройдена.")
            return
        if rec.get("message_id"):
            await self.max.enqueue_delete(chat_id, str(rec["message_id"]))
        await self.max.answer_callback(callback_id, notification="✅ Проверка пройдена! Добро пожаловать в чат.")
        chat = self.db.get_chat(chat_id)
        if chat and chat.welcome_enabled:
            await self._send_welcome_message(chat, str(rec.get("user_name") or "участник"))

    # =========================================================================
    # Giveaways (Wizard, Public Join, Finish, Reroll)
    # =========================================================================

    async def _cb_giveaways(self, callback_id: str, user: UserRecord, parts: List[str]) -> None:
        uid = user.user_id
        sub = parts[1] if len(parts) > 1 else "list"

        if sub == "list":
            self.db.clear_fsm(uid)
            page = int(parts[2]) if len(parts) >= 3 and parts[2].isdigit() else 0
            chats = self.db.get_user_chats(uid)
            chat_ids = [c.chat_id for c in chats]
            gws = self.db.list_accessible_giveaways(uid, chat_ids=chat_ids, limit=100)
            max_active = PRO_LIMITS["max_active_giveaways"] if (user.is_pro or self._user_has_any_pro_chat(chats)) else user.limits["max_active_giveaways"]
            t, b = render_giveaways_list(
                user, gws, chats, self.settings.timezone_offset_hours, page=page, max_active_override=max_active
            )
            await self.max.answer_callback(callback_id, text=t, buttons=b)
            return

        if sub == "pick_chat":
            page = int(parts[2]) if len(parts) >= 3 and parts[2].isdigit() else 0
            chats = self.db.get_user_chats(uid)
            max_active = PRO_LIMITS["max_active_giveaways"] if (user.is_pro or self._user_has_any_pro_chat(chats)) else user.limits["max_active_giveaways"]
            if self.db.count_active_giveaways(uid) >= max_active:
                await self.max.answer_callback(
                    callback_id,
                    notification=f"🔒 Лимит активных розыгрышей ({max_active}). Оформите Pro.",
                )
                return
            t, b = render_pick_chat(
                chats, "gw:new", "🎁 Новый розыгрыш", "gw:list", page=page, pager_prefix="gw:pick_chat"
            )
            await self.max.answer_callback(callback_id, text=t, buttons=b)
            return

        if sub == "new" and len(parts) == 3 and _safe_int(parts[2]) is not None:
            chat = await self._require_managed_chat(callback_id, uid, int(parts[2]))
            if not chat:
                return
            _, chat_limits = self._get_chat_pro_context(chat)
            max_active = max(user.limits["max_active_giveaways"], chat_limits["max_active_giveaways"])
            if self.db.count_chat_active_giveaways(chat.chat_id) >= chat_limits["max_active_giveaways"] and self.db.count_active_giveaways(uid) >= max_active:
                await self.max.answer_callback(
                    callback_id,
                    notification=f"🔒 Лимит активных розыгрышей ({max_active}). Оформите Pro.",
                )
                return
            if not self._is_chat_pro(chat) and self.db.count_active_giveaways(uid) >= user.limits["max_active_giveaways"]:
                await self.max.answer_callback(
                    callback_id,
                    notification=f"🔒 Лимит активных розыгрышей ({user.limits['max_active_giveaways']}). Оформите Pro.",
                )
                return
            self.db.set_fsm(uid, "gw_title", {"chat_id": chat.chat_id, "chat_title": chat.title})
            await self.max.answer_callback(
                callback_id,
                text=(
                    f"🎁 <b>Новый розыгрыш • {esc(chat.title)}</b>\n\n"
                    "<b>Шаг 1 из 5:</b> Напишите название розыгрыша или главный приз.\n"
                    "<i>Пример: Сертификат Ozon на 5 000 ₽</i>"
                ),
                buttons=render_cancel_keyboard("gw:list"),
            )
            return

        if sub in {"view", "finish", "cancel_ask", "cancel", "reroll"} and len(parts) == 3 and parts[2].isdigit():
            gid = int(parts[2])
            gw = self.db.get_giveaway(gid)
            if not gw:
                await self.max.answer_callback(callback_id, notification="Розыгрыш не найден.")
                return
            chat = self.db.get_chat(gw.chat_id)
            allowed = gw.owner_user_id == uid or self.is_bot_owner(uid) or (chat and await self.can_manage_chat(uid, chat))
            if not allowed:
                await self.max.answer_callback(callback_id, notification="⛔ Нет доступа к этому розыгрышу.")
                return
            chat_title = chat.title if chat else f"ID {gw.chat_id}"

            if sub == "view":
                t, b = render_giveaway_admin_detail(gw, chat_title, self.settings.timezone_offset_hours)
                await self.max.answer_callback(callback_id, text=t, buttons=b)
                return

            if sub == "finish":
                if gw.status != "active":
                    await self.max.answer_callback(callback_id, notification="Розыгрыш уже завершён.")
                    return
                await self.finish_giveaway(gid, notify_owner=False)
                gw = self.db.get_giveaway(gid) or gw
                t, b = render_giveaway_admin_detail(gw, chat_title, self.settings.timezone_offset_hours)
                await self.max.answer_callback(callback_id, notification="🏁 Итоги подведены и опубликованы!", text=t, buttons=b)
                return

            if sub == "cancel_ask":
                if gw.status != "active":
                    await self.max.answer_callback(callback_id, notification="Розыгрыш уже не активен.")
                    return
                await self.max.answer_callback(
                    callback_id,
                    text=(
                        f"⚠️ <b>Отменить розыгрыш #{gw.id}?</b>\n\n"
                        f"• Приз: <b>{esc(gw.title)}</b>\n"
                        f"• Уже записалось участников: <b>{gw.participants_count}</b>\n\n"
                        "Пост в чате будет отредактирован, кнопка участия исчезнет."
                    ),
                    buttons=[
                        [cb_button("❌ Да, отменить", f"gw:cancel:{gw.id}", intent="negative")],
                        [cb_button("⬅️ Вернуться", f"gw:view:{gw.id}")],
                    ],
                )
                return

            if sub == "cancel":
                if self.db.finish_giveaway(gid, [], status="cancelled"):
                    if gw.message_id:
                        try:
                            await self.max.edit_message(
                                gw.message_id,
                                f"❌ <b>Розыгрыш «{esc(gw.title)}» отменён администратором.</b>",
                                buttons=[],
                            )
                        except Exception:
                            pass
                gw = self.db.get_giveaway(gid) or gw
                t, b = render_giveaway_admin_detail(gw, chat_title, self.settings.timezone_offset_hours)
                await self.max.answer_callback(callback_id, notification="❌ Розыгрыш отменён", text=t, buttons=b)
                return

            if sub == "reroll":
                winners = await self._reroll_giveaway_winners(gw)
                gw = self.db.get_giveaway(gid) or gw
                t, b = render_giveaway_admin_detail(gw, chat_title, self.settings.timezone_offset_hours)
                note = "🎲 Выбраны новые победители!" if winners else "Нет других подходящих участников."
                await self.max.answer_callback(callback_id, notification=note, text=t, buttons=b)
                return

        await self.max.answer_callback(callback_id, notification="Неизвестная команда.")

    @staticmethod
    def _gw_winners_buttons() -> List[List[Dict[str, Any]]]:
        return [
            [cb_button("1", "gw_wiz:win:1"), cb_button("2", "gw_wiz:win:2"), cb_button("3", "gw_wiz:win:3"), cb_button("5", "gw_wiz:win:5")],
            [cb_button("❌ Отмена", "fsm:cancel:gw:list")],
        ]

    @staticmethod
    def _gw_duration_buttons() -> List[List[Dict[str, Any]]]:
        return [
            [cb_button("⏱ 1 час", "gw_wiz:dur:3600"), cb_button("⏱ 6 часов", "gw_wiz:dur:21600")],
            [cb_button("📅 24 часа", "gw_wiz:dur:86400"), cb_button("📅 3 дня", "gw_wiz:dur:259200"), cb_button("📅 7 дней", "gw_wiz:dur:604800")],
            [cb_button("❌ Отмена", "fsm:cancel:gw:list")],
        ]

    async def _prompt_gw_winners(self, uid: int, callback_id: Optional[str] = None) -> None:
        text = "🏆 <b>Шаг 3 из 5: Сколько будет победителей?</b>\n\nВыберите кнопкой или введите число (1–50):"
        btns = self._gw_winners_buttons()
        if callback_id:
            await self.max.answer_callback(callback_id, text=text, buttons=btns)
        else:
            await self.max.send_message(text, user_id=uid, buttons=btns)

    async def _prompt_gw_end(self, uid: int, callback_id: Optional[str] = None) -> None:
        text = (
            "⏰ <b>Шаг 4 из 5: Когда подвести итоги?</b>\n\n"
            "Выберите длительность кнопкой или отправьте точную дату в формате "
            "<code>ДД.ММ.ГГГГ ЧЧ:ММ</code> (например: <code>31.12.2026 20:00</code>):"
        )
        btns = self._gw_duration_buttons()
        if callback_id:
            await self.max.answer_callback(callback_id, text=text, buttons=btns)
        else:
            await self.max.send_message(text, user_id=uid, buttons=btns)

    async def _prompt_gw_confirm(self, uid: int, data: Dict[str, Any], callback_id: Optional[str] = None) -> None:
        req = bool(data.get("require_subscription", True))
        text = (
            "✅ <b>Шаг 5 из 5: Проверьте параметры розыгрыша</b>\n\n"
            f"• Площадка: <b>{esc(data.get('chat_title', ''))}</b>\n"
            f"• Приз: <b>{esc(data.get('title', ''))}</b>\n"
            f"• Описание: {esc(data.get('description') or '—')}\n"
            f"• Победителей: <b>{data.get('winners_count', 1)}</b>\n"
            f"• Итоги: <b>{fmt_dt(int(data.get('ends_at', 0)), self.settings.timezone_offset_hours)}</b>\n"
            f"• Проверка подписки: {'🟢 Включена' if req else '🔴 Выключена'}"
        )
        btns = [
            [cb_button(f"Проверка подписки: {'✅ Да' if req else '❌ Нет'}", "gw_wiz:toggle_sub")],
            [cb_button("🚀 Опубликовать розыгрыш", "gw_wiz:publish", intent="positive")],
            [cb_button("❌ Отмена", "fsm:cancel:gw:list")],
        ]
        if callback_id:
            await self.max.answer_callback(callback_id, text=text, buttons=btns)
        else:
            await self.max.send_message(text, user_id=uid, buttons=btns)

    async def _cb_gw_wizard(self, callback_id: str, user: UserRecord, parts: List[str]) -> None:
        uid = user.user_id
        fsm = self.db.get_fsm(uid)
        if not fsm:
            await self.max.answer_callback(callback_id, notification="Сессия создания истекла. Начните заново.")
            return
        _, data = fsm
        sub = parts[1] if len(parts) > 1 else ""

        if sub == "skip_desc":
            data["description"] = ""
            self.db.set_fsm(uid, "gw_winners", data)
            await self._prompt_gw_winners(uid, callback_id=callback_id)
            return

        if sub == "win" and len(parts) == 3 and parts[2].isdigit():
            data["winners_count"] = max(1, min(50, int(parts[2])))
            self.db.set_fsm(uid, "gw_end", data)
            await self._prompt_gw_end(uid, callback_id=callback_id)
            return

        if sub == "dur" and len(parts) == 3 and parts[2].isdigit():
            data["ends_at"] = now_ts() + int(parts[2])
            data.setdefault("require_subscription", True)
            self.db.set_fsm(uid, "gw_confirm", data)
            await self._prompt_gw_confirm(uid, data, callback_id=callback_id)
            return

        if sub == "toggle_sub":
            data["require_subscription"] = not bool(data.get("require_subscription", True))
            self.db.set_fsm(uid, "gw_confirm", data)
            await self._prompt_gw_confirm(uid, data, callback_id=callback_id)
            return

        if sub == "publish":
            ends_at = int(data.get("ends_at") or 0)
            if ends_at <= now_ts() + 60:
                self.db.set_fsm(uid, "gw_end", data)
                await self.max.answer_callback(
                    callback_id,
                    notification="⏰ Время окончания уже прошло — выберите новое!",
                    text=(
                        "⏰ <b>Выбранное время окончания розыгрыша уже прошло.</b>\n\n"
                        "Выберите новую длительность кнопкой или отправьте дату <code>ДД.ММ.ГГГГ ЧЧ:ММ</code>:"
                    ),
                    buttons=self._gw_duration_buttons(),
                )
                return

            # Atomically claim FSM state so concurrent double-taps cannot publish twice
            popped = self.db.pop_fsm(uid, expected_state="gw_confirm")
            if not popped:
                await self.max.answer_callback(callback_id, notification="Публикация уже выполняется или завершена.")
                return
            _, pub_data = popped

            chat_id = int(pub_data["chat_id"])
            chat = await self._require_managed_chat(callback_id, uid, chat_id)
            if not chat:
                return

            chat_pro, chat_limits = self._get_chat_pro_context(chat)
            max_active = max(user.limits["max_active_giveaways"], chat_limits["max_active_giveaways"])
            if self.db.count_active_giveaways(uid) >= max_active:
                await self.max.answer_callback(
                    callback_id,
                    notification=f"🔒 Достигнут лимит активных розыгрышей ({max_active}). Оформите Pro.",
                )
                return

            gw = self.db.create_giveaway(
                chat_id=chat_id,
                owner_user_id=uid,
                title=str(pub_data.get("title", "Розыгрыш")),
                description=str(pub_data.get("description", "")),
                winners_count=int(pub_data.get("winners_count", 1)),
                require_subscription=bool(pub_data.get("require_subscription", True)),
                ends_at=int(pub_data.get("ends_at", now_ts() + 3600)),
            )
            hide_brand = bool(chat.hide_branding and chat_pro)
            pub_text, pub_btns = render_giveaway_public_post(
                gw, self.settings.timezone_offset_hours, self.settings.bot_brand_name, hide_branding=hide_brand
            )
            try:
                resp = await self.max.send_message(pub_text, chat_id=chat_id, buttons=pub_btns)
                mid = _extract_message_id(resp)
                self.db.set_giveaway_message_id(gw.id, mid)
                gw.message_id = mid
            except Exception as exc:
                self.db.finish_giveaway(gw.id, [], status="cancelled")
                await self.max.answer_callback(
                    callback_id,
                    text=(
                        f"❌ Не удалось опубликовать розыгрыш в <b>{esc(chat.title)}</b>.\n"
                        f"Проверьте, что у бота есть права на отправку сообщений.\n<i>Детали: {esc(exc)}</i>"
                    ),
                    buttons=[[cb_button("⬅️ К розыгрышам", "gw:list")]],
                )
                return

            t, b = render_giveaway_admin_detail(gw, chat.title, self.settings.timezone_offset_hours)
            await self.max.answer_callback(callback_id, notification="🚀 Розыгрыш опубликован!", text=t, buttons=b)

    async def _cb_giveaway_join(
        self,
        callback_id: str,
        payload: str,
        user_id: int,
        name: str,
        username: str,
    ) -> None:
        parts = payload.split(":")
        if len(parts) != 2 or not parts[1].isdigit():
            await self.max.answer_callback(callback_id, notification="Некорректный розыгрыш.")
            return
        gid = int(parts[1])
        gw = self.db.get_giveaway(gid)
        if not gw or gw.status != "active":
            await self.max.answer_callback(callback_id, notification="🏁 Этот розыгрыш уже завершён.")
            return
        if gw.ends_at <= now_ts():
            await self.max.answer_callback(callback_id, notification="⏰ Приём заявок окончен, подводим итоги!")
            return

        if gw.require_subscription:
            is_member = await self.max.is_chat_member(gw.chat_id, user_id)
            if not is_member:
                await self.max.answer_callback(
                    callback_id,
                    notification="❗ Сначала подпишитесь на этот чат/канал, затем нажмите кнопку ещё раз.",
                )
                return

        chat = self.db.get_chat(gw.chat_id)
        chat_limits = (PRO_LIMITS if (chat and self._is_chat_pro(chat)) else FREE_LIMITS)
        creator = self.db.get_user(gw.owner_user_id)
        creator_cap = creator.limits["max_giveaway_participants"] if creator else FREE_LIMITS["max_giveaway_participants"]
        max_participants = max(creator_cap, chat_limits["max_giveaway_participants"])

        status, total = self.db.add_giveaway_participant(
            gid,
            user_id=user_id,
            user_name=name or f"Участник {user_id}",
            username=username,
            max_participants=max_participants,
        )
        if status == "already_joined":
            await self.max.answer_callback(callback_id, notification=f"✅ Вы уже участвуете! Всего участников: {total}")
            return
        if status == "limit_reached":
            await self.max.answer_callback(
                callback_id,
                notification="⚠️ Достигнут лимит участников для этого розыгрыша.",
            )
            if gid not in self._gw_limit_notified:
                self._gw_limit_notified.add(gid)
                notify_uid = (chat.owner_user_id if chat and chat.owner_user_id else gw.owner_user_id)
                if notify_uid:
                    try:
                        await self.max.send_message(
                            f"🔥 <b>Розыгрыш «{esc(gw.title)}» набрал {max_participants} участников!</b>\n\n"
                            "Это потолок Бесплатного тарифа — новые желающие сейчас не могут записаться. "
                            "Активируйте <b>Pro</b> (или бесплатный пробный период), чтобы мгновенно снять лимит до 100 000 участников.",
                            user_id=notify_uid,
                            buttons=[[cb_button("⭐ Снять лимит (Pro)", "billing:menu", intent="positive")]],
                        )
                    except Exception:
                        pass
            return
        if status != "joined":
            await self.max.answer_callback(callback_id, notification="🏁 Розыгрыш уже не активен.")
            return

        now = time.monotonic()
        last_edit = self._gw_last_edit.get(gid, 0.0)
        if gw.message_id and (now - last_edit) >= _GW_COUNTER_EDIT_COOLDOWN:
            self._gw_last_edit[gid] = now
            self._dirty_giveaways.discard(gid)
            gw.participants_count = total
            chat = self.db.get_chat(gw.chat_id)
            hide_brand = bool(chat and chat.hide_branding and self._is_chat_pro(chat))
            pub_text, pub_btns = render_giveaway_public_post(
                gw, self.settings.timezone_offset_hours, self.settings.bot_brand_name, hide_branding=hide_brand
            )
            await self.max.answer_callback(
                callback_id,
                notification=f"🎉 Вы участвуете! Участников: {total}",
                text=pub_text,
                buttons=pub_btns,
            )
        else:
            if gw.message_id:
                self._dirty_giveaways.add(gid)
            await self.max.answer_callback(
                callback_id,
                notification=f"🎉 Вы участвуете! Участников: {total}",
            )

    async def _pick_valid_winners(
        self,
        gw: GiveawayRecord,
        exclude_ids: Optional[Set[int]] = None,
    ) -> List[Dict[str, Any]]:
        participants = self.db.get_giveaway_participants(gw.id)
        if exclude_ids:
            participants = [p for p in participants if int(p["user_id"]) not in exclude_ids]
        self._sysrand.shuffle(participants)

        winners: List[Dict[str, Any]] = []
        for p in participants:
            if len(winners) >= gw.winners_count:
                break
            if gw.require_subscription:
                still_in = await self.max.is_chat_member(gw.chat_id, int(p["user_id"]))
                if not still_in:
                    continue
            winners.append(
                {
                    "user_id": int(p["user_id"]),
                    "user_name": str(p.get("user_name") or ""),
                    "username": str(p.get("username") or ""),
                }
            )
        return winners

    async def flush_dirty_giveaways(self) -> int:
        """Synchronizes public participant counter on giveaway posts throttled during click spikes."""
        flushed = 0
        for gid in list(self._dirty_giveaways):
            self._dirty_giveaways.discard(gid)
            gw = self.db.get_giveaway(gid)
            if not gw or gw.status != "active" or not gw.message_id:
                continue
            chat = self.db.get_chat(gw.chat_id)
            hide_brand = bool(chat and chat.hide_branding and self._is_chat_pro(chat))
            pub_text, pub_btns = render_giveaway_public_post(
                gw, self.settings.timezone_offset_hours, self.settings.bot_brand_name, hide_branding=hide_brand
            )
            try:
                await self.max.edit_message(gw.message_id, pub_text, buttons=pub_btns)
                self._gw_last_edit[gid] = time.monotonic()
                flushed += 1
            except Exception as exc:
                logger.debug("Failed to flush giveaway #%s counter: %s", gid, exc)
        return flushed

    async def finish_giveaway(self, giveaway_id: int, notify_owner: bool = True) -> bool:
        gw = self.db.get_giveaway(giveaway_id)
        if not gw or gw.status != "active":
            return False

        winners = await self._pick_valid_winners(gw)
        if not self.db.finish_giveaway(giveaway_id, winners, status="finished"):
            return False

        chat = self.db.get_chat(gw.chat_id)
        hide_brand = bool(chat and chat.hide_branding and self._is_chat_pro(chat))
        finished_text = render_giveaway_finished_post(
            gw, winners, self.settings.bot_brand_name, hide_branding=hide_brand
        )

        if gw.message_id:
            try:
                await self.max.edit_message(gw.message_id, finished_text, buttons=[])
            except Exception as exc:
                logger.warning("Failed to edit giveaway #%s post: %s", giveaway_id, exc)

        try:
            await self.max.send_message(finished_text, chat_id=gw.chat_id)
        except Exception as exc:
            logger.warning("Failed to announce giveaway #%s winners: %s", giveaway_id, exc)

        if notify_owner and gw.owner_user_id:
            chat_title = chat.title if chat else f"ID {gw.chat_id}"
            gw_updated = self.db.get_giveaway(giveaway_id) or gw
            t, b = render_giveaway_admin_detail(gw_updated, chat_title, self.settings.timezone_offset_hours)
            try:
                await self.max.send_message("🔔 <b>Розыгрыш автоматически завершён!</b>\n\n" + t, user_id=gw.owner_user_id, buttons=b)
            except Exception:
                pass
        return True

    async def _reroll_giveaway_winners(self, gw: GiveawayRecord) -> List[Dict[str, Any]]:
        prev = json.loads(gw.winners_json or "[]")
        prev_excluded = json.loads(gw.excluded_winners_json or "[]")
        exclude = {int(w["user_id"]) for w in prev if w.get("user_id")} | {int(x) for x in prev_excluded}
        winners = await self._pick_valid_winners(gw, exclude_ids=exclude)
        if not winners:
            return []
        new_excluded = sorted(exclude | {int(w["user_id"]) for w in winners})
        self.db.update_giveaway_winners(gw.id, winners, all_excluded_ids=new_excluded)
        chat = self.db.get_chat(gw.chat_id)
        hide_brand = bool(chat and chat.hide_branding and self._is_chat_pro(chat))
        txt = "🎲 <b>ПЕРЕВЫБОР ПОБЕДИТЕЛЕЙ</b>\n\n" + render_giveaway_finished_post(
            gw, winners, self.settings.bot_brand_name, hide_branding=hide_brand
        )
        try:
            await self.max.send_message(txt, chat_id=gw.chat_id)
        except Exception as exc:
            logger.warning("Failed to publish reroll for giveaway #%s: %s", gw.id, exc)
        return winners

    # =========================================================================
    # Scheduled Posts (Pro)
    # =========================================================================

    @staticmethod
    def _post_time_buttons() -> List[List[Dict[str, Any]]]:
        return [
            [cb_button("⏱ +15 мин", "post_wiz:dur:900"), cb_button("⏱ +1 час", "post_wiz:dur:3600")],
            [cb_button("⏱ +3 часа", "post_wiz:dur:10800"), cb_button("📅 +24 часа", "post_wiz:dur:86400")],
            [cb_button("❌ Отмена", "fsm:cancel:posts:list")],
        ]

    async def _prompt_post_time(self, uid: int, callback_id: Optional[str] = None) -> None:
        tz_label = "МСК" if self.settings.timezone_offset_hours == 3 else f"UTC+{self.settings.timezone_offset_hours}"
        text = (
            "⏰ <b>Шаг 3 из 3: Когда опубликовать пост?</b>\n\n"
            f"Выберите кнопкой, введите относительное время (<code>+2м</code>, <code>+2ч</code>) "
            f"или точную дату по времени <b>{tz_label}</b> в формате <code>ДД.ММ.ГГГГ ЧЧ:ММ</code> "
            "(например: <code>31.12.2026 10:00</code>):"
        )
        btns = self._post_time_buttons()
        if callback_id:
            await self.max.answer_callback(callback_id, text=text, buttons=btns)
        else:
            await self.max.send_message(text, user_id=uid, buttons=btns)

    async def _finalize_scheduled_post(
        self,
        user: UserRecord,
        data: Dict[str, Any],
        publish_at: int,
        callback_id: Optional[str],
    ) -> None:
        chat_id = int(data["chat_id"])
        chat = self.db.get_chat(chat_id)
        if not chat or not chat.active or not self._is_chat_pro(chat):
            msg = "🔒 Для отложенного постинга требуется активный тариф Pro у владельца площадки."
            if callback_id:
                await self.max.answer_callback(callback_id, notification=msg)
            else:
                await self.max.send_message(msg, user_id=user.user_id, buttons=[[cb_button("⭐ Открыть Pro", "billing:menu")]])
            return

        max_posts = PRO_LIMITS["max_scheduled_posts"]
        if self.db.count_pending_scheduled_posts(user.user_id) >= max_posts:
            msg = f"⚠️ Достигнут лимит запланированных постов ({max_posts}). Удалите лишние или дождитесь публикации."
            if callback_id:
                await self.max.answer_callback(callback_id, notification=msg)
            else:
                await self.max.send_message(msg, user_id=user.user_id, buttons=[[cb_button("🗓 К постам", "posts:list")]])
            return

        post = self.db.create_scheduled_post(
            chat_id=chat_id,
            owner_user_id=user.user_id,
            text=str(data["text"]),
            publish_at=publish_at,
            button_text=str(data.get("button_text", "")),
            button_url=str(data.get("button_url", "")),
        )
        chats = self.db.get_user_chats(user.user_id)
        chat_ids = [c.chat_id for c in chats]
        posts = self.db.list_accessible_scheduled_posts(user.user_id, chat_ids=chat_ids, status="pending")
        has_pro = user.is_pro or self._user_has_any_pro_chat(chats)
        t, b = render_scheduled_posts_list(user, posts, chats, self.settings.timezone_offset_hours, has_pro_access=has_pro)
        prefix = f"✅ Пост #{post.id} запланирован на <b>{fmt_dt(publish_at, self.settings.timezone_offset_hours)}</b>.\n\n"
        if callback_id:
            await self.max.answer_callback(callback_id, notification="✅ Пост запланирован!", text=prefix + t, buttons=b)
        else:
            await self.max.send_message(prefix + t, user_id=user.user_id, buttons=b)

    async def _cb_posts(self, callback_id: str, user: UserRecord, parts: List[str]) -> None:
        uid = user.user_id
        action = parts[0]
        sub = parts[1] if len(parts) > 1 else "list"

        if action == "posts" and sub == "list":
            self.db.clear_fsm(uid)
            page = int(parts[2]) if len(parts) >= 3 and parts[2].isdigit() else 0
            chats = self.db.get_user_chats(uid)
            chat_ids = [c.chat_id for c in chats]
            posts = self.db.list_accessible_scheduled_posts(uid, chat_ids=chat_ids, status="pending")
            has_pro = user.is_pro or self._user_has_any_pro_chat(chats)
            t, b = render_scheduled_posts_list(
                user, posts, chats, self.settings.timezone_offset_hours, page=page, has_pro_access=has_pro
            )
            await self.max.answer_callback(callback_id, text=t, buttons=b)
            return

        if action == "post":
            if sub == "pick_chat":
                page = int(parts[2]) if len(parts) >= 3 and parts[2].isdigit() else 0
                chats = [c for c in self.db.get_user_chats(uid) if self._is_chat_pro(c)]
                if not chats and not user.is_pro:
                    await self.max.answer_callback(callback_id, notification="🔒 Автопостинг доступен на тарифе Pro.")
                    return
                t, b = render_pick_chat(
                    chats, "post:new", "🗓 Новый отложенный пост", "posts:list", page=page, pager_prefix="post:pick_chat"
                )
                await self.max.answer_callback(callback_id, text=t, buttons=b)
                return

            if sub == "new" and len(parts) == 3 and _safe_int(parts[2]) is not None:
                chat = await self._require_managed_chat(callback_id, uid, int(parts[2]))
                if not chat:
                    return
                if not self._is_chat_pro(chat):
                    await self.max.answer_callback(callback_id, notification="🔒 Автопостинг требует тариф Pro у владельца площадки.")
                    return
                if self.db.count_pending_scheduled_posts(uid) >= PRO_LIMITS["max_scheduled_posts"]:
                    await self.max.answer_callback(
                        callback_id,
                        notification=f"⚠️ Достигнут лимит запланированных постов ({PRO_LIMITS['max_scheduled_posts']}).",
                    )
                    return
                self.db.set_fsm(uid, "post_text", {"chat_id": chat.chat_id, "chat_title": chat.title})
                await self.max.answer_callback(
                    callback_id,
                    text=(
                        f"🗓 <b>Отложенный пост • {esc(chat.title)}</b>\n\n"
                        "<b>Шаг 1 из 3:</b> Отправьте текст поста:"
                    ),
                    buttons=render_cancel_keyboard("posts:list"),
                )
                return

            if sub == "cancel" and len(parts) == 3 and parts[2].isdigit():
                pid = int(parts[2])
                post = self.db.get_scheduled_post(pid)
                cancelled = False
                if post and post.status == "pending":
                    chat = self.db.get_chat(post.chat_id)
                    if post.owner_user_id == uid or self.is_bot_owner(uid) or (chat and await self.can_manage_chat(uid, chat)):
                        cancelled = self.db.cancel_scheduled_post_by_id(pid)
                chats = self.db.get_user_chats(uid)
                chat_ids = [c.chat_id for c in chats]
                posts = self.db.list_accessible_scheduled_posts(uid, chat_ids=chat_ids, status="pending")
                has_pro = user.is_pro or self._user_has_any_pro_chat(chats)
                t, b = render_scheduled_posts_list(user, posts, chats, self.settings.timezone_offset_hours, has_pro_access=has_pro)
                note = "❌ Пост отменён" if cancelled else "Пост уже опубликован, отменён или недоступен"
                await self.max.answer_callback(callback_id, notification=note, text=t, buttons=b)
                return

        if action == "post_wiz":
            fsm = self.db.get_fsm(uid)
            if not fsm:
                await self.max.answer_callback(callback_id, notification="Сессия создания истекла.")
                return
            _, data = fsm
            if sub == "no_btn":
                data["button_text"] = ""
                data["button_url"] = ""
                self.db.set_fsm(uid, "post_time", data)
                await self._prompt_post_time(uid, callback_id=callback_id)
                return
            if sub == "dur" and len(parts) == 3 and parts[2].isdigit():
                popped = self.db.pop_fsm(uid, expected_state="post_time")
                if not popped:
                    await self.max.answer_callback(callback_id, notification="Пост уже запланирован или сессия истекла.")
                    return
                await self._finalize_scheduled_post(user, popped[1], now_ts() + int(parts[2]), callback_id=callback_id)
                return

        await self.max.answer_callback(callback_id, notification="Неизвестная команда.")

    # =========================================================================
    # YooKassa Billing & Webhooks
    # =========================================================================

    async def _cb_billing(self, callback_id: str, user: UserRecord, parts: List[str]) -> None:
        uid = user.user_id
        sub = parts[1] if len(parts) > 1 else "menu"

        if sub == "menu":
            self.db.clear_fsm(uid)
            t, b = render_billing_menu(user, self.settings)
            await self.max.answer_callback(callback_id, text=t, buttons=b)
            return

        if sub == "trial":
            if self.settings.trial_days <= 0:
                await self.max.answer_callback(callback_id, notification="Пробный период отключён.")
                return
            ok, _ = self.db.activate_trial(uid, self.settings.trial_days)
            user = self.db.get_user(uid) or user
            t, b = render_billing_menu(user, self.settings)
            note = f"🎉 Pro активирован на {self.settings.trial_days} дн.!" if ok else "Пробный период уже был использован ранее."
            await self.max.answer_callback(callback_id, notification=note, text=t, buttons=b)
            return

        if sub == "email":
            self.db.set_fsm(uid, "billing_email", {})
            await self.max.answer_callback(
                callback_id,
                text="✉️ Отправьте e-mail, на который ЮKassa будет отправлять электронные чеки:",
                buttons=render_cancel_keyboard("billing:menu"),
            )
            return

        if sub == "buy" and len(parts) == 3:
            plan_code = parts[2]
            if plan_code not in TARIFF_PLANS:
                await self.max.answer_callback(callback_id, notification="Тариф не найден.")
                return
            if not self.yookassa or not self.settings.yookassa_enabled:
                await self.max.answer_callback(callback_id, notification="⚠️ Оплата временно недоступна.")
                return
            if self.settings.yookassa_send_receipt and not user.email:
                self.db.set_fsm(uid, "billing_email", {"plan_code": plan_code})
                await self.max.answer_callback(
                    callback_id,
                    text=(
                        "🧾 <b>Укажите e-mail для чека (54-ФЗ)</b>\n\n"
                        "Отправьте ваш адрес электронной почты — сразу после этого бот сформирует ссылку на оплату в ЮKassa:"
                    ),
                    buttons=render_cancel_keyboard("billing:menu"),
                )
                return
            await self._start_yookassa_payment(user, plan_code, callback_id=callback_id)
            return

        if sub == "check" and len(parts) == 3:
            yk_id = parts[2]
            await self._verify_and_apply_payment(yk_id, requester_user_id=uid, callback_id=callback_id)
            return

        await self.max.answer_callback(callback_id, notification="Неизвестная команда.")

    async def _start_yookassa_payment(
        self,
        user: UserRecord,
        plan_code: str,
        callback_id: Optional[str],
    ) -> None:
        if not self.yookassa:
            msg = "⚠️ Платёжный шлюз ЮKassa временно недоступен."
            if callback_id:
                await self.max.answer_callback(callback_id, notification=msg)
            else:
                await self.max.send_message(msg, user_id=user.user_id)
            return
        plan = TARIFF_PLANS[plan_code]

        # Check recent pending invoice (10 min): reuse ONLY if still pending in YooKassa!
        existing = self.db.get_recent_pending_payment(user.user_id, plan_code, max_age_sec=600)
        if existing and existing.confirmation_url:
            try:
                remote = await self.yookassa.get_payment(existing.yookassa_payment_id)
            except Exception as exc:
                logger.warning("Could not check existing pending payment %s: %s", existing.yookassa_payment_id, exc)
                remote = None

            if remote and remote.status == "succeeded" and remote.paid:
                await self._verify_and_apply_payment(
                    existing.yookassa_payment_id,
                    requester_user_id=user.user_id,
                    callback_id=callback_id,
                )
                return
            if remote and remote.status == "canceled":
                self.db.mark_payment_canceled(existing.yookassa_payment_id)
            elif remote is None or remote.status == "pending":
                t, b = render_payment_invoice(existing, plan.title)
                if callback_id:
                    await self.max.answer_callback(callback_id, text=t, buttons=b)
                else:
                    await self.max.send_message(t, user_id=user.user_id, buttons=b)
                return

        async def _deliver_billing_reply(
            reply_text: str,
            reply_btns: List[List[Dict[str, Any]]],
            note: Optional[str] = None,
        ) -> None:
            if callback_id:
                try:
                    await self.max.answer_callback(callback_id, notification=note, text=reply_text, buttons=reply_btns)
                    return
                except Exception as cb_exc:
                    logger.warning("answer_callback failed in billing flow (falling back to DM): %s", cb_exc)
            await self.max.send_message(reply_text, user_id=user.user_id, buttons=reply_btns)

        desc = f"{self.settings.bot_brand_name}: {plan.title} (user {user.user_id})"
        try:
            created = await self.yookassa.create_payment(
                amount_rub=plan.price_rub,
                description=desc,
                return_url=self.settings.yookassa_return_url,
                metadata={"user_id": user.user_id, "plan_code": plan.code, "days": plan.days},
                customer_email=user.email or None,
            )
        except YooKassaError as exc:
            err_text = f"❌ {esc(exc)}\nПопробуйте ещё раз через несколько секунд или напишите в поддержку."
            err_btns = [
                [cb_button("🔄 Повторить оплату", f"billing:buy:{plan.code}", intent="positive")],
                [cb_button("⬅️ К тарифам", "billing:menu")],
            ]
            await _deliver_billing_reply(err_text, err_btns, note="Ошибка связи с ЮKassa")
            return
        except Exception as exc:
            logger.exception("Unexpected error calling YooKassa create_payment for user=%s: %s", user.user_id, exc)
            err_text = (
                "❌ Не удалось связаться с платёжным шлюзом ЮKassa (временный сбой сети).\n"
                "Попробуйте нажать кнопку ещё раз через 10–20 секунд."
            )
            err_btns = [
                [cb_button("🔄 Повторить оплату", f"billing:buy:{plan.code}", intent="positive")],
                [cb_button("⬅️ К тарифам", "billing:menu")],
            ]
            await _deliver_billing_reply(err_text, err_btns, note="Таймаут ЮKassa")
            return

        payment = self.db.create_payment(
            yookassa_payment_id=created.payment_id,
            user_id=user.user_id,
            plan_code=plan.code,
            amount_rub=plan.price_rub,
            days=plan.days,
            confirmation_url=created.confirmation_url,
        )
        t, b = render_payment_invoice(payment, plan.title)
        await _deliver_billing_reply(t, b)

    async def _verify_and_apply_payment(
        self,
        yookassa_payment_id: str,
        *,
        requester_user_id: Optional[int] = None,
        callback_id: Optional[str] = None,
    ) -> str:
        if not self.yookassa:
            return "error"
        if not is_valid_payment_id(yookassa_payment_id):
            if callback_id:
                await self.max.answer_callback(callback_id, notification="Некорректный ID платежа.")
            return "not_found"

        local = self.db.get_payment_by_yk_id(yookassa_payment_id)
        if not local:
            if callback_id:
                await self.max.answer_callback(callback_id, notification="Платёж не найден.")
            return "not_found"

        if requester_user_id is not None and local.user_id != requester_user_id and not self.is_bot_owner(requester_user_id):
            if callback_id:
                await self.max.answer_callback(callback_id, notification="⛔ Это не ваш платёж.")
            return "not_found"

        if local.status == "succeeded":
            if callback_id:
                user = self.db.get_user(local.user_id)
                if user:
                    t, b = render_billing_menu(user, self.settings)
                    await self.max.answer_callback(callback_id, notification="✅ Этот счёт уже оплачен и Pro активен!", text=t, buttons=b)
            return "already_paid"

        try:
            remote = await self.yookassa.get_payment(yookassa_payment_id)
        except Exception as exc:
            logger.error("Failed to verify YooKassa payment %s: %s", yookassa_payment_id, exc)
            if callback_id:
                await self.max.answer_callback(callback_id, notification="⚠️ Не удалось связаться с ЮKassa. Попробуйте через минуту.")
            return "error"

        if remote.status == "canceled":
            self.db.mark_payment_canceled(yookassa_payment_id)
            if callback_id:
                await self.max.answer_callback(callback_id, notification="❌ Платёж отменён. Вы можете создать новый счёт.")
            return "canceled"

        if remote.status != "succeeded" or not remote.paid:
            if callback_id:
                await self.max.answer_callback(callback_id, notification="⏳ Оплата ещё не поступила. Попробуйте через 10 секунд.")
            return "pending"

        expected_value = f"{local.amount_rub:.2f}"
        if remote.currency != "RUB" or remote.amount_value != expected_value:
            logger.error(
                "YooKassa payment amount mismatch id=%s expected=%s RUB got=%s %s",
                yookassa_payment_id,
                expected_value,
                remote.amount_value,
                remote.currency,
            )
            return "mismatch"

        newly_completed, payment, new_until = self.db.complete_payment_atomically(yookassa_payment_id)
        if not payment:
            return "error"

        if newly_completed:
            plan = TARIFF_PLANS.get(payment.plan_code)
            plan_title = plan.title if plan else f"Pro +{payment.days} дн."
            congrats = (
                f"🎉 <b>Оплата прошла успешно!</b>\n\n"
                f"• Тариф: <b>{esc(plan_title)}</b> ({payment.amount_rub} ₽)\n"
                f"• Pro активен до: <b>{fmt_dt(new_until, self.settings.timezone_offset_hours)}</b>\n\n"
                "Все функции Pro уже разблокированы!"
            )
            if callback_id:
                user = self.db.get_user(payment.user_id)
                t, b = render_billing_menu(user, self.settings) if user else (congrats, [[cb_button("🏠 Главная", "home")]])
                await self.max.answer_callback(callback_id, notification="🎉 Тариф Pro активирован!", text=congrats + "\n\n" + t, buttons=b)
            else:
                try:
                    await self.max.send_message(
                        congrats,
                        user_id=payment.user_id,
                        buttons=[[cb_button("💬 Перейти к чатам", "chats:list"), cb_button("🏠 Главная", "home")]],
                    )
                except Exception as exc:
                    logger.warning("Failed to send payment confirmation DM to %s: %s", payment.user_id, exc)
            return "activated"

        return "already_paid"

    async def handle_yookassa_webhook(self, payload: Dict[str, Any], client_ip: str = "") -> Tuple[int, Dict[str, Any]]:
        if self.settings.yookassa_verify_ip and not is_yookassa_ip(client_ip):
            logger.warning("Rejected YooKassa webhook from untrusted IP: %s", client_ip)
            return 403, {"ok": False, "error": "untrusted_ip"}

        event = str(payload.get("event") or "")
        obj = payload.get("object") or {}
        yk_id = str(obj.get("id") or "")
        if not is_valid_payment_id(yk_id):
            return 400, {"ok": False, "error": "invalid_payment_id"}

        if event in {"payment.succeeded", "payment.canceled"}:
            result = await self._verify_and_apply_payment(yk_id)
            return 200, {"ok": True, "result": result}

        return 200, {"ok": True, "result": "ignored_event"}
