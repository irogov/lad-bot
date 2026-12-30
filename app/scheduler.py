from __future__ import annotations

import asyncio
import logging
from typing import Optional

from app.handlers import BotApplication, _extract_message_id
from app.max_client import cb_button, link_button
from app.ui import esc, fmt_dt

logger = logging.getLogger("maxguard.scheduler")


class BackgroundScheduler:
    """Runs periodic background jobs: giveaways, expired captchas, temp message cleanup, scheduled posts & Pro alerts."""

    def __init__(self, app: BotApplication, interval_sec: float = 10.0) -> None:
        self.app = app
        self.interval_sec = interval_sec
        self._running = False
        self._task: Optional[asyncio.Task] = None
        self._tick_count = 0

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._loop(), name="maxguard-scheduler")

    async def stop(self) -> None:
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self) -> None:
        while self._running:
            try:
                await self.run_once()
            except Exception:
                logger.exception("Scheduler tick failed")
            await asyncio.sleep(self.interval_sec)

    async def run_once(self) -> None:
        self._tick_count += 1
        await self.app.flush_dirty_giveaways()
        await self._process_due_giveaways()
        await self._process_expired_captchas()
        await self._process_temp_messages()
        await self._process_scheduled_posts()
        if self._tick_count % 30 == 1:
            await self._process_pro_expiry_alerts()
            self.app.db.prune_old_events(max_age_sec=86400)

    async def _process_due_giveaways(self) -> None:
        due = self.app.db.get_due_giveaways()
        for gw in due:
            try:
                await self.app.finish_giveaway(gw.id, notify_owner=True)
            except Exception as exc:
                logger.error("Failed to auto-finish giveaway #%s: %s", gw.id, exc)

    async def _process_expired_captchas(self) -> None:
        expired = self.app.db.pop_expired_captchas(limit=50)
        for rec in expired:
            chat_id = int(rec["chat_id"])
            user_id = int(rec["user_id"])
            mid = str(rec.get("message_id") or "")
            if mid:
                await self.app.max.enqueue_delete(chat_id, mid)
            try:
                kicked = await self.app.max.remove_chat_member(chat_id, user_id, block=False)
                if kicked:
                    self.app.db.increment_chat_stat(chat_id, kicked=1)
            except Exception as exc:
                logger.warning("Failed to kick expired captcha user=%s chat=%s: %s", user_id, chat_id, exc)

    async def _process_temp_messages(self) -> None:
        due = self.app.db.pop_due_temp_messages(limit=100)
        for rec in due:
            await self.app.max.enqueue_delete(int(rec["chat_id"]), str(rec["message_id"]))

    async def _process_scheduled_posts(self) -> None:
        posts = self.app.db.pop_due_scheduled_posts(limit=20)
        for p in posts:
            chat = self.app.db.get_chat(p.chat_id)
            if not chat or not chat.active:
                self.app.db.mark_scheduled_post_result(p.id, error_text="Площадка отключена или бот удалён")
                continue
            if not self.app._is_chat_pro(chat):
                self.app.db.mark_scheduled_post_result(p.id, error_text="Подписка Pro истекла")
                try:
                    await self.app.max.send_message(
                        f"⏸ <b>Отложенный пост #{p.id} не опубликован</b> — срок действия тарифа Pro истёк.\n\n"
                        "Продлите Pro, чтобы снова пользоваться автопостингом.",
                        user_id=p.owner_user_id,
                        buttons=[[cb_button("⭐ Продлить Pro", "billing:menu", intent="positive")]],
                    )
                except Exception:
                    pass
                continue

            btns = None
            if p.button_text and p.button_url:
                btns = [[link_button(p.button_text, p.button_url)]]
            try:
                resp = await self.app.max.send_message(
                    esc(p.text),
                    chat_id=p.chat_id,
                    buttons=btns,
                    disable_link_preview=False,
                )
                mid = _extract_message_id(resp)
                self.app.db.mark_scheduled_post_result(p.id, published_message_id=mid)
            except Exception as exc:
                logger.warning("Scheduled post #%s failed: %s", p.id, exc)
                self.app.db.mark_scheduled_post_result(p.id, error_text=str(exc))
                try:
                    await self.app.max.send_message(
                        f"⚠️ Не удалось опубликовать отложенный пост #{p.id} (чат <code>{p.chat_id}</code>).\n"
                        f"Проверьте права бота. Ошибка: <i>{esc(exc)}</i>",
                        user_id=p.owner_user_id,
                    )
                except Exception:
                    pass

    async def _process_pro_expiry_alerts(self) -> None:
        expiring_3d, expired_0d = self.app.db.get_expiring_pro_users()
        tz = self.app.settings.timezone_offset_hours
        for u in expiring_3d:
            self.app.db.mark_expiry_notified(u.user_id, u.pro_until, "3d")
            try:
                await self.app.max.send_message(
                    f"⏳ <b>Подписка Pro скоро закончится</b> ({fmt_dt(u.pro_until, tz)}).\n\n"
                    "Продлите заранее, чтобы не остановились автопостинг и модерация комментариев — "
                    "новые дни добавятся к оставшимся.",
                    user_id=u.user_id,
                    buttons=[[cb_button("⭐ Продлить Pro", "billing:menu", intent="positive")]],
                )
            except Exception:
                pass

        for u in expired_0d:
            self.app.db.mark_expiry_notified(u.user_id, u.pro_until, "0d")
            try:
                await self.app.max.send_message(
                    "ℹ️ <b>Срок действия тарифа Pro завершился.</b>\n\n"
                    "Аккаунт переведён на Бесплатный тариф (базовый антиспам в 1 чате продолжает работать). "
                    "Вы можете продлить Pro в любой момент.",
                    user_id=u.user_id,
                    buttons=[[cb_button("⭐ Вернуть Pro", "billing:menu", intent="positive")]],
                )
            except Exception:
                pass
