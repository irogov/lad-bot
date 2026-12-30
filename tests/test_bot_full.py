from __future__ import annotations

import asyncio
import json
import os
import py_compile
import re
import sys
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.antispam import AntiSpamEngine, extract_domains
from app.config import TARIFF_PLANS, Settings
from app.db import ChatSettings, Database, now_ts
from app.handlers import BotApplication, is_safe_public_url, parse_user_datetime
from app.main import extract_client_ip, parse_limited_json_bytes, verify_max_webhook_secret
from app.max_client import DeleteTask, MaxApiError, RateLimitedDeletionQueue, truncate_html_safe
from app.scheduler import BackgroundScheduler
from app.ui import (
    render_antispam_panel,
    render_autocomment_panel,
    render_billing_menu,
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
    render_stopwords_panel,
    render_welcome_panel,
)
from app.yookassa_client import CreatedYooKassaPayment, VerifiedYooKassaPayment, is_valid_payment_id, is_yookassa_ip


# =============================================================================
# Fake Async Clients for Deterministic End-to-End Testing
# =============================================================================

class FakeMaxClient:
    def __init__(self, bot_id: int = 999999, bot_username: str = "maxguard_bot") -> None:
        self.bot_id = bot_id
        self.bot_username = bot_username
        self.sent_messages: List[Dict[str, Any]] = []
        self.edited_messages: List[Dict[str, Any]] = []
        self.deleted_messages: List[str] = []
        self.deleted_comments: List[Tuple[str, str]] = []
        self.sent_comments: List[Dict[str, Any]] = []
        self.callback_answers: List[Dict[str, Any]] = []
        self.removed_members: List[Tuple[int, int, bool]] = []
        self.chats_meta: Dict[int, Dict[str, Any]] = {}
        self.chat_admins: Dict[int, List[Dict[str, Any]]] = {}
        self.chat_members: Dict[int, Set[int]] = {}
        self.fail_next_send: Optional[Exception] = None
        self.fail_dm_users: Set[int] = set()
        self.fail_get_admins: bool = False
        self._mid_seq = 0
        self._queue = RateLimitedDeletionQueue(self.delete_message, self.delete_comment, min_interval=0.0)

    def _next_mid(self) -> str:
        self._mid_seq += 1
        return f"mid_{self._mid_seq}"

    async def get_me(self) -> Dict[str, Any]:
        return {"user_id": self.bot_id, "username": self.bot_username, "name": "MAXGuard"}

    async def subscribe_webhook(self, url: str, update_types: List[str], secret: str = "") -> Dict[str, Any]:
        return {"success": True}

    async def get_subscriptions(self) -> List[Dict[str, Any]]:
        return []

    async def delete_subscription(self, url: str) -> Dict[str, Any]:
        return {"success": True}

    async def get_updates(self, marker: Optional[int] = None, timeout: int = 30, limit: int = 100) -> Dict[str, Any]:
        return {"updates": [], "marker": marker}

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
        if self.fail_next_send:
            exc = self.fail_next_send
            self.fail_next_send = None
            raise exc
        if user_id is not None and user_id in self.fail_dm_users:
            raise MaxApiError(403, "User has not started DM with bot")
        mid = self._next_mid()
        rec = {
            "mid": mid,
            "chat_id": chat_id,
            "user_id": user_id,
            "text": text,
            "buttons": buttons,
            "disable_link_preview": disable_link_preview,
            "notify": notify,
        }
        self.sent_messages.append(rec)
        return {"message": {"body": {"mid": mid, "text": text}}}

    async def edit_message(
        self,
        message_id: str,
        text: str,
        *,
        buttons: Optional[List[List[Dict[str, Any]]]] = None,
        notify: bool = False,
    ) -> Dict[str, Any]:
        self.edited_messages.append({"mid": message_id, "text": text, "buttons": buttons})
        return {"success": True}

    async def delete_message(self, message_id: str) -> bool:
        self.deleted_messages.append(message_id)
        return True

    async def enqueue_delete(self, chat_id: int, message_id: str, comment_id: Optional[str] = None) -> None:
        await self._queue.enqueue(DeleteTask(chat_id=chat_id, message_id=message_id, comment_id=comment_id))
        await self._queue.drain_now()

    async def answer_callback(
        self,
        callback_id: str,
        *,
        notification: Optional[str] = None,
        text: Optional[str] = None,
        buttons: Optional[List[List[Dict[str, Any]]]] = None,
        disable_link_preview: bool = True,
    ) -> Dict[str, Any]:
        self.callback_answers.append(
            {
                "callback_id": callback_id,
                "notification": notification,
                "text": text,
                "buttons": buttons,
            }
        )
        return {"success": True}

    async def get_chats(self, count: int = 100) -> List[Dict[str, Any]]:
        return list(self.chats_meta.values())[:count]

    async def get_chat(self, chat_id: int) -> Dict[str, Any]:
        return self.chats_meta.get(chat_id, {"chat_id": chat_id, "title": f"Chat {chat_id}", "type": "chat"})

    async def get_chat_admins(self, chat_id: int) -> Optional[List[Dict[str, Any]]]:
        if self.fail_get_admins:
            return None
        return self.chat_admins.get(chat_id, [])

    async def is_chat_member(self, chat_id: int, user_id: int) -> bool:
        return user_id in self.chat_members.get(chat_id, set())

    async def remove_chat_member(self, chat_id: int, user_id: int, block: bool = False) -> bool:
        self.removed_members.append((chat_id, user_id, block))
        self.chat_members.get(chat_id, set()).discard(user_id)
        return True

    async def send_comment(
        self,
        message_id: str,
        text: str,
        *,
        buttons: Optional[List[List[Dict[str, Any]]]] = None,
        disable_link_preview: bool = True,
    ) -> Dict[str, Any]:
        cid = f"c_{self._next_mid()}"
        self.sent_comments.append({"message_id": message_id, "comment_id": cid, "text": text})
        return {"comment_id": cid}

    async def delete_comment(self, message_id: str, comment_id: str) -> bool:
        self.deleted_comments.append((message_id, comment_id))
        return True

    async def start_workers(self) -> None:
        pass

    async def close(self) -> None:
        pass

    def pending_deletes_count(self) -> int:
        return self._queue.pending_count()


class FakeYooKassaClient:
    def __init__(self) -> None:
        self.payments: Dict[str, VerifiedYooKassaPayment] = {}
        self.created_calls: List[Dict[str, Any]] = []
        self._seq = 0

    async def create_payment(
        self,
        amount_rub: int,
        description: str,
        return_url: str,
        metadata: Dict[str, Any],
        customer_email: Optional[str] = None,
    ) -> CreatedYooKassaPayment:
        self._seq += 1
        pid = f"yk_pay_{self._seq}"
        val = f"{amount_rub:.2f}"
        self.created_calls.append(
            {
                "payment_id": pid,
                "amount_rub": amount_rub,
                "description": description,
                "email": customer_email,
                "metadata": metadata,
            }
        )
        self.payments[pid] = VerifiedYooKassaPayment(
            payment_id=pid,
            status="pending",
            paid=False,
            amount_value=val,
            currency="RUB",
            metadata=metadata,
        )
        return CreatedYooKassaPayment(
            payment_id=pid,
            status="pending",
            confirmation_url=f"https://yoomoney.ru/checkout/payments/v2/contract?orderId={pid}",
            amount_value=val,
        )

    def mark_remote_paid(self, pid: str, amount_override: Optional[str] = None) -> None:
        p = self.payments[pid]
        p.status = "succeeded"
        p.paid = True
        if amount_override is not None:
            p.amount_value = amount_override

    def mark_remote_canceled(self, pid: str) -> None:
        p = self.payments[pid]
        p.status = "canceled"
        p.paid = False

    async def get_payment(self, payment_id: str) -> VerifiedYooKassaPayment:
        return self.payments[payment_id]

    async def close(self) -> None:
        pass


# =============================================================================
# HTML Tag & Button Audit Helpers
# =============================================================================

def assert_valid_max_html(tc: unittest.TestCase, text: str, context: str) -> None:
    tc.assertLessEqual(len(text), 4000, f"{context}: text exceeds 4000 chars ({len(text)})")
    stack: List[str] = []
    for m in re.finditer(r"<(/?)([a-zA-Z0-9]+)(?:\s[^>]*)?>", text):
        is_close = bool(m.group(1))
        tag = m.group(2).lower()
        tc.assertIn(tag, {"b", "i", "u", "s", "code", "pre", "a"}, f"{context}: unsupported HTML tag <{tag}>")
        if not is_close:
            stack.append(tag)
        else:
            tc.assertTrue(stack, f"{context}: unexpected closing tag </{tag}> in: {text[:200]}")
            top = stack.pop()
            tc.assertEqual(top, tag, f"{context}: mismatched tag </{tag}> expected </{top}>")
    tc.assertEqual(stack, [], f"{context}: unclosed HTML tags {stack}")


def assert_valid_buttons(tc: unittest.TestCase, buttons: List[List[Dict[str, Any]]], context: str) -> None:
    tc.assertTrue(len(buttons) >= 1, f"{context}: dead-end screen with no buttons")
    for r_idx, row in enumerate(buttons):
        tc.assertTrue(1 <= len(row) <= 5, f"{context}: row {r_idx} has invalid length {len(row)}")
        for btn in row:
            btype = btn.get("type")
            tc.assertIn(btype, {"callback", "link"}, f"{context}: unsupported button type {btype}")
            btext = btn.get("text", "")
            tc.assertTrue(1 <= len(btext) <= 64, f"{context}: invalid button text len: {btext!r}")
            if btype == "callback":
                pl = btn.get("payload", "")
                tc.assertTrue(1 <= len(pl) <= 128, f"{context}: invalid payload len: {pl!r}")
            elif btype == "link":
                url = btn.get("url", "")
                tc.assertTrue(url.startswith("http://") or url.startswith("https://"), f"{context}: invalid link url {url!r}")


# =============================================================================
# Test Cases
# =============================================================================

class TestSyntaxAndHelpers(unittest.TestCase):
    def test_all_python_files_compile(self) -> None:
        py_files = list((ROOT / "app").glob("*.py")) + list((ROOT / "scripts").glob("*.py"))
        self.assertGreaterEqual(len(py_files), 10)
        for f in py_files:
            py_compile.compile(str(f), doraise=True)

    def test_webhook_secret_and_ip_extraction(self) -> None:
        # Fail-closed by default when expected_secret is empty!
        self.assertFalse(verify_max_webhook_secret("", None))
        self.assertFalse(verify_max_webhook_secret("", "anything"))
        self.assertTrue(verify_max_webhook_secret("", None, allow_empty=True))
        self.assertTrue(verify_max_webhook_secret("secret123", "secret123"))
        self.assertFalse(verify_max_webhook_secret("secret123", "wrong"))
        self.assertFalse(verify_max_webhook_secret("secret123", None))

        # Spoofed left-side XFF must NOT win over rightmost proxy-appended IP
        self.assertEqual(
            extract_client_ip({"X-Forwarded-For": "185.71.76.10, 91.200.12.34"}, "127.0.0.1", trust_proxy=True, proxy_hops=1),
            "91.200.12.34",
        )
        # X-Real-IP takes precedence over XFF when present
        self.assertEqual(
            extract_client_ip({"X-Forwarded-For": "1.1.1.1, 2.2.2.2", "X-Real-IP": "185.71.76.10"}, "127.0.0.1", trust_proxy=True),
            "185.71.76.10",
        )
        # 2-hop proxy chain
        self.assertEqual(
            extract_client_ip({"X-Forwarded-For": "spoof, 185.71.76.10, 10.0.0.2"}, "127.0.0.1", trust_proxy=True, proxy_hops=2),
            "185.71.76.10",
        )
        self.assertEqual(
            extract_client_ip({"X-Forwarded-For": "185.71.76.10"}, "127.0.0.1", trust_proxy=False),
            "127.0.0.1",
        )

    def test_yookassa_ip_validation(self) -> None:
        self.assertTrue(is_yookassa_ip("185.71.76.5"))
        self.assertTrue(is_yookassa_ip("185.71.77.30"))
        self.assertTrue(is_yookassa_ip("77.75.156.11"))
        self.assertTrue(is_yookassa_ip("77.75.156.35"))
        self.assertTrue(is_yookassa_ip("2a02:5180::42"))
        self.assertTrue(is_yookassa_ip("::ffff:185.71.76.12"))
        self.assertFalse(is_yookassa_ip("1.2.3.4"))
        self.assertFalse(is_yookassa_ip("185.71.78.1"))
        self.assertFalse(is_yookassa_ip("not-an-ip"))
        self.assertFalse(is_yookassa_ip(""))

    def test_truncate_html_safe(self) -> None:
        raw = "<b>Привет " + ("а" * 100) + "<i>мир</i></b>"
        out = truncate_html_safe(raw, limit=40)
        self.assertLessEqual(len(out), 40)
        assert_valid_max_html(self, out, "truncate_html_safe")

        raw2 = "1234567890<b>bold</b>"
        out2 = truncate_html_safe(raw2, limit=13)
        self.assertLessEqual(len(out2), 13)
        assert_valid_max_html(self, out2, "truncate_mid_tag")

    def test_parse_user_datetime(self) -> None:
        t1 = parse_user_datetime("+30м", 3)
        self.assertIsNotNone(t1)
        self.assertAlmostEqual(t1, now_ts() + 1800, delta=5)

        t2 = parse_user_datetime("+2ч", 3)
        self.assertAlmostEqual(t2, now_ts() + 7200, delta=5)

        t3 = parse_user_datetime("31.12.2026 23:59", 3)
        self.assertIsNotNone(t3)

        self.assertIsNone(parse_user_datetime("завтра вечером", 3))
        self.assertIsNone(parse_user_datetime("+0ч", 3))
        self.assertIsNone(parse_user_datetime("+99999999д", 3))


class TestAntiSpam(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = AntiSpamEngine()
        self.chat = ChatSettings(
            chat_id=100,
            title="Test",
            chat_type="chat",
            owner_user_id=1,
            stopwords=["казино", "бот", "заработок без вложений"],
            allowed_domains=["max.ru", "ozon.ru"],
            block_links=True,
            block_bots_invites=True,
            block_forwards=True,
            flood_enabled=True,
            flood_max_msgs=3,
            flood_window_sec=10,
        )

    def test_clean_message_passes_without_false_positives(self) -> None:
        # "работа" contains "бот" in the middle — must NOT false-positive!
        for clean in [
            "Всем привет! В субботу хорошая работа.",
            "Напишите на почту test@company.ru",  # wait: let's check email handling!
            "Как дела? Встречаемся в 18.00",
        ]:
            r = self.engine.check_message(self.chat, 10, clean, now=10.0)
            self.engine.flood.reset_user(100, 10)
            if "company.ru" in clean:
                # Document behavior: does email trigger link block?
                print("NOTE: Email test result ->", r)
            else:
                self.assertFalse(r.is_spam, f"False positive on {clean!r}: {r}")

    def test_homoglyphs_and_obfuscation_caught(self) -> None:
        for spam in [
            "Заходи в Кaзин0 прямо сейчас!",
            "К\u200bа\u200bз\u200bи\u200bн\u200bо онлайн",
            "к а з и н о 777",
            "Отличный зaрaб0тoк без влoжений",
        ]:
            r = self.engine.check_message(self.chat, 11, spam, now=1000.0)
            self.assertTrue(r.is_spam, f"Missed spam: {spam!r}")
            self.assertEqual(r.rule, "stopword")
            self.engine.flood.reset_user(100, 11)

    def test_links_and_domain_whitelist_security(self) -> None:
        r_ok = self.engine.check_message(self.chat, 20, "Смотри товар https://www.ozon.ru/product/123", allow_whitelist=True)
        self.assertFalse(r_ok.is_spam)

        r_sub = self.engine.check_message(self.chat, 21, "https://seller.ozon.ru/promo", allow_whitelist=True)
        self.assertFalse(r_sub.is_spam)

        # Lookalike spoof domain MUST BE BLOCKED
        r_spoof = self.engine.check_message(self.chat, 22, "https://evilozon.ru/phish", allow_whitelist=True)
        self.assertTrue(r_spoof.is_spam)
        self.assertEqual(r_spoof.rule, "link")

        # Free user does NOT get custom ozon.ru whitelist
        r_free = self.engine.check_message(self.chat, 23, "https://ozon.ru/product/1", allow_whitelist=False)
        self.assertTrue(r_free.is_spam)

        # Obfuscated telegram invite caught
        r_inv = self.engine.check_message(self.chat, 24, "Заходи сюда t . me / crypto_scam", allow_whitelist=True)
        self.assertTrue(r_inv.is_spam)
        self.assertEqual(r_inv.rule, "invite")

    def test_forward_and_flood_and_edit(self) -> None:
        r_fwd = self.engine.check_message(self.chat, 30, "Обычный текст", is_forward=True)
        self.assertTrue(r_fwd.is_spam)
        self.assertEqual(r_fwd.rule, "forward")

        for i in range(3):
            self.assertFalse(self.engine.check_message(self.chat, 31, f"msg {i}", now=100.0 + i).is_spam)
        r_flood = self.engine.check_message(self.chat, 31, "msg 4", now=104.0)
        self.assertTrue(r_flood.is_spam)
        self.assertEqual(r_flood.rule, "flood")

        self.assertFalse(self.engine.check_message(self.chat, 31, "msg 5", now=120.0).is_spam)

        r_edit_ok = self.engine.check_message(self.chat, 31, "исправленный текст", is_edit=True, now=120.1)
        self.assertFalse(r_edit_ok.is_spam)
        r_edit_spam = self.engine.check_message(self.chat, 31, "исправил https://scam.bet", is_edit=True, now=120.2)
        self.assertTrue(r_edit_spam.is_spam)


class TestUIAudit(unittest.TestCase):
    def test_every_screen_valid_html_buttons_and_xss_safe(self) -> None:
        settings = Settings(
            yookassa_shop_id="123",
            yookassa_secret_key="sec",
            yookassa_send_receipt=True,
            support_contact="@help_desk",
        )
        db = Database(":memory:")
        user_free = db.upsert_user(1, "Илья <script>", "ilya")
        chat_grp = db.register_chat(-1001, "Чат <b>& тест</b> <script>x</script>", "chat", 1)
        chat_ch = db.register_chat(-1002, "Канал новостей & акций", "channel", 1)
        chat_grp = db.update_chat_fields(-1001, stopwords=[f"слово{i}" for i in range(60)])
        gw = db.create_giveaway(-1001, 1, "Приз <1000₽>", "Описание & правила", 2, True, now_ts() + 3600)
        post = db.create_scheduled_post(-1002, 1, "Текст поста & новости", now_ts() + 3600)
        pay = db.create_payment("yk_1", 1, "pro_30", 299, 30, "https://yoomoney.ru/pay/1")

        screens = [
            ("home_free", render_home(user_free, [chat_grp, chat_ch], 1, 1, settings)),
            ("help_setup", render_help_setup(settings, "maxguard_bot")),
            ("chats_empty", render_chats_list(user_free, [])),
            ("chats_populated", render_chats_list(user_free, [chat_grp, chat_ch])),
            ("chat_panel_group", render_chat_panel(chat_grp, user_free)),
            ("chat_panel_channel", render_chat_panel(chat_ch, user_free)),
            ("antispam_group", render_antispam_panel(chat_grp, user_free)),
            ("antispam_channel", render_antispam_panel(chat_ch, user_free)),
            ("stopwords_60", render_stopwords_panel(chat_grp, user_free)),
            ("domains_free", render_domains_panel(chat_grp, user_free)),
            ("welcome_panel", render_welcome_panel(chat_grp)),
            ("autocomment_free", render_autocomment_panel(chat_ch, user_free)),
            ("pick_chat_empty", render_pick_chat([], "gw:new", "Тест", "gw:list")),
            ("pick_chat_ok", render_pick_chat([chat_grp, chat_ch], "gw:new", "Тест", "gw:list")),
            ("gw_list", render_giveaways_list(user_free, [gw], [chat_grp], 3)),
            ("gw_detail", render_giveaway_admin_detail(gw, chat_grp.title, 3)),
            ("gw_public", render_giveaway_public_post(gw, 3, "MAXGuard")),
            ("posts_free", render_scheduled_posts_list(user_free, [post], [chat_ch], 3)),
            ("billing_free", render_billing_menu(user_free, settings)),
            ("invoice", render_payment_invoice(pay, "Pro • 1 месяц")),
            ("owner_stats", render_owner_admin_stats(db.get_global_stats(), "MAXGuard")),
        ]
        for name, (txt, btns) in screens:
            assert_valid_max_html(self, txt, name)
            assert_valid_buttons(self, btns, name)
            self.assertNotIn("<script>", txt, f"{name}: unescaped XSS tag!")

        db.extend_pro(1, 30)
        user_pro = db.get_user(1)
        for name, (txt, btns) in [
            ("home_pro", render_home(user_pro, [chat_grp], 1, 1, settings)),
            ("domains_pro", render_domains_panel(chat_grp, user_pro)),
            ("autocomment_pro", render_autocomment_panel(chat_ch, user_pro)),
            ("posts_pro", render_scheduled_posts_list(user_pro, [post], [chat_ch], 3)),
            ("billing_pro", render_billing_menu(user_pro, settings)),
        ]:
            assert_valid_max_html(self, txt, name)
            assert_valid_buttons(self, btns, name)

        fin_txt = render_giveaway_finished_post(gw, [{"user_id": 2, "user_name": "Иван <B>", "username": "ivan"}], "MAXGuard")
        assert_valid_max_html(self, fin_txt, "gw_finished")
        db.close()


class TestEndToEndFlows(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        self.max = FakeMaxClient()
        self.yk = FakeYooKassaClient()
        self.settings = Settings(
            max_bot_token="fake_token",
            yookassa_shop_id="shop_1",
            yookassa_secret_key="secret_1",
            yookassa_verify_ip=True,
            yookassa_send_receipt=False,
            owner_user_ids=[900],
            trial_days=3,
        )
        self.app = BotApplication(self.settings, self.db, self.max, self.yk)
        await self.app.initialize_bot_identity()
        self.scheduler = BackgroundScheduler(self.app, interval_sec=1.0)
        self._cb_seq = 0
        self._msg_seq = 0

    async def asyncTearDown(self) -> None:
        self.db.close()

    def _dm(self, uid: int, text: str, name: str = "User") -> Dict[str, Any]:
        self._msg_seq += 1
        return {
            "update_type": "message_created",
            "timestamp": now_ts(),
            "message": {
                "sender": {"user_id": uid, "name": name, "username": f"u{uid}"},
                "recipient": {"chat_type": "dialog", "chat_id": uid},
                "body": {"mid": f"dm_{self._msg_seq}", "text": text},
            },
        }

    def _grp_msg(self, chat_id: int, uid: int, text: str, name: str = "Member", is_forward: bool = False, is_edit: bool = False, mid: Optional[str] = None) -> Dict[str, Any]:
        self._msg_seq += 1
        msg: Dict[str, Any] = {
            "sender": {"user_id": uid, "name": name},
            "recipient": {"chat_type": "chat", "chat_id": chat_id},
            "body": {"mid": mid or f"gm_{self._msg_seq}", "text": text},
        }
        if is_forward:
            msg["link"] = {"type": "forward"}
        return {
            "update_type": "message_edited" if is_edit else "message_created",
            "timestamp": now_ts() + self._msg_seq,
            "message": msg,
        }

    def _cb(self, uid: int, payload: str, name: str = "User") -> Dict[str, Any]:
        self._cb_seq += 1
        return {
            "update_type": "message_callback",
            "timestamp": now_ts(),
            "callback": {
                "callback_id": f"cb_{self._cb_seq}",
                "payload": payload,
                "user": {"user_id": uid, "name": name, "username": f"u{uid}"},
            },
        }

    async def test_onboarding_quota_trial_multiadmin_and_security(self) -> None:
        self.max.chats_meta[1001] = {"chat_id": 1001, "title": "Рабочий чат", "type": "chat"}
        self.max.chat_admins[1001] = [{"user_id": 10}, {"user_id": 11}]
        await self.app.handle_update({"update_type": "bot_added", "chat_id": 1001, "user": {"user_id": 10, "name": "Админ"}, "timestamp": 1})
        self.assertTrue(self.db.get_chat(1001).antispam_enabled)

        # Second admin 11 sends /manage in group -> command deleted + DM panel sent!
        await self.app.handle_update(self._grp_msg(1001, 11, "/manage", name="Со-админ", mid="gm_manage"))
        self.assertIn("gm_manage", self.max.deleted_messages)
        self.assertEqual(self.max.sent_messages[-1]["user_id"], 11)
        self.assertIn("Рабочий чат", self.max.sent_messages[-1]["text"])

        # Admin 10 adds 2nd group on Free plan -> antispam paused
        self.max.chats_meta[1002] = {"chat_id": 1002, "title": "Второй чат", "type": "chat"}
        await self.app.handle_update({"update_type": "bot_added", "chat_id": 1002, "user": {"user_id": 10, "name": "Админ"}, "timestamp": 2})
        self.assertFalse(self.db.get_chat(1002).antispam_enabled)

        # Stranger 777 tries to hijack chat 1001 -> blocked
        await self.app.handle_update(self._cb(777, "toggle:1001:antispam_enabled"))
        self.assertIn("нет прав", self.max.callback_answers[-1]["notification"].lower())
        self.assertTrue(self.db.get_chat(1001).antispam_enabled)

        # Malformed payloads & recursive cancel attack do NOT crash
        for bad_pl in ["toggle:abc:antispam_enabled", "cap:x:y", "gw_join:abc", "fsm:cancel:fsm:cancel:home", "unknown:1:2:3"]:
            await self.app.handle_update(self._cb(10, bad_pl))

        # Admin 10 activates free trial once -> 2nd click does not extend
        await self.app.handle_update(self._cb(10, "billing:trial"))
        self.assertTrue(self.db.get_user(10).is_pro)
        u1 = self.db.get_user(10).pro_until
        await self.app.handle_update(self._cb(10, "billing:trial"))
        self.assertEqual(self.db.get_user(10).pro_until, u1)

        # Now admin 10 can enable antispam on 2nd chat and cycle flood presets
        await self.app.handle_update(self._cb(10, "toggle:1002:antispam_enabled"))
        self.assertTrue(self.db.get_chat(1002).antispam_enabled)
        await self.app.handle_update(self._cb(10, "cycle:1002:flood_preset"))
        self.assertEqual(self.db.get_chat(1002).flood_max_msgs, 8)

    async def test_moderation_escalation_and_admin_bypass(self) -> None:
        self.max.chats_meta[2001] = {"chat_id": 2001, "title": "Группа", "type": "chat"}
        self.max.chat_admins[2001] = [{"user_id": 10}]
        await self.app.handle_update({"update_type": "bot_added", "chat_id": 2001, "user": {"user_id": 10, "name": "Админ"}, "timestamp": 10})
        self.db.update_chat_fields(2001, warn_limit=2, warn_ttl_sec=1)

        # Admin posts external link -> NOT deleted
        await self.app.handle_update(self._grp_msg(2001, 10, "Наша ссылка https://external-partner.ru"))
        self.assertEqual(len(self.max.deleted_messages), 0)

        # Spammer 50 posts external link (warn 1/2)
        await self.app.handle_update(self._grp_msg(2001, 50, "Купи тут https://scam.xyz", name="Спамер"))
        self.assertEqual(len(self.max.deleted_messages), 1)
        self.assertEqual(len(self.max.removed_members), 0)

        # Spammer 50 edits msg to insert link (warn 2/2 -> kicked & blocked!)
        await self.app.handle_update(self._grp_msg(2001, 50, "Заходи https://scam2.xyz", name="Спамер", is_edit=True, mid="gm_edit_1"))
        self.assertIn("gm_edit_1", self.max.deleted_messages)
        self.assertEqual(self.max.removed_members[-1], (2001, 50, True))
        self.assertEqual(self.db.get_chat(2001).deleted_spam_count, 2)
        self.assertEqual(self.db.get_chat(2001).kicked_count, 1)

        # Expire warning notices and run scheduler
        self.db._conn.execute("UPDATE temp_messages SET delete_at = ?", (now_ts() - 5,))
        await self.scheduler.run_once()
        self.assertGreaterEqual(len(self.max.deleted_messages), 4)

    async def test_captcha_security_pass_and_expiry_kick(self) -> None:
        self.db.upsert_user(10, "Админ")
        self.db.register_chat(3001, "Капча-чат", "chat", 10)
        self.db.update_chat_fields(3001, captcha_enabled=True, welcome_enabled=True, captcha_timeout_sec=120)

        await self.app.handle_update({"update_type": "user_added", "chat_id": 3001, "user": {"user_id": 60, "name": "Новичок"}, "timestamp": 100})
        cap = self.db.get_captcha(3001, 60)
        self.assertIsNotNone(cap)
        cap_mid = cap["message_id"]

        await self.app.handle_update(self._grp_msg(3001, 60, "Привет всем!", mid="gm_unverified"))
        self.assertIn("gm_unverified", self.max.deleted_messages)

        # User 61 cannot click user 60's captcha
        await self.app.handle_update(self._cb(61, "cap:3001:60"))
        self.assertIn("другого", self.max.callback_answers[-1]["notification"].lower())
        self.assertIsNotNone(self.db.get_captcha(3001, 60))

        # User 60 passes captcha -> welcome sent
        sent_before = len(self.max.sent_messages)
        await self.app.handle_update(self._cb(60, "cap:3001:60"))
        self.assertIsNone(self.db.get_captcha(3001, 60))
        self.assertIn(cap_mid, self.max.deleted_messages)
        self.assertGreater(len(self.max.sent_messages), sent_before)
        self.assertIn("Новичок", self.max.sent_messages[-1]["text"])

        # User 62 ignores captcha -> scheduler kicks
        await self.app.handle_update({"update_type": "user_added", "chat_id": 3001, "user": {"user_id": 62, "name": "Бот-молчун"}, "timestamp": 101})
        self.db._conn.execute("UPDATE pending_captchas SET expires_at = ? WHERE user_id = 62", (now_ts() - 5,))
        await self.scheduler.run_once()
        self.assertIn((3001, 62, False), self.max.removed_members)

    async def test_channel_pro_comments_autocomment_and_expiry_downgrade(self) -> None:
        self.db.upsert_user(10, "Владелец канала")
        self.db.register_chat(4001, "Мой канал", "channel", 10)

        await self.app.handle_update(self._cb(10, "toggle:4001:moderate_comments"))
        self.assertFalse(self.db.get_chat(4001).moderate_comments)

        self.db.extend_pro(10, 30)
        self.db.update_chat_fields(4001, moderate_comments=True, auto_comment_enabled=True, auto_comment_text="Обсуждаем пост ниже 👇")

        # Post triggers auto-comment while Pro
        await self.app.handle_update({
            "update_type": "message_created",
            "timestamp": 200,
            "message": {
                "sender": {"user_id": 10, "name": "Админ"},
                "recipient": {"chat_type": "channel", "chat_id": 4001},
                "body": {"mid": "post_1", "text": "Вышел новый выпуск!"},
            },
        })
        self.assertEqual(len(self.max.sent_comments), 1)

        # Spam comment deleted while Pro
        await self.app.handle_update({
            "update_type": "comment_created",
            "timestamp": 201,
            "chat_id": 4001,
            "message_id": "post_1",
            "comment": {
                "comment_id": "cm_spam_1",
                "sender": {"user_id": 88, "name": "Спамер"},
                "body": {"text": "Подпишись https://spam-casino.ru"},
            },
        })
        self.assertIn(("post_1", "cm_spam_1"), self.max.deleted_comments)

        # Simulate Pro expiration -> scheduler notifies owner, and Pro comment moderation stops gracefully
        self.db._conn.execute("UPDATE users SET pro_until = ? WHERE user_id = 10", (now_ts() - 10,))
        await self.scheduler.run_once()
        self.assertTrue(any("завершился" in m["text"] for m in self.max.sent_messages if m["user_id"] == 10))

        await self.app.handle_update({
            "update_type": "comment_created",
            "timestamp": 202,
            "chat_id": 4001,
            "message_id": "post_1",
            "comment": {
                "comment_id": "cm_spam_2",
                "sender": {"user_id": 89, "name": "Спамер2"},
                "body": {"text": "Подпишись https://spam2.ru"},
            },
        })
        self.assertNotIn(("post_1", "cm_spam_2"), self.max.deleted_comments)

    async def test_giveaway_lifecycle_free_cap_and_publish_rollback(self) -> None:
        self.db.upsert_user(10, "Админ")
        self.db.register_chat(5001, "Канал гивов", "channel", 10)
        self.max.chat_members[5001] = set(range(101, 200))

        # Test rollback if MAX API fails during publish
        await self.app.handle_update(self._cb(10, "gw:new:5001"))
        await self.app.handle_update(self._dm(10, "Тест ошибки"))
        await self.app.handle_update(self._cb(10, "gw_wiz:skip_desc"))
        await self.app.handle_update(self._cb(10, "gw_wiz:win:1"))
        await self.app.handle_update(self._cb(10, "gw_wiz:dur:3600"))
        self.max.fail_next_send = MaxApiError(403, "No write access")
        await self.app.handle_update(self._cb(10, "gw_wiz:publish"))
        self.assertEqual(self.db.count_active_giveaways(10), 0)

        # Now publish normally on Pro
        self.db.extend_pro(10, 30)
        await self.app.handle_update(self._cb(10, "gw:new:5001"))
        await self.app.handle_update(self._dm(10, "iPhone чехол"))
        await self.app.handle_update(self._cb(10, "gw_wiz:skip_desc"))
        await self.app.handle_update(self._cb(10, "gw_wiz:win:2"))
        await self.app.handle_update(self._cb(10, "gw_wiz:dur:3600"))
        await self.app.handle_update(self._cb(10, "gw_wiz:publish"))

        gws = self.db.list_user_giveaways(10, status="active")
        self.assertEqual(len(gws), 1)
        gid = gws[0].id

        # Non-subscriber 100 rejected
        await self.app.handle_update(self._cb(100, f"gw_join:{gid}", name="Неподписчик"))
        self.assertIn("подпишитесь", self.max.callback_answers[-1]["notification"].lower())

        # 101, 102, 103 join; 101 tries again
        for uid, nm in [(101, "Алиса"), (102, "Борис"), (103, "Виктор")]:
            await self.app.handle_update(self._cb(uid, f"gw_join:{gid}", name=nm))
        await self.app.handle_update(self._cb(101, f"gw_join:{gid}", name="Алиса"))
        self.assertIn("уже участвуете", self.max.callback_answers[-1]["notification"].lower())
        self.assertEqual(self.db.get_giveaway(gid).participants_count, 3)

        # 103 leaves before end -> excluded automatically
        self.max.chat_members[5001].discard(103)
        self.db._conn.execute("UPDATE giveaways SET ends_at = ? WHERE id = ?", (now_ts() - 5, gid))
        await self.scheduler.run_once()

        gw_done = self.db.get_giveaway(gid)
        self.assertEqual(gw_done.status, "finished")
        winners = json.loads(gw_done.winners_json)
        self.assertEqual({w["user_id"] for w in winners}, {101, 102})
        self.assertFalse(await self.app.finish_giveaway(gid))

        # Reroll picks 104
        self.db._conn.execute("INSERT INTO giveaway_participants VALUES (?, 104, 'Дарья', 'darya', ?)", (gid, now_ts()))
        await self.app.handle_update(self._cb(10, f"gw:reroll:{gid}"))
        rerolled = json.loads(self.db.get_giveaway(gid).winners_json)
        self.assertEqual([w["user_id"] for w in rerolled], [104])

    async def test_scheduled_posts_success_failure_and_crash_recovery(self) -> None:
        self.db.upsert_user(10, "Админ")
        self.db.register_chat(6001, "Канал постов", "channel", 10)

        await self.app.handle_update(self._cb(10, "post:new:6001"))
        self.assertIn("Pro", self.max.callback_answers[-1]["notification"])

        self.db.extend_pro(10, 30)
        await self.app.handle_update(self._cb(10, "post:new:6001"))
        await self.app.handle_update(self._dm(10, "Новый анонс вебинара!"))
        await self.app.handle_update(self._dm(10, "Записаться | https://example.ru/reg"))
        await self.app.handle_update(self._cb(10, "post_wiz:dur:900"))

        pid = self.db.list_scheduled_posts(10, status="pending")[0].id
        # Simulate crash recovery from 'publishing'
        self.db._conn.execute("UPDATE scheduled_posts SET status = 'publishing', publish_at = ? WHERE id = ?", (now_ts() - 10, pid))
        self.assertEqual(self.db.recover_stuck_publishing_posts(), 1)
        await self.scheduler.run_once()
        self.assertEqual(self.db.get_scheduled_post(pid).status, "published")
        self.assertEqual(self.max.sent_messages[-1]["buttons"][0][0]["url"], "https://example.ru/reg")

        # Failure notification
        p2 = self.db.create_scheduled_post(6001, 10, "Пост с ошибкой", now_ts() - 5)
        self.max.fail_next_send = MaxApiError(403, "Forbidden")
        await self.scheduler.run_once()
        self.assertEqual(self.db.get_scheduled_post(p2.id).status, "failed")
        self.assertEqual(self.max.sent_messages[-1]["user_id"], 10)

    async def test_yookassa_billing_idempotency_security_and_receipt(self) -> None:
        self.db.upsert_user(20, "Покупатель")
        self.db.activate_trial(20, 3)
        until_before = self.db.get_user(20).pro_until

        await self.app.handle_update(self._cb(20, "billing:buy:pro_30"))
        yk_id = self.yk.created_calls[0]["payment_id"]

        # Untrusted IP -> 403
        code, _ = await self.app.handle_yookassa_webhook({"event": "payment.succeeded", "object": {"id": yk_id}}, client_ip="8.8.8.8")
        self.assertEqual(code, 403)

        # Amount tamper -> mismatch
        self.yk.mark_remote_paid(yk_id, amount_override="1.00")
        _, body_m = await self.app.handle_yookassa_webhook({"event": "payment.succeeded", "object": {"id": yk_id}}, client_ip="185.71.76.10")
        self.assertEqual(body_m["result"], "mismatch")
        self.assertEqual(self.db.get_user(20).pro_until, until_before)

        # Genuine payment -> activated + stacked
        self.yk.mark_remote_paid(yk_id, amount_override="299.00")
        code_ok, body_ok = await self.app.handle_yookassa_webhook({"event": "payment.succeeded", "object": {"id": yk_id}}, client_ip="185.71.76.10")
        self.assertEqual(code_ok, 200)
        self.assertEqual(body_ok["result"], "activated")
        until_after = self.db.get_user(20).pro_until
        self.assertEqual(until_after, until_before + 30 * 86400)

        # Duplicate webhook + manual check -> idempotent
        _, body_dup = await self.app.handle_yookassa_webhook({"event": "payment.succeeded", "object": {"id": yk_id}}, client_ip="185.71.76.10")
        self.assertEqual(body_dup["result"], "already_paid")
        await self.app.handle_update(self._cb(20, f"billing:check:{yk_id}"))
        self.assertEqual(self.db.get_user(20).pro_until, until_after)

        # 54-FZ email flow
        self.settings.yookassa_send_receipt = True
        self.db.upsert_user(21, "Покупатель с чеком")
        await self.app.handle_update(self._cb(21, "billing:buy:pro_90"))
        self.assertEqual(self.db.get_fsm(21)[0], "billing_email")
        await self.app.handle_update(self._dm(21, "bad-email"))
        self.assertEqual(self.db.get_fsm(21)[0], "billing_email")
        await self.app.handle_update(self._dm(21, "client@example.ru"))
        self.assertIsNone(self.db.get_fsm(21))
        self.assertEqual(self.yk.created_calls[-1]["email"], "client@example.ru")

    async def test_owner_admin_and_deduplication_and_throttling(self) -> None:
        await self.app.handle_update(self._dm(10, "/grant_pro 10 30"))
        self.assertFalse(self.db.get_user(10).is_pro)

        await self.app.handle_update(self._dm(900, "/grant_pro 10 14"))
        self.assertTrue(self.db.get_user(10).is_pro)

        await self.app.handle_update(self._dm(900, "/admin"))
        self.assertIn("Панель владельца", self.max.sent_messages[-1]["text"])

        ev = self._dm(10, "/help")
        before = len(self.max.sent_messages)
        await self.app.handle_update(ev)
        await self.app.handle_update(ev)
        self.assertEqual(len(self.max.sent_messages), before + 1)

        # Deletion queue throttling
        deleted: List[Tuple[str, float]] = []
        async def fake_del_msg(mid: str) -> bool:
            deleted.append((mid, time.monotonic()))
            return True
        async def fake_del_cm(mid: str, cid: str) -> bool:
            return True

        q = RateLimitedDeletionQueue(fake_del_msg, fake_del_cm, min_interval=0.05)
        await q.start()
        for i in range(4):
            await q.enqueue(DeleteTask(chat_id=1, message_id=f"m{i}"))
        await asyncio.sleep(0.30)
        await q.stop()
        self.assertEqual(len(deleted), 4)
        for i in range(1, 4):
            self.assertGreaterEqual(deleted[i][1] - deleted[i - 1][1], 0.045)




class TestAuditImprovements(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        self.max = FakeMaxClient()
        self.yk = FakeYooKassaClient()
        self.settings = Settings(
            max_bot_token="fake_token",
            yookassa_shop_id="shop_1",
            yookassa_secret_key="secret_1",
            owner_user_ids=[900],
        )
        self.app = BotApplication(self.settings, self.db, self.max, self.yk)
        await self.app.initialize_bot_identity()
        self.scheduler = BackgroundScheduler(self.app, interval_sec=1.0)
        self._cb_seq = 500
        self._msg_seq = 500

    async def asyncTearDown(self) -> None:
        self.db.close()

    def _cb(self, uid: int, payload: str, name: str = "User") -> Dict[str, Any]:
        self._cb_seq += 1
        return {
            "update_type": "message_callback",
            "timestamp": now_ts(),
            "callback": {
                "callback_id": f"cb_{self._cb_seq}",
                "payload": payload,
                "user": {"user_id": uid, "name": name, "username": f"u{uid}"},
            },
        }

    def _dm(self, uid: int, text: str) -> Dict[str, Any]:
        self._msg_seq += 1
        return {
            "update_type": "message_created",
            "timestamp": now_ts(),
            "message": {
                "sender": {"user_id": uid, "name": f"User{uid}", "username": f"u{uid}"},
                "recipient": {"chat_type": "dialog", "chat_id": uid},
                "body": {"mid": f"dm_{self._msg_seq}", "text": text},
            },
        }

    async def test_fix1_cyrillic_rf_domain_and_max_join_invite_blocked(self) -> None:
        engine = AntiSpamEngine()
        chat = ChatSettings(
            chat_id=700,
            title="Test",
            chat_type="chat",
            owner_user_id=1,
            block_links=True,
            block_bots_invites=True,
            allowed_domains=["max.ru"],
        )
        r_rf = engine.check_message(chat, 10, "Заходи на казино.рф прямо сейчас!", allow_whitelist=True)
        self.assertTrue(r_rf.is_spam)
        self.assertEqual(r_rf.rule, "link")

        r_join = engine.check_message(chat, 11, "Вступай в мой чат max.ru/join/abc123", allow_whitelist=True)
        self.assertTrue(r_join.is_spam)
        self.assertEqual(r_join.rule, "invite")

        # Regular non-invite max.ru link still passes
        r_ok = engine.check_message(chat, 12, "Официальный сайт https://max.ru/help", allow_whitelist=True)
        self.assertFalse(r_ok.is_spam)

    async def test_fix2_fair_per_chat_deletion_no_head_of_line_blocking(self) -> None:
        events: List[Tuple[str, float]] = []

        async def fake_del_msg(mid: str) -> bool:
            events.append((mid, time.monotonic()))
            return True

        async def fake_del_cm(mid: str, cid: str) -> bool:
            return True

        q = RateLimitedDeletionQueue(fake_del_msg, fake_del_cm, min_interval=0.08)
        await q.start()
        # Spam raid of 4 messages in Chat 1, followed by 1 message in Chat 2
        for i in range(4):
            await q.enqueue(DeleteTask(chat_id=1, message_id=f"chat1_{i}"))
        await q.enqueue(DeleteTask(chat_id=2, message_id="chat2_0"))
        await asyncio.sleep(0.45)
        await q.stop()

        mids_order = [m for m, _ in events]
        self.assertEqual(len(mids_order), 5)
        # chat2_0 MUST execute right after chat1_0 (index 1), NOT stuck at index 4!
        self.assertLessEqual(mids_order.index("chat2_0"), 1, f"Head-of-line blocking occurred: {mids_order}")

    async def test_fix3_coadmin_sees_chat_in_chats_list(self) -> None:
        self.max.chats_meta[8001] = {"chat_id": 8001, "title": "Командная группа", "type": "chat"}
        self.max.chat_admins[8001] = [{"user_id": 10}, {"user_id": 11}]
        await self.app.handle_update({"update_type": "bot_added", "chat_id": 8001, "user": {"user_id": 10, "name": "Владелец"}, "timestamp": 701})

        # Co-admin 11 clicks chats:list in DM -> sees Командная группа!
        await self.app.handle_update(self._cb(11, "chats:list", name="Соадмин"))
        ans = self.max.callback_answers[-1]
        self.assertIn("Командная группа", json.dumps(ans, ensure_ascii=False))

    async def test_fix4_giveaway_counter_flushed_after_click_burst(self) -> None:
        self.db.upsert_user(10, "Админ")
        self.db.extend_pro(10, 30)
        self.db.register_chat(8002, "Канал", "channel", 10)
        self.max.chat_members[8002] = {101, 102, 103}

        gw = self.db.create_giveaway(8002, 10, "Бёрст-гив", "", 1, True, now_ts() + 3600, message_id="pub_mid_1")
        # 3 rapid clicks within <50ms
        await self.app.handle_update(self._cb(101, f"gw_join:{gw.id}", name="A"))
        await self.app.handle_update(self._cb(102, f"gw_join:{gw.id}", name="B"))
        await self.app.handle_update(self._cb(103, f"gw_join:{gw.id}", name="C"))
        self.assertIn(gw.id, self.app._dirty_giveaways)

        # Scheduler flushes dirty counter -> public post updated with (3)!
        await self.scheduler.run_once()
        self.assertNotIn(gw.id, self.app._dirty_giveaways)
        self.assertTrue(self.max.edited_messages)
        last_edit = self.max.edited_messages[-1]
        self.assertEqual(last_edit["mid"], "pub_mid_1")
        self.assertIn("(3)", last_edit["buttons"][0][0]["text"])

    async def test_fix5_destructive_confirmations_and_single_stopword_delete(self) -> None:
        self.db.upsert_user(10, "Админ")
        self.db.register_chat(8003, "Чат", "chat", 10)
        self.db.update_chat_fields(8003, stopwords=["казино", "крипта", "займ"])

        # Remove single stopword "крипта"
        await self.app.handle_update(self._cb(10, "sw:del:8003"))
        await self.app.handle_update(self._dm(10, "крипта"))
        self.assertEqual(self.db.get_chat(8003).stopwords, ["казино", "займ"])

        # Clicking clear_ask asks for confirmation and does NOT wipe yet
        await self.app.handle_update(self._cb(10, "sw:clear_ask:8003"))
        self.assertEqual(len(self.db.get_chat(8003).stopwords), 2)
        self.assertIn("Подтверждение", self.max.callback_answers[-1]["text"])

        # Confirming wipes list
        await self.app.handle_update(self._cb(10, "sw:clear:8003"))
        self.assertEqual(self.db.get_chat(8003).stopwords, [])

        # Giveaway cancel_ask does not cancel until confirmed
        gw = self.db.create_giveaway(8003, 10, "Гив", "", 1, False, now_ts() + 3600, message_id="m_gw")
        await self.app.handle_update(self._cb(10, f"gw:cancel_ask:{gw.id}"))
        self.assertEqual(self.db.get_giveaway(gw.id).status, "active")
        await self.app.handle_update(self._cb(10, f"gw:cancel:{gw.id}"))
        self.assertEqual(self.db.get_giveaway(gw.id).status, "cancelled")

    async def test_fix6_yookassa_reuses_recent_pending_invoice(self) -> None:
        self.db.upsert_user(30, "Клиент")
        await self.app.handle_update(self._cb(30, "billing:buy:pro_30"))
        await self.app.handle_update(self._cb(30, "billing:buy:pro_30"))
        # Must NOT create duplicate invoices in YooKassa on double-tap!
        self.assertEqual(len(self.yk.created_calls), 1)




class TestV2SecurityTechnicalAndUXAudit(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        self.max = FakeMaxClient()
        self.yk = FakeYooKassaClient()
        self.settings = Settings(
            max_bot_token="fake_token",
            max_webhook_secret="super_secret_12345",
            yookassa_shop_id="shop_1",
            yookassa_secret_key="secret_1",
            yookassa_verify_ip=True,
            owner_user_ids=[900],
            trial_days=3,
        )
        self.app = BotApplication(self.settings, self.db, self.max, self.yk)
        await self.app.initialize_bot_identity()
        self.scheduler = BackgroundScheduler(self.app, interval_sec=1.0)
        self._cb_seq = 1000
        self._msg_seq = 1000

    async def asyncTearDown(self) -> None:
        self.db.close()

    def _cb(self, uid: int, payload: str, name: str = "User") -> Dict[str, Any]:
        self._cb_seq += 1
        return {
            "update_type": "message_callback",
            "timestamp": now_ts(),
            "callback": {
                "callback_id": f"cb_{self._cb_seq}",
                "payload": payload,
                "user": {"user_id": uid, "name": name, "username": f"u{uid}"},
            },
        }

    def _grp_msg(self, chat_id: int, uid: int, text: str, name: str = "Member", mid: Optional[str] = None) -> Dict[str, Any]:
        self._msg_seq += 1
        return {
            "update_type": "message_created",
            "timestamp": now_ts() + self._msg_seq,
            "message": {
                "sender": {"user_id": uid, "name": name},
                "recipient": {"chat_type": "chat", "chat_id": chat_id},
                "body": {"mid": mid or f"gm_{self._msg_seq}", "text": text},
            },
        }

    async def test_sec1_webhook_config_validation_and_body_size_limit(self) -> None:
        bad_cfg = Settings(max_bot_token="tok", bot_mode="webhook", max_webhook_secret="")
        errs = bad_cfg.validate_for_runtime()
        self.assertTrue(any("MAX_WEBHOOK_SECRET" in e for e in errs))

        # Body size limit: 256 KB allowed, >256 KB -> 413
        st_ok, data_ok = parse_limited_json_bytes(b'{"ok": true}', max_bytes=1024)
        self.assertEqual(st_ok, 200)
        self.assertEqual(data_ok, {"ok": True})

        st_big, _ = parse_limited_json_bytes(b"{" + b" " * 2048 + b"}", max_bytes=1024)
        self.assertEqual(st_big, 413)

        st_bad, _ = parse_limited_json_bytes(b"not json", max_bytes=1024)
        self.assertEqual(st_bad, 400)

    async def test_sec2_redos_immunity_under_4000_char_hostile_payloads(self) -> None:
        engine = AntiSpamEngine()
        chat = ChatSettings(
            chat_id=1,
            title="Stress",
            chat_type="chat",
            owner_user_id=1,
            stopwords=["казино", "криптосигналы", "аааааааааа"] * 50,
            block_links=True,
            block_bots_invites=True,
        )
        hostile_payloads = [
            "a." * 1900 + "notatld",
            "к " * 1900 + "а з и н о",
            "a" + "-a" * 1900 + ".xyz",
            "t" + " " * 1500 + "." + " " * 1500 + "me/scam",
        ]
        for p in hostile_payloads:
            t0 = time.perf_counter()
            engine.check_message(chat, 10, p, now=100.0)
            elapsed_ms = (time.perf_counter() - t0) * 1000
            engine.flood.reset_user(1, 10)
            self.assertLess(elapsed_ms, 50.0, f"Potential ReDoS detected: {elapsed_ms:.2f} ms")

    async def test_sec3_antispam_catches_bare_ipv4_deeplink_and_bracket_domains(self) -> None:
        engine = AntiSpamEngine()
        chat = ChatSettings(
            chat_id=2,
            title="AntiBypass",
            chat_type="chat",
            owner_user_id=1,
            block_links=True,
            block_bots_invites=True,
            allowed_domains=["max.ru"],
        )
        for spam in [
            "Заходи 185.12.34.56/bonus",
            "Сервер 91.200.12.34:8080",
            "Пиши tg://resolve?domain=scam_channel",
            "Чат whatsapp://send?phone=123",
            "Заходи на scam[.]ru прямо сейчас",
            "Смотри casino(.)com/win",
            "Жми bonus[dot]ru",
        ]:
            r = engine.check_message(chat, 10, spam, now=10.0)
            engine.flood.reset_user(2, 10)
            self.assertTrue(r.is_spam, f"Bypassed antispam: {spam!r}")

        # Must NOT false-positive on normal numbers, dates, versions, or emails
        for clean in [
            "Встречаемся в 18.00",
            "Дата релиза 31.12.2026",
            "Обновили до версии 1.2.3",
            "Пишите на почту manager@company.ru",
            "Невалидный IP 999.999.999.999",
        ]:
            r = engine.check_message(chat, 10, clean, now=10.0)
            engine.flood.reset_user(2, 10)
            self.assertFalse(r.is_spam, f"False positive on {clean!r}: {r}")

    async def test_sec4_yookassa_ip_rejects_commas_and_payment_id_rejects_traversal(self) -> None:
        self.assertFalse(is_yookassa_ip("185.71.76.10, 91.200.12.34"))
        self.assertTrue(is_valid_payment_id("2e8f9a1b-000f-5000-8000-1a2b3c4d5e6f"))
        self.assertFalse(is_valid_payment_id("../../admin"))
        self.assertFalse(is_valid_payment_id("pay id with spaces"))

        code, body = await self.app.handle_yookassa_webhook(
            {"event": "payment.succeeded", "object": {"id": "../../evil"}},
            client_ip="185.71.76.10",
        )
        self.assertEqual(code, 400)
        self.assertEqual(body["error"], "invalid_payment_id")

    async def test_sec5_bot_readded_by_coadmin_preserves_pro_owner_and_removal_clears_managers(self) -> None:
        self.db.upsert_user(10, "ProOwner")
        self.db.extend_pro(10, 30)
        self.db.upsert_user(11, "FreeCoAdmin")
        self.max.chats_meta[9001] = {"chat_id": 9001, "title": "ProGroup", "type": "chat"}
        self.max.chat_admins[9001] = [{"user_id": 10}, {"user_id": 11}]

        await self.app.handle_update({"update_type": "bot_added", "chat_id": 9001, "user": {"user_id": 10, "name": "ProOwner"}, "timestamp": 1})
        self.assertEqual(self.db.get_chat(9001).owner_user_id, 10)
        self.assertIn(11, self.db.get_chat_manager_ids(9001))

        # Co-admin 11 triggers bot_added -> Pro owner 10 MUST be preserved!
        await self.app.handle_update({"update_type": "bot_added", "chat_id": 9001, "user": {"user_id": 11, "name": "FreeCoAdmin"}, "timestamp": 2})
        self.assertEqual(self.db.get_chat(9001).owner_user_id, 10)
        self.assertTrue(self.app._is_chat_pro(self.db.get_chat(9001)))

        # Bot removed -> chat deactivated AND chat_managers cleared!
        await self.app.handle_update({"update_type": "bot_removed", "chat_id": 9001, "user": {"user_id": 10}, "timestamp": 3})
        self.assertFalse(self.db.get_chat(9001).active)
        self.assertEqual(self.db.get_chat_manager_ids(9001), [])

    async def test_sec6_scheduled_post_blocked_after_trial_expires(self) -> None:
        self.db.upsert_user(30, "TrialUser")
        self.db.activate_trial(30, 3)
        self.db.register_chat(9002, "TrialChannel", "channel", 30)
        post = self.db.create_scheduled_post(9002, 30, "Отложенный пост после триала", now_ts() - 5)

        # Trial expires
        self.db._conn.execute("UPDATE users SET pro_until = ? WHERE user_id = 30", (now_ts() - 10,))
        await self.scheduler.run_once()

        p_after = self.db.get_scheduled_post(post.id)
        self.assertEqual(p_after.status, "failed")
        self.assertIn("истекла", p_after.error_text.lower())
        # Must NOT have been posted to channel 9002!
        self.assertFalse(any(m["chat_id"] == 9002 for m in self.max.sent_messages))
        # Owner received DM notification with renewal button
        self.assertTrue(any(m["user_id"] == 30 and "не опубликован" in m["text"] for m in self.max.sent_messages))

    async def test_tech1_admin_api_blip_does_not_ban_real_admin(self) -> None:
        self.db.upsert_user(10, "Owner")
        self.db.register_chat(9003, "Group", "chat", 10)
        self.db.update_chat_fields(9003, warn_limit=1)
        self.max.chat_admins[9003] = [{"user_id": 10}, {"user_id": 41}]

        # Sync admins while API works -> stored in cache & DB chat_managers
        await self.app.get_chat_admin_ids(9003, force_refresh=True)

        # Now API fails (returns None) AND in-memory cache expires
        self.max.fail_get_admins = True
        self.app._admins_cache.pop(9003, None)

        # Real co-admin 41 sends an external link -> MUST NOT be deleted or banned!
        await self.app.handle_update(self._grp_msg(9003, 41, "https://partner-site.ru", name="CoAdmin41", mid="m_coadm"))
        self.assertNotIn("m_coadm", self.max.deleted_messages)
        self.assertEqual(len(self.max.removed_members), 0)

    async def test_tech2_spam_raid_deletes_all_without_warning_flood(self) -> None:
        self.db.upsert_user(10, "Owner")
        self.db.register_chat(9004, "RaidGroup", "chat", 10)
        self.db.update_chat_fields(9004, warn_limit=20)

        sent_before = len([m for m in self.max.sent_messages if m["chat_id"] == 9004])
        for i in range(10):
            await self.app.handle_update(self._grp_msg(9004, 666, f"https://spam{i}.ru", name="Raider", mid=f"raid_{i}"))

        # All 10 spam messages MUST be deleted, but at most 1 warning notice posted in chat!
        deleted_raid = [m for m in self.max.deleted_messages if m.startswith("raid_")]
        self.assertEqual(len(deleted_raid), 10)
        notices_sent = len([m for m in self.max.sent_messages if m["chat_id"] == 9004]) - sent_before
        self.assertEqual(notices_sent, 1, f"Expected 1 throttled warning notice, got {notices_sent}")

    async def test_tech3_double_click_publish_and_post_race_prevented(self) -> None:
        self.db.upsert_user(10, "OwnerPro")
        self.db.extend_pro(10, 30)
        self.db.register_chat(9005, "RaceChannel", "channel", 10)

        # Simulate network delay on send_message so two concurrent publish callbacks overlap
        orig_send = self.max.send_message
        async def slow_send(*args, **kwargs):
            await asyncio.sleep(0.03)
            return await orig_send(*args, **kwargs)
        self.max.send_message = slow_send

        self.db.set_fsm(10, "gw_confirm", {
            "chat_id": 9005, "chat_title": "RaceChannel", "title": "Prize",
            "description": "", "winners_count": 1, "ends_at": now_ts() + 3600, "require_subscription": False,
        })
        await asyncio.gather(
            self.app.handle_update(self._cb(10, "gw_wiz:publish")),
            self.app.handle_update(self._cb(10, "gw_wiz:publish")),
        )
        self.assertEqual(len(self.db.list_user_giveaways(10)), 1)

        # Same double-click race on scheduled post
        self.db.set_fsm(10, "post_time", {"chat_id": 9005, "chat_title": "RaceChannel", "text": "Hello", "button_text": "", "button_url": ""})
        await asyncio.gather(
            self.app.handle_update(self._cb(10, "post_wiz:dur:900")),
            self.app.handle_update(self._cb(10, "post_wiz:dur:900")),
        )
        self.assertEqual(len(self.db.list_scheduled_posts(10, status="pending")), 1)

    async def test_tech4_yookassa_canceled_pending_recreated_and_paid_auto_applied(self) -> None:
        self.db.upsert_user(40, "Buyer")
        await self.app.handle_update(self._cb(40, "billing:buy:pro_30"))
        pid1 = self.yk.created_calls[-1]["payment_id"]

        # Remotely canceled on YooKassa checkout page -> next Buy MUST create a fresh invoice!
        self.yk.mark_remote_canceled(pid1)
        await self.app.handle_update(self._cb(40, "billing:buy:pro_30"))
        self.assertEqual(len(self.yk.created_calls), 2)
        self.assertEqual(self.db.get_payment_by_yk_id(pid1).status, "canceled")

        # Remotely paid (webhook delayed) -> clicking Buy again immediately activates Pro instead of creating 3rd invoice!
        pid2 = self.yk.created_calls[-1]["payment_id"]
        self.yk.mark_remote_paid(pid2)
        await self.app.handle_update(self._cb(40, "billing:buy:pro_30"))
        self.assertEqual(len(self.yk.created_calls), 2)
        self.assertTrue(self.db.get_user(40).is_pro)

    async def test_ux1_coadmin_vs_owner_pro_consistency_both_directions(self) -> None:
        # Case A: Owner 10 is Pro, co-admin 11 is Free -> co-admin 11 CAN enable Pro features on Owner 10's channel!
        self.db.upsert_user(10, "ProOwner")
        self.db.extend_pro(10, 30)
        self.db.upsert_user(11, "FreeCoAdmin")
        self.db.register_chat(9010, "ProChan", "channel", 10)
        self.max.chat_admins[9010] = [{"user_id": 10}, {"user_id": 11}]

        await self.app.handle_update(self._cb(11, "toggle:9010:moderate_comments"))
        self.assertTrue(self.db.get_chat(9010).moderate_comments)

        # Case B: Owner 20 is Free, co-admin 21 is Pro -> co-admin 21 CANNOT toggle Pro features on Owner 20's Free channel!
        self.db.upsert_user(20, "FreeOwner")
        self.db.upsert_user(21, "ProCoAdmin")
        self.db.extend_pro(21, 30)
        self.db.register_chat(9011, "FreeChan", "channel", 20)
        self.max.chat_admins[9011] = [{"user_id": 20}, {"user_id": 21}]

        await self.app.handle_update(self._cb(21, "toggle:9011:moderate_comments"))
        self.assertFalse(self.db.get_chat(9011).moderate_comments)
        self.assertIn("владельца", self.max.callback_answers[-1]["notification"].lower())

    async def test_ux2_stale_giveaway_ends_at_rejected_on_publish(self) -> None:
        self.db.upsert_user(10, "Owner")
        self.db.register_chat(9012, "Chan", "channel", 10)
        self.db.set_fsm(10, "gw_confirm", {
            "chat_id": 9012, "chat_title": "Chan", "title": "Stale",
            "description": "", "winners_count": 1, "ends_at": now_ts() - 600, "require_subscription": False,
        })
        await self.app.handle_update(self._cb(10, "gw_wiz:publish"))
        self.assertEqual(len(self.db.list_user_giveaways(10)), 0)
        # FSM moved cleanly back to gw_end so user can pick a new time
        self.assertEqual(self.db.get_fsm(10)[0], "gw_end")

    async def test_ux3_repeated_reroll_never_repeats_disqualified_winners(self) -> None:
        self.db.upsert_user(10, "Owner")
        self.db.register_chat(9013, "Chan", "channel", 10)
        gw = self.db.create_giveaway(9013, 10, "RerollStrict", "", 1, False, now_ts() + 3600, message_id="mrr")
        for u in [1, 2, 3]:
            self.db.add_giveaway_participant(gw.id, u, f"U{u}", f"u{u}", 100)

        self.db.finish_giveaway(gw.id, [{"user_id": 1, "user_name": "U1", "username": "u1"}])
        seen = {1}

        w_r1 = await self.app._reroll_giveaway_winners(self.db.get_giveaway(gw.id))
        self.assertEqual(len(w_r1), 1)
        self.assertNotIn(w_r1[0]["user_id"], seen)
        seen.add(w_r1[0]["user_id"])

        w_r2 = await self.app._reroll_giveaway_winners(self.db.get_giveaway(gw.id))
        self.assertEqual(len(w_r2), 1)
        self.assertNotIn(w_r2[0]["user_id"], seen)
        seen.add(w_r2[0]["user_id"])

        # 3rd reroll: all 3 already chosen -> MUST return empty [], NEVER repeat 1/2/3!
        w_r3 = await self.app._reroll_giveaway_winners(self.db.get_giveaway(gw.id))
        self.assertEqual(w_r3, [])

    async def test_ux4_pagination_reaches_all_25_giveaways_and_15_chats_and_posts(self) -> None:
        self.db.upsert_user(10, "ProOwner")
        self.db.extend_pro(10, 30)
        for i in range(15):
            self.db.register_chat(10000 + i, f"Площадка {i+1}", "channel", 10)
        for i in range(25):
            self.db.create_giveaway(10000, 10, f"Гив #{i+1}", "", 1, False, now_ts() + 3600)
        for i in range(14):
            self.db.create_scheduled_post(10000, 10, f"Пост #{i+1}", now_ts() + 3600 + i * 60)

        # Page 1 of chats -> has Далее button; Page 2 -> reaches last chats
        await self.app.handle_update(self._cb(10, "chats:list:0"))
        ans_c0 = self.max.callback_answers[-1]
        assert_valid_max_html(self, ans_c0["text"], "chats_p0")
        assert_valid_buttons(self, ans_c0["buttons"], "chats_p0")
        self.assertIn("chats:list:1", json.dumps(ans_c0["buttons"]))

        await self.app.handle_update(self._cb(10, "chats:list:1"))
        ans_c1 = self.max.callback_answers[-1]
        self.assertIn("стр. 2/2", ans_c1["text"])

        # Giveaways: 25 items / 6 per page = 5 pages -> page 4 reaches item #25!
        await self.app.handle_update(self._cb(10, "gw:list:4"))
        ans_g4 = self.max.callback_answers[-1]
        assert_valid_max_html(self, ans_g4["text"], "gw_p4")
        assert_valid_buttons(self, ans_g4["buttons"], "gw_p4")
        self.assertIn("стр. 5/5", ans_g4["text"])

        # Scheduled posts: 14 items / 6 per page = 3 pages -> page 2 reachable!
        await self.app.handle_update(self._cb(10, "posts:list:2"))
        ans_p2 = self.max.callback_answers[-1]
        assert_valid_max_html(self, ans_p2["text"], "posts_p2")
        assert_valid_buttons(self, ans_p2["buttons"], "posts_p2")
        self.assertIn("стр. 3/3", ans_p2["text"])

    async def test_ux5_manage_command_fallback_hint_when_dm_unavailable(self) -> None:
        self.db.upsert_user(10, "Owner")
        self.db.register_chat(9015, "Group", "chat", 10)
        self.max.chat_admins[9015] = [{"user_id": 10}, {"user_id": 55}]
        self.max.fail_dm_users.add(55)  # Co-admin 55 never opened DM with bot

        await self.app.handle_update(self._grp_msg(9015, 55, "/manage", name="НовыйАдмин", mid="m_man_fail"))
        self.assertIn("m_man_fail", self.max.deleted_messages)
        # Bot should post an auto-deleting hint in group 9015 mentioning @maxguard_bot!
        group_hints = [m for m in self.max.sent_messages if m["chat_id"] == 9015]
        self.assertEqual(len(group_hints), 1)
        self.assertIn("@maxguard_bot", group_hints[0]["text"])

    async def test_db_migration_adds_excluded_winners_column_on_legacy_db(self) -> None:
        import sqlite3, tempfile
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
            legacy_path = tf.name
        try:
            conn = sqlite3.connect(legacy_path)
            conn.execute("""
                CREATE TABLE giveaways (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    chat_id INTEGER NOT NULL,
                    owner_user_id INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    winners_count INTEGER NOT NULL DEFAULT 1,
                    require_subscription INTEGER NOT NULL DEFAULT 1,
                    ends_at INTEGER NOT NULL,
                    message_id TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'active',
                    winners_json TEXT NOT NULL DEFAULT '[]',
                    created_at INTEGER NOT NULL
                )
            """)
            conn.commit()
            conn.close()

            migrated_db = Database(legacy_path)
            cols = {r["name"] for r in migrated_db._conn.execute("PRAGMA table_info(giveaways)").fetchall()}
            self.assertIn("excluded_winners_json", cols)
            migrated_db.close()
        finally:
            Path(legacy_path).unlink(missing_ok=True)




class TestV3ReleaseReadinessAudit(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.db = Database(":memory:")
        self.max = FakeMaxClient()
        self.yk = FakeYooKassaClient()
        self.settings = Settings(
            max_bot_token="fake_token",
            max_webhook_secret="super_secret_12345",
            yookassa_shop_id="shop_1",
            yookassa_secret_key="secret_1",
            yookassa_verify_ip=True,
            owner_user_ids=[900],
            trial_days=3,
        )
        self.app = BotApplication(self.settings, self.db, self.max, self.yk)
        await self.app.initialize_bot_identity()
        self.scheduler = BackgroundScheduler(self.app, interval_sec=1.0)
        self._cb_seq = 2000
        self._msg_seq = 2000

    async def asyncTearDown(self) -> None:
        self.db.close()

    def _cb(self, uid: int, payload: str, name: str = "User") -> Dict[str, Any]:
        self._cb_seq += 1
        return {
            "update_type": "message_callback",
            "timestamp": now_ts(),
            "callback": {
                "callback_id": f"cb_{self._cb_seq}",
                "payload": payload,
                "user": {"user_id": uid, "name": name, "username": f"u{uid}"},
            },
        }

    def _dm(self, uid: int, text: str, name: str = "User") -> Dict[str, Any]:
        self._msg_seq += 1
        return {
            "update_type": "message_created",
            "timestamp": now_ts(),
            "message": {
                "sender": {"user_id": uid, "name": name, "username": f"u{uid}"},
                "recipient": {"chat_type": "dialog", "chat_id": uid},
                "body": {"mid": f"dm_{self._msg_seq}", "text": text},
            },
        }

    def _grp_msg(self, chat_id: int, uid: int, text: str, name: str = "Member", mid: Optional[str] = None) -> Dict[str, Any]:
        self._msg_seq += 1
        return {
            "update_type": "message_created",
            "timestamp": now_ts() + self._msg_seq,
            "message": {
                "sender": {"user_id": uid, "name": name},
                "recipient": {"chat_type": "chat", "chat_id": chat_id},
                "body": {"mid": mid or f"gm_{self._msg_seq}", "text": text},
            },
        }

    async def test_v3_sec1_demoted_former_owner_loses_management_and_immunity(self) -> None:
        self.max.chats_meta[11001] = {"chat_id": 11001, "title": "TeamGroup", "type": "chat"}
        self.max.chat_admins[11001] = [{"user_id": 10}, {"user_id": 11}]
        await self.app.handle_update({"update_type": "bot_added", "chat_id": 11001, "user": {"user_id": 10, "name": "ExOwner"}, "timestamp": 1})

        # Owner 10 is demoted in MAX; only 11 remains admin
        self.max.chat_admins[11001] = [{"user_id": 11}]
        await self.app.get_chat_admin_ids(11001, force_refresh=True)

        # Former owner 10 CANNOT manage chat settings anymore
        await self.app.handle_update(self._cb(10, "toggle:11001:antispam_enabled"))
        self.assertIn("нет прав", self.max.callback_answers[-1]["notification"].lower())
        self.assertTrue(self.db.get_chat(11001).antispam_enabled)

        # Former owner 10 no longer sees the group in their chats list
        self.assertEqual([c.chat_id for c in self.db.get_user_chats(10)], [])
        self.assertEqual([c.chat_id for c in self.db.get_user_chats(11)], [11001])

        # Former owner 10 no longer bypasses anti-spam in group!
        await self.app.handle_update(self._grp_msg(11001, 10, "Спам ссылка https://evil.ru", mid="m_demoted"))
        self.assertIn("m_demoted", self.max.deleted_messages)

    async def test_v3_sec2_antispam_catches_attached_parens_email_spoof_cyrillic_invite_and_spam_tlds(self) -> None:
        engine = AntiSpamEngine()
        chat = ChatSettings(
            chat_id=11002,
            title="Guard",
            chat_type="chat",
            owner_user_id=1,
            block_links=True,
            block_bots_invites=True,
            allowed_domains=["max.ru"],
        )
        for spam in [
            "смотри(evil.ru)",
            "текст,evil.ru",
            "подробности(evil[.]ru)",
            "жми fake@evil.ru/bonus",
            "t.mе/scam_chan",  # Cyrillic 'е'
            "vk.сс/abc123",    # Cyrillic 'с'
            "заходи на free-money.cfd",
            "переходи на win.icu/promo",
            "бонус на cash.space",
            "жми mega.pw",
        ]:
            r = engine.check_message(chat, 10, spam, now=10.0)
            engine.flood.reset_user(11002, 10)
            self.assertTrue(r.is_spam, f"Bypassed v3 antispam: {spam!r}")

        # Pure emails and normal text still pass cleanly
        for clean in [
            "Пишите на support@company.ru по вопросам доставки.",
            "Цена выросла на 12.50 руб.",
            "Обычный текст (без ссылок) и скобки.",
        ]:
            r = engine.check_message(chat, 10, clean, now=10.0)
            engine.flood.reset_user(11002, 10)
            self.assertFalse(r.is_spam, f"False positive on {clean!r}: {r}")

    async def test_v3_sec3_button_url_rejects_localhost_and_private_ips(self) -> None:
        self.assertTrue(is_safe_public_url("https://example.ru/promo?id=1"))
        self.assertTrue(is_safe_public_url("http://ozon.ru/item/123"))
        for bad in [
            "https://localhost/admin",
            "http://127.0.0.1:8080/health",
            "https://10.0.0.1/internal",
            "https://192.168.1.1/router",
            "https://169.254.169.254/latest/meta-data",
            "https://service.internal/api",
            "javascript:alert(1)",
            "https://nodot",
        ]:
            self.assertFalse(is_safe_public_url(bad), f"Unsafe URL accepted: {bad!r}")

    async def test_v3_sec4_malformed_json_updates_never_raise(self) -> None:
        for weird in [
            {"update_type": "message_created", "message": "not_a_dict"},
            {"update_type": "message_edited", "message": 12345},
            {"update_type": "message_callback", "callback": "not_a_dict"},
            {"update_type": "bot_added", "chat_id": "bad", "user": "not_a_dict"},
            {"update_type": "comment_created", "chat_id": 1, "message_id": "m", "comment": ["list"]},
            {"update_type": "message_created", "message": {"body": "not_a_dict", "recipient": [], "sender": None}},
        ]:
            await self.app.handle_update(weird)  # Must not raise!

    async def test_v3_tech1_truncate_html_safe_never_splits_entities(self) -> None:
        s = "<b>" + ("a" * 30) + "&amp;world &#128512;</b>"
        for lim in range(36, len(s) + 2):
            out = truncate_html_safe(s, limit=lim)
            self.assertLessEqual(len(out), lim)
            assert_valid_max_html(self, out, f"entity_lim_{lim}")
            # Ensure no dangling '&' without ';' before '…'
            self.assertIsNone(re.search(r"&(?:[a-zA-Z]{0,10}|#\d{0,7})…", out), f"Split entity at lim={lim}: {out!r}")

    async def test_v3_tech2_bot_added_without_user_picks_channel_owner_from_admins(self) -> None:
        self.db.upsert_user(77, "RealChannelOwner")
        self.db.extend_pro(77, 30)
        self.max.chats_meta[11005] = {"chat_id": 11005, "title": "SilentOwnerChan", "type": "channel"}
        self.max.chat_admins[11005] = [
            {"user_id": self.max.bot_id, "is_owner": False},
            {"user_id": 78, "is_owner": False},
            {"user_id": 77, "is_owner": True, "name": "RealChannelOwner"},
        ]
        await self.app.handle_update({"update_type": "bot_added", "chat_id": 11005, "is_channel": True, "timestamp": 50})
        ch = self.db.get_chat(11005)
        self.assertEqual(ch.owner_user_id, 77)
        self.assertTrue(self.app._is_chat_pro(ch))

    async def test_v3_tech3_post_length_validated_after_html_escaping(self) -> None:
        self.db.upsert_user(10, "OwnerPro")
        self.db.extend_pro(10, 30)
        self.db.register_chat(11006, "Chan", "channel", 10)
        self.db.set_fsm(10, "post_text", {"chat_id": 11006, "chat_title": "Chan"})

        # 1500 '<' chars is <3800 raw, but 6000 chars after esc() -> MUST be rejected upfront!
        await self.app.handle_update(self._dm(10, "<" * 1500))
        self.assertEqual(self.db.get_fsm(10)[0], "post_text")
        self.assertIn("слишком длинный", self.max.sent_messages[-1]["text"].lower())

    async def test_v3_tech4_yookassa_none_handled_without_assert(self) -> None:
        app_no_yk = BotApplication(self.settings, self.db, self.max, yookassa=None)
        u = self.db.upsert_user(80, "Buyer")
        # Direct call must not raise AssertionError even if called with yookassa=None
        await app_no_yk._start_yookassa_payment(u, "pro_30", callback_id="cb_noyk")
        self.assertIn("недоступен", self.max.callback_answers[-1]["notification"].lower())

    async def test_v3_ux1_coadmin_full_team_workflow_on_pro_channel(self) -> None:
        self.db.upsert_user(10, "OwnerPro")
        self.db.extend_pro(10, 30)
        self.db.upsert_user(11, "CoAdminFree")
        self.max.chats_meta[11010] = {"chat_id": 11010, "title": "TeamProChan", "type": "channel"}
        self.max.chat_admins[11010] = [{"user_id": 10}, {"user_id": 11}]
        await self.app.handle_update({"update_type": "bot_added", "chat_id": 11010, "is_channel": True, "user": {"user_id": 10, "name": "OwnerPro"}, "timestamp": 1})

        # Owner creates giveaway & scheduled post
        gw_owner = self.db.create_giveaway(11010, 10, "Гив владельца", "", 1, False, now_ts() + 3600, message_id="m_o1")
        sp_owner = self.db.create_scheduled_post(11010, 10, "Пост владельца", now_ts() + 3600)

        # 1) Free co-admin 11 SEES owner's giveaway and scheduled post + has Create Post button!
        await self.app.handle_update(self._cb(11, "gw:list"))
        self.assertIn("Гив владельца", self.max.callback_answers[-1]["text"])
        self.assertIn("/ 25", self.max.callback_answers[-1]["text"])

        await self.app.handle_update(self._cb(11, "posts:list"))
        self.assertIn("Пост владельца", self.max.callback_answers[-1]["text"])
        self.assertIn("post:pick_chat", json.dumps(self.max.callback_answers[-1]["buttons"]))

        # 2) Free co-admin 11 can cancel owner's scheduled post on their shared channel
        await self.app.handle_update(self._cb(11, f"post:cancel:{sp_owner.id}"))
        self.assertEqual(self.db.get_scheduled_post(sp_owner.id).status, "cancelled")

        # 3) Free co-admin 11 launches giveaway #1 and CAN also launch giveaway #2 on Pro channel
        gw_co = self.db.create_giveaway(11010, 11, "Гив со-админа", "", 1, False, now_ts() + 3600, message_id="m_c1")
        await self.app.handle_update(self._cb(11, "gw:new:11010"))
        self.assertIn("Шаг 1", self.max.callback_answers[-1]["text"])

        # 4) 55 participants can join CoAdmin's giveaway on Pro channel (NOT capped at Free 50!)
        for i in range(55):
            await self.app.handle_update(self._cb(7000 + i, f"gw_join:{gw_co.id}", name=f"P{i}"))
        self.assertEqual(self.db.get_giveaway(gw_co.id).participants_count, 55)

    async def test_v3_ux2_free_giveaway_50_cap_notifies_owner_once(self) -> None:
        self.db.upsert_user(50, "FreeOwner")
        self.db.register_chat(11012, "FreeChan", "channel", 50)
        gw = self.db.create_giveaway(11012, 50, "Бесплатный гив", "", 1, False, now_ts() + 3600, message_id="m_f50")

        before_dm = len([m for m in self.max.sent_messages if m["user_id"] == 50])
        for i in range(53):
            await self.app.handle_update(self._cb(8000 + i, f"gw_join:{gw.id}", name=f"U{i}"))
        after_dms = [m for m in self.max.sent_messages if m["user_id"] == 50][before_dm:]

        # Owner alerted EXACTLY ONCE (not spammed on 51st, 52nd, 53rd clicks!)
        self.assertEqual(len(after_dms), 1)
        self.assertIn("50 участников", after_dms[0]["text"])
        self.assertIn("billing:menu", json.dumps(after_dms[0]["buttons"]))

    async def test_v3_ux3_grant_pro_zero_and_revoke_pro_commands(self) -> None:
        self.db.upsert_user(88, "Target")
        self.db.extend_pro(88, 30)
        self.assertTrue(self.db.get_user(88).is_pro)

        # /grant_pro 88 0 revokes Pro instead of giving +1 day!
        await self.app.handle_update(self._dm(900, "/grant_pro 88 0"))
        self.assertFalse(self.db.get_user(88).is_pro)

        # Grant again, then revoke via /revoke_pro 88
        await self.app.handle_update(self._dm(900, "/grant_pro 88 15"))
        self.assertTrue(self.db.get_user(88).is_pro)
        await self.app.handle_update(self._dm(900, "/revoke_pro 88"))
        self.assertFalse(self.db.get_user(88).is_pro)

    async def test_v3_ux4_pick_chat_pagination_reaches_20_chats(self) -> None:
        self.db.upsert_user(10, "ProOwner")
        self.db.extend_pro(10, 30)
        for i in range(20):
            self.db.register_chat(12000 + i, f"Канал #{i+1}", "channel", 10)

        await self.app.handle_update(self._cb(10, "gw:pick_chat:0"))
        ans0 = self.max.callback_answers[-1]
        assert_valid_max_html(self, ans0["text"], "pick_gw_0")
        assert_valid_buttons(self, ans0["buttons"], "pick_gw_0")
        self.assertIn("gw:pick_chat:1", json.dumps(ans0["buttons"]))

        # Page 2 (index 2) reaches items 17..20
        await self.app.handle_update(self._cb(10, "gw:pick_chat:2"))
        ans2 = self.max.callback_answers[-1]
        self.assertIn("стр. 3/3", ans2["text"])

        # Same for post:pick_chat
        await self.app.handle_update(self._cb(10, "post:pick_chat:2"))
        ans_p2 = self.max.callback_answers[-1]
        self.assertIn("стр. 3/3", ans_p2["text"])

    async def test_v3_ux5_fsm_contextual_cancel_and_min_stopword_length(self) -> None:
        self.db.upsert_user(10, "Owner")
        self.db.register_chat(11020, "Chat", "chat", 10)

        # Empty message during gw_title offers cancel back to gw:list (not home)
        self.db.set_fsm(10, "gw_title", {"chat_id": 11020, "chat_title": "Chat"})
        await self.app.handle_update(self._dm(10, ""))
        self.assertEqual(self.max.sent_messages[-1]["buttons"][0][0]["payload"], "fsm:cancel:gw:list")

        # 1-char stopword 'а' rejected; mixed 'а, казино' skips 'а' and saves 'казино'
        self.db.set_fsm(10, "sw_add", {"chat_id": 11020})
        await self.app.handle_update(self._dm(10, "а, и"))
        self.assertEqual(self.db.get_chat(11020).stopwords, [])
        self.assertEqual(self.db.get_fsm(10)[0], "sw_add")

        await self.app.handle_update(self._dm(10, "а, казино"))
        self.assertEqual(self.db.get_chat(11020).stopwords, ["казино"])
        self.assertIn("Пропущено", self.max.sent_messages[-1]["text"])



    async def test_v3_bothost_ca_bundle_and_ssl_flags(self) -> None:
        import tempfile
        from app.max_client import build_runtime_ca_bundle

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # Without network fetch (auto_fetch_ru_ca=False), should still build valid bundle from system/certifi CAs
            out = build_runtime_ca_bundle(d, extra_ca_path=None, auto_fetch_ru_ca=False)
            self.assertIsNotNone(out)
            self.assertTrue(Path(out).exists())
            self.assertIn("BEGIN CERTIFICATE", Path(out).read_text(encoding="utf-8", errors="ignore"))

        # Check env flags
        os.environ["MAX_SSL_VERIFY"] = "false"
        os.environ["AUTO_FETCH_RU_CA"] = "false"
        try:
            cfg = Settings.from_env()
            self.assertFalse(cfg.max_ssl_verify)
            self.assertFalse(cfg.auto_fetch_ru_ca)
        finally:
            os.environ.pop("MAX_SSL_VERIFY", None)
            os.environ.pop("AUTO_FETCH_RU_CA", None)



    async def test_v3_fastapi_webhook_no_pep563_request_422_trap(self) -> None:
        """Prevents FastAPI 422 bug where `from __future__ import annotations` + local `Request` breaks route DI."""
        main_src = (ROOT / "app/main.py").read_text(encoding="utf-8")
        self.assertNotIn("from __future__ import annotations", main_src)
        self.assertIn("from fastapi import FastAPI, HTTPException, Request", main_src)



    async def test_v4_channel_bot_added_uses_get_chat_owner_id_when_admins_403(self) -> None:
        """If MAX omits update.user on channel bot_added and returns 403 on /members/admins, use GET /chats owner_id."""
        ch_id = -82977506808361
        self.max.chats_meta[ch_id] = {
            "chat_id": ch_id,
            "title": "Тестовый канал",
            "type": "channel",
            "owner_id": 3531305,
        }
        self.max.fail_get_admins = True
        self.db.upsert_user(3531305, "Илья", "ilya")

        await self.app.handle_update({
            "update_type": "bot_added",
            "chat_id": ch_id,
            "is_channel": True,
            "timestamp": 1001,
        })

        chats = self.db.get_user_chats(3531305)
        self.assertEqual(len(chats), 1)
        self.assertEqual(chats[0].chat_id, ch_id)
        self.assertEqual(chats[0].chat_type, "channel")
        dms = [m for m in self.max.sent_messages if m.get("user_id") == 3531305]
        self.assertTrue(any("Тестовый канал" in m["text"] for m in dms))

    async def test_v4_manual_bind_channel_code_works_even_anonymous_and_403(self) -> None:
        """One-time /bind CODE posted anonymously in channel links channel & deletes the bind message."""
        ch_id = -82977506808399
        self.max.chats_meta[ch_id] = {
            "chat_id": ch_id,
            "title": "Анонимный канал",
            "type": "channel",
        }
        self.max.fail_get_admins = True
        self.db.upsert_user(3531305, "Илья", "ilya")

        await self.app.handle_update({
            "update_type": "message_callback",
            "callback": {
                "callback_id": "cb_bind_1",
                "payload": "chats:bind",
                "user": {"user_id": 3531305, "name": "Илья"},
            },
        })
        ans = self.max.callback_answers[-1]
        import re as _re
        m = _re.search(r"/bind ([A-Z0-9]{6})", ans["text"])
        self.assertIsNotNone(m, f"Bind code missing in: {ans['text']}")
        code = m.group(1)

        await self.app.handle_update({
            "update_type": "message_created",
            "timestamp": 2001,
            "message": {
                "recipient": {"chat_id": ch_id, "chat_type": "channel"},
                "body": {"mid": "mid_bind_post", "text": f"/bind {code}"},
            },
        })

        chats = self.db.get_user_chats(3531305)
        self.assertTrue(any(c.chat_id == ch_id and c.chat_type == "channel" for c in chats))
        self.assertIn("mid_bind_post", self.max.deleted_messages)
        self.assertIsNone(self.db.consume_bind_token(code))

    async def test_v4_chats_sync_button_discovers_channel_via_get_chats(self) -> None:
        """Tapping chats:sync pulls channels via GET /chats and links matching owner_id."""
        ch_id = -82977506808401
        self.max.chats_meta[ch_id] = {
            "chat_id": ch_id,
            "title": "Канал из Sync",
            "type": "channel",
            "owner_id": 3531305,
        }
        self.max.fail_get_admins = True
        self.db.upsert_user(3531305, "Илья", "ilya")

        await self.app.handle_update({
            "update_type": "message_callback",
            "callback": {
                "callback_id": "cb_sync_1",
                "payload": "chats:sync",
                "user": {"user_id": 3531305, "name": "Илья"},
            },
        })

        chats = self.db.get_user_chats(3531305)
        self.assertTrue(any(c.chat_id == ch_id and c.title == "Канал из Sync" for c in chats))



    async def test_v5_yookassa_network_timeout_returns_error_message_instead_of_silent_crash(self) -> None:
        """Unexpected network/timeout exception from YooKassa never hangs silently; user gets Retry button."""
        from app.ui import TARIFF_PLANS
        uid = 3531305
        self.db.upsert_user(uid, "Илья", "ilya")
        self.db.set_user_email(uid, "test@example.ru")

        orig_create = self.yk.create_payment
        async def _boom(*args, **kwargs):
            raise TimeoutError("simulated connect timeout")
        self.yk.create_payment = _boom
        try:
            plan_code = next(iter(TARIFF_PLANS.keys()))
            await self.app.handle_update({
                "update_type": "message_callback",
                "callback": {
                    "callback_id": "cb_yk_timeout",
                    "payload": f"billing:buy:{plan_code}",
                    "user": {"user_id": uid, "name": "Илья"},
                },
            })
        finally:
            self.yk.create_payment = orig_create

        self.assertTrue(self.max.callback_answers)
        last = self.max.callback_answers[-1]
        self.assertIn("ЮKassa", last["text"])
        flat_payloads = [btn.get("payload") for row in (last.get("buttons") or []) for btn in row]
        self.assertIn(f"billing:buy:{plan_code}", flat_payloads)

    async def test_v5_hide_pro_tag_when_subscription_active(self) -> None:
        """Users with active Pro should not see '(Pro)' tags next to feature toggles."""
        from app.ui import render_chat_panel, render_antispam_panel
        uid = 5001
        user_free = self.db.upsert_user(uid, "Free", "free")
        ch = self.db.register_chat(-5001, "Канал", "channel", uid)

        t_free, _ = render_chat_panel(ch, user_free, chat_is_pro=False)
        t_as_free, _ = render_antispam_panel(ch, user_free, chat_is_pro=False)
        self.assertIn("(Pro)", t_free)
        self.assertIn("(Pro)", t_as_free)

        self.db.extend_pro(uid, 30)
        user_pro = self.db.get_user(uid)
        t_pro, _ = render_chat_panel(ch, user_pro, chat_is_pro=True)
        t_as_pro, b_as_pro = render_antispam_panel(ch, user_pro, chat_is_pro=True)
        self.assertNotIn("(Pro)", t_pro)
        self.assertNotIn("(Pro)", t_as_pro)
        btn_texts = [btn.get("text", "") for row in b_as_pro for btn in row]
        self.assertFalse(any("(Pro)" in bt for bt in btn_texts))

    async def test_v5_homoglyph_u_to_i_and_stopwords_full_list_viewer(self) -> None:
        """Antispam catches 'к@зuн0', and stopwords UI provides full-list view + preview on delete."""
        uid = 5002
        self.db.upsert_user(uid, "Owner", "owner")
        self.db.extend_pro(uid, 30)
        cid = -5002
        words = [f"слово{i}" for i in range(45)] + ["казино"]
        self.db.register_chat(cid, "Группа", "chat", uid)
        chat = self.db.update_chat_fields(cid, stopwords=words)

        # 1. Check homoglyph 'к@зuн0'
        res = self.app.antispam.check_message(chat, user_id=999, text="к@зuн0")
        self.assertTrue(res.is_spam)
        self.assertEqual(res.rule, "stopword")

        # 2. Check sw:view page 0 and page 1
        await self.app.handle_update({
            "update_type": "message_callback",
            "callback": {
                "callback_id": "cb_sw_view0",
                "payload": f"sw:view:{cid}:0",
                "user": {"user_id": uid, "name": "Owner"},
            },
        })
        ans0 = self.max.callback_answers[-1]
        self.assertIn("слово0", ans0["text"])
        self.assertIn("стр. 1/2", ans0["text"])

        await self.app.handle_update({
            "update_type": "message_callback",
            "callback": {
                "callback_id": "cb_sw_view1",
                "payload": f"sw:view:{cid}:1",
                "user": {"user_id": uid, "name": "Owner"},
            },
        })
        ans1 = self.max.callback_answers[-1]
        self.assertIn("казино", ans1["text"])

        # 3. Check sw:del shows current words
        await self.app.handle_update({
            "update_type": "message_callback",
            "callback": {
                "callback_id": "cb_sw_del",
                "payload": f"sw:del:{cid}",
                "user": {"user_id": uid, "name": "Owner"},
            },
        })
        ans_del = self.max.callback_answers[-1]
        self.assertIn("слово0", ans_del["text"])



    async def test_v5_1_real_yookassa_client_has_retry_and_converts_timeout(self) -> None:
        """Instantiates real YooKassaClient, verifies _request_with_retry retries once with same Idempotence-Key and raises YooKassaError."""
        import types
        from unittest.mock import patch
        from app.yookassa_client import YooKassaClient, YooKassaError

        class FakeHTTPError(Exception):
            pass

        class FakeConnectTimeout(FakeHTTPError):
            pass

        class FakeConnectError(FakeHTTPError):
            pass

        class FakeReadTimeout(FakeHTTPError):
            pass

        class FakeRemoteProtocolError(FakeHTTPError):
            pass

        class FakeResponse:
            def __init__(self, status_code: int, payload: dict):
                self.status_code = status_code
                self._payload = payload
                self.text = str(payload)

            def json(self):
                return self._payload

        class FakeAsyncClient:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

            async def post(self, *args, **kwargs):
                raise NotImplementedError

            async def get(self, *args, **kwargs):
                raise NotImplementedError

            async def aclose(self):
                return None

        fake_httpx = types.SimpleNamespace(
            HTTPError=FakeHTTPError,
            ConnectTimeout=FakeConnectTimeout,
            ConnectError=FakeConnectError,
            ReadTimeout=FakeReadTimeout,
            RemoteProtocolError=FakeRemoteProtocolError,
            Timeout=lambda **kw: kw,
            AsyncHTTPTransport=lambda **kw: ("transport", kw),
            AsyncClient=FakeAsyncClient,
        )

        with patch.dict(sys.modules, {"httpx": fake_httpx}):
            client = YooKassaClient(shop_id="123456", secret_key="test_secret", timeout=2.0)
            try:
                self.assertTrue(hasattr(client, "_request_with_retry"))
                self.assertEqual(client._client.kwargs["transport"], ("transport", {"local_address": "0.0.0.0"}))

                # 1. Transient ConnectTimeout on attempt 1, 200 OK on attempt 2 (same Idempotence-Key)
                calls = []

                async def _flaky_post(path, json=None, headers=None):
                    calls.append((path, headers.get("Idempotence-Key") if headers else None))
                    if len(calls) == 1:
                        raise FakeConnectTimeout("simulated timeout")
                    return FakeResponse(
                        200,
                        {
                            "id": "2f123456-000f-5000-8000-111122223333",
                            "status": "pending",
                            "amount": {"value": "299.00", "currency": "RUB"},
                            "confirmation": {"confirmation_url": "https://yoomoney.ru/checkout/test"},
                        },
                    )

                client._client.post = _flaky_post
                created = await client.create_payment(
                    amount_rub=299,
                    description="Test Pro",
                    return_url="https://max.ru",
                    metadata={"user_id": 1},
                )
                self.assertEqual(len(calls), 2)
                self.assertEqual(calls[0][1], calls[1][1])
                self.assertEqual(created.payment_id, "2f123456-000f-5000-8000-111122223333")

                # 2. Persistent ConnectTimeout raises YooKassaError
                async def _always_timeout(path, json=None, headers=None):
                    raise FakeConnectTimeout("persistent timeout")

                client._client.post = _always_timeout
                with self.assertRaises(YooKassaError) as ctx:
                    await client.create_payment(
                        amount_rub=299,
                        description="Test Pro",
                        return_url="https://max.ru",
                        metadata={"user_id": 1},
                    )
                self.assertIn("FakeConnectTimeout", str(ctx.exception))
            finally:
                await client.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
