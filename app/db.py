from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from app.config import FREE_LIMITS, PRO_LIMITS


def now_ts() -> int:
    return int(time.time())


@dataclass
class UserRecord:
    user_id: int
    name: str
    username: str
    email: str
    pro_until: int
    trial_used: bool
    expiry_notified_3d: int
    expiry_notified_0d: int
    created_at: int

    @property
    def is_pro(self) -> bool:
        return self.pro_until > now_ts()

    @property
    def limits(self) -> Dict[str, Any]:
        return PRO_LIMITS if self.is_pro else FREE_LIMITS


@dataclass
class ChatSettings:
    chat_id: int
    title: str
    chat_type: str  # "chat" | "channel"
    owner_user_id: int
    active: bool = True

    # Anti-spam & moderation
    antispam_enabled: bool = True
    block_links: bool = True
    block_forwards: bool = False
    block_bots_invites: bool = True
    moderate_comments: bool = False
    stopwords: List[str] = field(default_factory=list)
    allowed_domains: List[str] = field(default_factory=lambda: ["max.ru"])
    flood_enabled: bool = True
    flood_max_msgs: int = 5
    flood_window_sec: int = 10
    warn_limit: int = 3
    warn_ttl_sec: int = 45

    # Welcome & Captcha
    welcome_enabled: bool = False
    welcome_text: str = "Добро пожаловать, {name}! Ознакомьтесь с правилами чата и будьте вежливы."
    welcome_ttl_sec: int = 120
    captcha_enabled: bool = False
    captcha_timeout_sec: int = 300

    # Channel auto first-comment (Pro)
    auto_comment_enabled: bool = False
    auto_comment_text: str = ""

    # Branding (Pro)
    hide_branding: bool = False

    # Counters
    deleted_spam_count: int = 0
    kicked_count: int = 0


@dataclass
class GiveawayRecord:
    id: int
    chat_id: int
    owner_user_id: int
    title: str
    description: str
    winners_count: int
    require_subscription: bool
    ends_at: int
    message_id: str
    status: str  # "active" | "finished" | "cancelled"
    winners_json: str
    created_at: int
    participants_count: int = 0
    excluded_winners_json: str = "[]"


@dataclass
class ScheduledPostRecord:
    id: int
    chat_id: int
    owner_user_id: int
    text: str
    button_text: str
    button_url: str
    publish_at: int
    status: str  # "pending" | "publishing" | "published" | "failed" | "cancelled"
    published_message_id: str
    error_text: str
    created_at: int


@dataclass
class PaymentRecord:
    id: int
    yookassa_payment_id: str
    user_id: int
    plan_code: str
    amount_rub: int
    days: int
    status: str  # "pending" | "succeeded" | "canceled"
    confirmation_url: str
    created_at: int
    paid_at: int


SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;

CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    pro_until INTEGER NOT NULL DEFAULT 0,
    trial_used INTEGER NOT NULL DEFAULT 0,
    expiry_notified_3d INTEGER NOT NULL DEFAULT 0,
    expiry_notified_0d INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS chats (
    chat_id INTEGER PRIMARY KEY,
    title TEXT NOT NULL DEFAULT 'Без названия',
    chat_type TEXT NOT NULL DEFAULT 'chat',
    owner_user_id INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1,
    antispam_enabled INTEGER NOT NULL DEFAULT 1,
    block_links INTEGER NOT NULL DEFAULT 1,
    block_forwards INTEGER NOT NULL DEFAULT 0,
    block_bots_invites INTEGER NOT NULL DEFAULT 1,
    moderate_comments INTEGER NOT NULL DEFAULT 0,
    stopwords_json TEXT NOT NULL DEFAULT '[]',
    allowed_domains_json TEXT NOT NULL DEFAULT '["max.ru"]',
    flood_enabled INTEGER NOT NULL DEFAULT 1,
    flood_max_msgs INTEGER NOT NULL DEFAULT 5,
    flood_window_sec INTEGER NOT NULL DEFAULT 10,
    warn_limit INTEGER NOT NULL DEFAULT 3,
    warn_ttl_sec INTEGER NOT NULL DEFAULT 45,
    welcome_enabled INTEGER NOT NULL DEFAULT 0,
    welcome_text TEXT NOT NULL DEFAULT 'Добро пожаловать, {name}! Ознакомьтесь с правилами чата и будьте вежливы.',
    welcome_ttl_sec INTEGER NOT NULL DEFAULT 120,
    captcha_enabled INTEGER NOT NULL DEFAULT 0,
    captcha_timeout_sec INTEGER NOT NULL DEFAULT 300,
    auto_comment_enabled INTEGER NOT NULL DEFAULT 0,
    auto_comment_text TEXT NOT NULL DEFAULT '',
    hide_branding INTEGER NOT NULL DEFAULT 0,
    deleted_spam_count INTEGER NOT NULL DEFAULT 0,
    kicked_count INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_chats_owner ON chats(owner_user_id, active);

CREATE TABLE IF NOT EXISTS chat_managers (
    chat_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    PRIMARY KEY (chat_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_chat_managers_user ON chat_managers(user_id);

CREATE TABLE IF NOT EXISTS warnings (
    chat_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    last_reason TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (chat_id, user_id)
);

CREATE TABLE IF NOT EXISTS pending_captchas (
    chat_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    user_name TEXT NOT NULL DEFAULT '',
    message_id TEXT NOT NULL DEFAULT '',
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (chat_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_captchas_expires ON pending_captchas(expires_at);

CREATE TABLE IF NOT EXISTS temp_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id INTEGER NOT NULL,
    message_id TEXT NOT NULL,
    delete_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_temp_messages_delete ON temp_messages(delete_at);

CREATE TABLE IF NOT EXISTS giveaways (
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
    excluded_winners_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_giveaways_status_ends ON giveaways(status, ends_at);
CREATE INDEX IF NOT EXISTS idx_giveaways_owner ON giveaways(owner_user_id, status);

CREATE TABLE IF NOT EXISTS giveaway_participants (
    giveaway_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    user_name TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    joined_at INTEGER NOT NULL,
    PRIMARY KEY (giveaway_id, user_id),
    FOREIGN KEY (giveaway_id) REFERENCES giveaways(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS scheduled_posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id INTEGER NOT NULL,
    owner_user_id INTEGER NOT NULL,
    text TEXT NOT NULL,
    button_text TEXT NOT NULL DEFAULT '',
    button_url TEXT NOT NULL DEFAULT '',
    publish_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    published_message_id TEXT NOT NULL DEFAULT '',
    error_text TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scheduled_posts_due ON scheduled_posts(status, publish_at);

CREATE TABLE IF NOT EXISTS payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    yookassa_payment_id TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    plan_code TEXT NOT NULL,
    amount_rub INTEGER NOT NULL,
    days INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    confirmation_url TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    paid_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_payments_user ON payments(user_id, created_at);

CREATE TABLE IF NOT EXISTS fsm_states (
    user_id INTEGER PRIMARY KEY,
    state TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}',
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS processed_events (
    event_key TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS bind_tokens (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_processed_events_created ON processed_events(created_at);
"""


class Database:
    """Thread-safe SQLite repository with WAL mode and atomic transactions."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self.init_schema()

    def init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            # Safe idempotent migration for existing databases
            cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(giveaways)").fetchall()}
            if "excluded_winners_json" not in cols:
                self._conn.execute("ALTER TABLE giveaways ADD COLUMN excluded_winners_json TEXT NOT NULL DEFAULT '[]'")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def health_check(self) -> bool:
        try:
            with self._lock:
                row = self._conn.execute("SELECT 1").fetchone()
                return row is not None and row[0] == 1
        except Exception:
            return False

    # ---------------- Event Deduplication ----------------

    def mark_event_if_new(self, event_key: str) -> bool:
        ts = now_ts()
        with self.transaction() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO processed_events(event_key, created_at) VALUES (?, ?)",
                (event_key, ts),
            )
            return cur.rowcount == 1

    def prune_old_events(self, max_age_sec: int = 86400) -> int:
        cutoff = now_ts() - max_age_sec
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM processed_events WHERE created_at < ?", (cutoff,))
            return cur.rowcount

    # ---------------- Users & Subscriptions ----------------

    def upsert_user(self, user_id: int, name: str = "", username: str = "") -> UserRecord:
        ts = now_ts()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO users (user_id, name, username, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    name = CASE WHEN excluded.name != '' THEN excluded.name ELSE users.name END,
                    username = CASE WHEN excluded.username != '' THEN excluded.username ELSE users.username END
                """,
                (user_id, name, username, ts),
            )
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return self._row_to_user(row)

    def get_user(self, user_id: int) -> Optional[UserRecord]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
        return self._row_to_user(row) if row else None

    def set_user_email(self, user_id: int, email: str) -> None:
        with self.transaction() as conn:
            conn.execute("UPDATE users SET email = ? WHERE user_id = ?", (email.strip(), user_id))

    def activate_trial(self, user_id: int, days: int) -> Tuple[bool, int]:
        ts = now_ts()
        with self.transaction() as conn:
            row = conn.execute("SELECT pro_until, trial_used FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if not row:
                new_until = ts + days * 86400
                conn.execute(
                    "INSERT INTO users (user_id, created_at, pro_until, trial_used) VALUES (?, ?, ?, 1)",
                    (user_id, ts, new_until),
                )
                return True, new_until
            if row["trial_used"]:
                return False, int(row["pro_until"])
            base = max(ts, int(row["pro_until"]))
            new_until = base + days * 86400
            conn.execute(
                """
                UPDATE users
                SET pro_until = ?, trial_used = 1, expiry_notified_3d = 0, expiry_notified_0d = 0
                WHERE user_id = ?
                """,
                (new_until, user_id),
            )
            return True, new_until

    def extend_pro(self, user_id: int, days: int) -> int:
        ts = now_ts()
        with self.transaction() as conn:
            row = conn.execute("SELECT pro_until FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if not row:
                new_until = ts + days * 86400
                conn.execute(
                    "INSERT INTO users (user_id, created_at, pro_until) VALUES (?, ?, ?)",
                    (user_id, ts, new_until),
                )
                return new_until
            base = max(ts, int(row["pro_until"]))
            new_until = base + days * 86400
            conn.execute(
                """
                UPDATE users
                SET pro_until = ?, expiry_notified_3d = 0, expiry_notified_0d = 0
                WHERE user_id = ?
                """,
                (new_until, user_id),
            )
            return new_until

    def revoke_pro(self, user_id: int) -> bool:
        """Immediately revokes active Pro subscription for a user."""
        with self.transaction() as conn:
            cur = conn.execute(
                "UPDATE users SET pro_until = 0, expiry_notified_3d = 0, expiry_notified_0d = 0 WHERE user_id = ?",
                (user_id,),
            )
            return cur.rowcount > 0

    def get_expiring_pro_users(self) -> Tuple[List[UserRecord], List[UserRecord]]:
        ts = now_ts()
        in_3d = ts + 3 * 86400
        with self._lock:
            rows_3d = self._conn.execute(
                """
                SELECT * FROM users
                WHERE pro_until > ? AND pro_until <= ? AND expiry_notified_3d < pro_until
                """,
                (ts, in_3d),
            ).fetchall()
            rows_0d = self._conn.execute(
                """
                SELECT * FROM users
                WHERE pro_until > 0 AND pro_until <= ? AND expiry_notified_0d < pro_until
                """,
                (ts,),
            ).fetchall()
        return [self._row_to_user(r) for r in rows_3d], [self._row_to_user(r) for r in rows_0d]

    def mark_expiry_notified(self, user_id: int, pro_until: int, kind: str) -> None:
        col = "expiry_notified_3d" if kind == "3d" else "expiry_notified_0d"
        with self.transaction() as conn:
            conn.execute(f"UPDATE users SET {col} = ? WHERE user_id = ?", (pro_until, user_id))

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> UserRecord:
        return UserRecord(
            user_id=int(row["user_id"]),
            name=str(row["name"]),
            username=str(row["username"]),
            email=str(row["email"]),
            pro_until=int(row["pro_until"]),
            trial_used=bool(row["trial_used"]),
            expiry_notified_3d=int(row["expiry_notified_3d"]),
            expiry_notified_0d=int(row["expiry_notified_0d"]),
            created_at=int(row["created_at"]),
        )

    # ---------------- Chats ----------------

    def register_chat(
        self,
        chat_id: int,
        title: str,
        chat_type: str,
        owner_user_id: int,
        preserve_existing_owner: bool = True,
    ) -> ChatSettings:
        ts = now_ts()
        clean_title = (title or "Без названия").strip()[:120]
        clean_type = "channel" if chat_type == "channel" else "chat"
        with self.transaction() as conn:
            existing = conn.execute("SELECT * FROM chats WHERE chat_id = ?", (chat_id,)).fetchone()
            if existing:
                old_owner = int(existing["owner_user_id"])
                if preserve_existing_owner and old_owner:
                    new_owner = old_owner
                else:
                    new_owner = owner_user_id if owner_user_id else old_owner
                conn.execute(
                    """
                    UPDATE chats
                    SET title = ?, chat_type = ?, owner_user_id = ?, active = 1, updated_at = ?
                    WHERE chat_id = ?
                    """,
                    (clean_title, clean_type, new_owner, ts, chat_id),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO chats (chat_id, title, chat_type, owner_user_id, active, updated_at)
                    VALUES (?, ?, ?, ?, 1, ?)
                    """,
                    (chat_id, clean_title, clean_type, owner_user_id, ts),
                )
            row = conn.execute("SELECT * FROM chats WHERE chat_id = ?", (chat_id,)).fetchone()
        return self._row_to_chat(row)

    def deactivate_chat(self, chat_id: int) -> None:
        with self.transaction() as conn:
            conn.execute("UPDATE chats SET active = 0, updated_at = ? WHERE chat_id = ?", (now_ts(), chat_id))
            conn.execute("DELETE FROM chat_managers WHERE chat_id = ?", (chat_id,))

    def update_chat_title(self, chat_id: int, title: str) -> None:
        clean_title = (title or "Без названия").strip()[:120]
        with self.transaction() as conn:
            conn.execute("UPDATE chats SET title = ?, updated_at = ? WHERE chat_id = ?", (clean_title, now_ts(), chat_id))

    def get_chat(self, chat_id: int) -> Optional[ChatSettings]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM chats WHERE chat_id = ?", (chat_id,)).fetchone()
        return self._row_to_chat(row) if row else None

    def sync_chat_managers(self, chat_id: int, admin_user_ids: List[int]) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM chat_managers WHERE chat_id = ?", (chat_id,))
            for uid in set(admin_user_ids):
                if uid:
                    conn.execute(
                        "INSERT OR IGNORE INTO chat_managers (chat_id, user_id) VALUES (?, ?)",
                        (chat_id, int(uid)),
                    )

    def add_chat_manager(self, chat_id: int, user_id: int) -> None:
        if not user_id:
            return
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO chat_managers (chat_id, user_id) VALUES (?, ?)",
                (chat_id, int(user_id)),
            )

    def get_chat_manager_ids(self, chat_id: int) -> List[int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT user_id FROM chat_managers WHERE chat_id = ?",
                (chat_id,),
            ).fetchall()
        return [int(r["user_id"]) for r in rows]

    def get_unowned_active_chats(self) -> List[ChatSettings]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM chats WHERE active = 1 AND owner_user_id = 0 ORDER BY updated_at DESC"
            ).fetchall()
        return [self._row_to_chat(r) for r in rows]

    def create_bind_token(self, user_id: int, ttl_sec: int = 600) -> str:
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        now = now_ts()
        expires = now + max(60, ttl_sec)
        with self.transaction() as conn:
            conn.execute("DELETE FROM bind_tokens WHERE expires_at <= ? OR user_id = ?", (now, int(user_id)))
            token = ""
            for _ in range(10):
                cand = "".join(secrets.choice(alphabet) for _ in range(6))
                exists = conn.execute("SELECT 1 FROM bind_tokens WHERE token = ?", (cand,)).fetchone()
                if not exists:
                    token = cand
                    break
            if not token:
                token = secrets.token_hex(4).upper()
            conn.execute(
                "INSERT INTO bind_tokens (token, user_id, expires_at) VALUES (?, ?, ?)",
                (token, int(user_id), expires),
            )
        return token

    def consume_bind_token(self, token: str) -> Optional[int]:
        clean = (token or "").strip().upper()
        if not clean:
            return None
        now = now_ts()
        with self.transaction() as conn:
            conn.execute("DELETE FROM bind_tokens WHERE expires_at <= ?", (now,))
            row = conn.execute(
                "SELECT user_id FROM bind_tokens WHERE token = ? AND expires_at > ?",
                (clean, now),
            ).fetchone()
            if not row:
                return None
            uid = int(row["user_id"])
            conn.execute("DELETE FROM bind_tokens WHERE token = ?", (clean,))
        return uid

    def get_user_chats(self, user_id: int, active_only: bool = True) -> List[ChatSettings]:
        with self._lock:
            active_clause = "AND c.active = 1" if active_only else ""
            rows = self._conn.execute(
                f"""
                SELECT DISTINCT c.*
                FROM chats c
                LEFT JOIN chat_managers cm ON cm.chat_id = c.chat_id AND cm.user_id = ?
                WHERE (
                    cm.user_id IS NOT NULL
                    OR (
                        c.owner_user_id = ?
                        AND NOT EXISTS (SELECT 1 FROM chat_managers cm2 WHERE cm2.chat_id = c.chat_id)
                    )
                ) {active_clause}
                ORDER BY c.updated_at DESC
                """,
                (user_id, user_id),
            ).fetchall()
        return [self._row_to_chat(r) for r in rows]

    def count_user_active_chats(self, owner_user_id: int) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM chats WHERE owner_user_id = ? AND active = 1",
                (owner_user_id,),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def update_chat_fields(self, chat_id: int, **kwargs: Any) -> Optional[ChatSettings]:
        allowed_cols = {
            "title",
            "chat_type",
            "owner_user_id",
            "active",
            "antispam_enabled",
            "block_links",
            "block_forwards",
            "block_bots_invites",
            "moderate_comments",
            "stopwords",
            "allowed_domains",
            "flood_enabled",
            "flood_max_msgs",
            "flood_window_sec",
            "warn_limit",
            "warn_ttl_sec",
            "welcome_enabled",
            "welcome_text",
            "welcome_ttl_sec",
            "captcha_enabled",
            "captcha_timeout_sec",
            "auto_comment_enabled",
            "auto_comment_text",
            "hide_branding",
        }
        sets: List[str] = []
        values: List[Any] = []
        for k, v in kwargs.items():
            if k not in allowed_cols:
                raise ValueError(f"Unsupported chat field: {k}")
            if k == "stopwords":
                sets.append("stopwords_json = ?")
                values.append(json.dumps(v, ensure_ascii=False))
            elif k == "allowed_domains":
                sets.append("allowed_domains_json = ?")
                values.append(json.dumps(v, ensure_ascii=False))
            elif isinstance(v, bool):
                sets.append(f"{k} = ?")
                values.append(1 if v else 0)
            else:
                sets.append(f"{k} = ?")
                values.append(v)
        if not sets:
            return self.get_chat(chat_id)
        sets.append("updated_at = ?")
        values.append(now_ts())
        values.append(chat_id)
        with self.transaction() as conn:
            conn.execute(f"UPDATE chats SET {', '.join(sets)} WHERE chat_id = ?", values)
            row = conn.execute("SELECT * FROM chats WHERE chat_id = ?", (chat_id,)).fetchone()
        return self._row_to_chat(row) if row else None

    def increment_chat_stat(self, chat_id: int, deleted_spam: int = 0, kicked: int = 0) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                UPDATE chats
                SET deleted_spam_count = deleted_spam_count + ?,
                    kicked_count = kicked_count + ?
                WHERE chat_id = ?
                """,
                (deleted_spam, kicked, chat_id),
            )

    @staticmethod
    def _row_to_chat(row: sqlite3.Row) -> ChatSettings:
        return ChatSettings(
            chat_id=int(row["chat_id"]),
            title=str(row["title"]),
            chat_type=str(row["chat_type"]),
            owner_user_id=int(row["owner_user_id"]),
            active=bool(row["active"]),
            antispam_enabled=bool(row["antispam_enabled"]),
            block_links=bool(row["block_links"]),
            block_forwards=bool(row["block_forwards"]),
            block_bots_invites=bool(row["block_bots_invites"]),
            moderate_comments=bool(row["moderate_comments"]),
            stopwords=json.loads(row["stopwords_json"] or "[]"),
            allowed_domains=json.loads(row["allowed_domains_json"] or '["max.ru"]'),
            flood_enabled=bool(row["flood_enabled"]),
            flood_max_msgs=int(row["flood_max_msgs"]),
            flood_window_sec=int(row["flood_window_sec"]),
            warn_limit=int(row["warn_limit"]),
            warn_ttl_sec=int(row["warn_ttl_sec"]),
            welcome_enabled=bool(row["welcome_enabled"]),
            welcome_text=str(row["welcome_text"]),
            welcome_ttl_sec=int(row["welcome_ttl_sec"]),
            captcha_enabled=bool(row["captcha_enabled"]),
            captcha_timeout_sec=int(row["captcha_timeout_sec"]),
            auto_comment_enabled=bool(row["auto_comment_enabled"]),
            auto_comment_text=str(row["auto_comment_text"]),
            hide_branding=bool(row["hide_branding"]),
            deleted_spam_count=int(row["deleted_spam_count"]),
            kicked_count=int(row["kicked_count"]),
        )

    # ---------------- Warnings ----------------

    def add_warning(self, chat_id: int, user_id: int, reason: str) -> int:
        ts = now_ts()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO warnings (chat_id, user_id, count, last_reason, updated_at)
                VALUES (?, ?, 1, ?, ?)
                ON CONFLICT(chat_id, user_id) DO UPDATE SET
                    count = warnings.count + 1,
                    last_reason = excluded.last_reason,
                    updated_at = excluded.updated_at
                """,
                (chat_id, user_id, reason[:200], ts),
            )
            row = conn.execute(
                "SELECT count FROM warnings WHERE chat_id = ? AND user_id = ?",
                (chat_id, user_id),
            ).fetchone()
        return int(row["count"])

    def reset_warnings(self, chat_id: int, user_id: int) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM warnings WHERE chat_id = ? AND user_id = ?", (chat_id, user_id))

    def clear_chat_warnings(self, chat_id: int) -> int:
        with self.transaction() as conn:
            cur = conn.execute("DELETE FROM warnings WHERE chat_id = ?", (chat_id,))
            return cur.rowcount

    # ---------------- Captchas & Temp Messages ----------------

    def create_captcha(
        self,
        chat_id: int,
        user_id: int,
        user_name: str,
        message_id: str,
        timeout_sec: int,
    ) -> None:
        ts = now_ts()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO pending_captchas (chat_id, user_id, user_name, message_id, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(chat_id, user_id) DO UPDATE SET
                    user_name = excluded.user_name,
                    message_id = excluded.message_id,
                    expires_at = excluded.expires_at,
                    created_at = excluded.created_at
                """,
                (chat_id, user_id, user_name[:120], message_id, ts + timeout_sec, ts),
            )

    def get_captcha(self, chat_id: int, user_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM pending_captchas WHERE chat_id = ? AND user_id = ?",
                (chat_id, user_id),
            ).fetchone()
        return dict(row) if row else None

    def delete_captcha(self, chat_id: int, user_id: int) -> Optional[Dict[str, Any]]:
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM pending_captchas WHERE chat_id = ? AND user_id = ?",
                (chat_id, user_id),
            ).fetchone()
            conn.execute("DELETE FROM pending_captchas WHERE chat_id = ? AND user_id = ?", (chat_id, user_id))
        return dict(row) if row else None

    def pop_expired_captchas(self, limit: int = 50) -> List[Dict[str, Any]]:
        ts = now_ts()
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM pending_captchas WHERE expires_at <= ? ORDER BY expires_at ASC LIMIT ?",
                (ts, limit),
            ).fetchall()
            result = [dict(r) for r in rows]
            for r in result:
                conn.execute(
                    "DELETE FROM pending_captchas WHERE chat_id = ? AND user_id = ?",
                    (r["chat_id"], r["user_id"]),
                )
        return result

    def schedule_temp_message_delete(self, chat_id: int, message_id: str, ttl_sec: int) -> None:
        if not message_id or ttl_sec <= 0:
            return
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO temp_messages (chat_id, message_id, delete_at) VALUES (?, ?, ?)",
                (chat_id, message_id, now_ts() + ttl_sec),
            )

    def pop_due_temp_messages(self, limit: int = 100) -> List[Dict[str, Any]]:
        ts = now_ts()
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM temp_messages WHERE delete_at <= ? ORDER BY delete_at ASC LIMIT ?",
                (ts, limit),
            ).fetchall()
            result = [dict(r) for r in rows]
            if result:
                ids = [r["id"] for r in result]
                placeholders = ",".join("?" for _ in ids)
                conn.execute(f"DELETE FROM temp_messages WHERE id IN ({placeholders})", ids)
        return result

    # ---------------- Giveaways ----------------

    def create_giveaway(
        self,
        chat_id: int,
        owner_user_id: int,
        title: str,
        description: str,
        winners_count: int,
        require_subscription: bool,
        ends_at: int,
        message_id: str = "",
    ) -> GiveawayRecord:
        ts = now_ts()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO giveaways
                (chat_id, owner_user_id, title, description, winners_count, require_subscription, ends_at, message_id, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
                """,
                (
                    chat_id,
                    owner_user_id,
                    title.strip()[:200],
                    description.strip()[:1500],
                    max(1, min(winners_count, 50)),
                    1 if require_subscription else 0,
                    ends_at,
                    message_id,
                    ts,
                ),
            )
            gid = int(cur.lastrowid)
            row = conn.execute("SELECT * FROM giveaways WHERE id = ?", (gid,)).fetchone()
        return self._row_to_giveaway(row, 0)

    def set_giveaway_message_id(self, giveaway_id: int, message_id: str) -> None:
        with self.transaction() as conn:
            conn.execute("UPDATE giveaways SET message_id = ? WHERE id = ?", (message_id, giveaway_id))

    def get_giveaway(self, giveaway_id: int) -> Optional[GiveawayRecord]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM giveaways WHERE id = ?", (giveaway_id,)).fetchone()
            if not row:
                return None
            cnt_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM giveaway_participants WHERE giveaway_id = ?",
                (giveaway_id,),
            ).fetchone()
        return self._row_to_giveaway(row, int(cnt_row["cnt"]))

    def list_user_giveaways(self, owner_user_id: int, status: Optional[str] = None, limit: int = 20) -> List[GiveawayRecord]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    """
                    SELECT g.*, (SELECT COUNT(*) FROM giveaway_participants gp WHERE gp.giveaway_id = g.id) AS p_cnt
                    FROM giveaways g
                    WHERE g.owner_user_id = ? AND g.status = ?
                    ORDER BY g.created_at DESC LIMIT ?
                    """,
                    (owner_user_id, status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT g.*, (SELECT COUNT(*) FROM giveaway_participants gp WHERE gp.giveaway_id = g.id) AS p_cnt
                    FROM giveaways g
                    WHERE g.owner_user_id = ?
                    ORDER BY g.created_at DESC LIMIT ?
                    """,
                    (owner_user_id, limit),
                ).fetchall()
        return [self._row_to_giveaway(r, int(r["p_cnt"])) for r in rows]

    def list_accessible_giveaways(
        self,
        user_id: int,
        chat_ids: Optional[List[int]] = None,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> List[GiveawayRecord]:
        cids = [int(c) for c in (chat_ids or [])]
        with self._lock:
            params: List[Any] = [user_id]
            if cids:
                ph = ",".join("?" for _ in cids)
                scope = f"(g.owner_user_id = ? OR g.chat_id IN ({ph}))"
                params.extend(cids)
            else:
                scope = "g.owner_user_id = ?"
            status_clause = ""
            if status:
                status_clause = "AND g.status = ?"
                params.append(status)
            params.append(limit)
            rows = self._conn.execute(
                f"""
                SELECT g.*, (SELECT COUNT(*) FROM giveaway_participants gp WHERE gp.giveaway_id = g.id) AS p_cnt
                FROM giveaways g
                WHERE {scope} {status_clause}
                ORDER BY g.created_at DESC LIMIT ?
                """,
                params,
            ).fetchall()
        return [self._row_to_giveaway(r, int(r["p_cnt"])) for r in rows]

    def count_active_giveaways(self, owner_user_id: int) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM giveaways WHERE owner_user_id = ? AND status = 'active'",
                (owner_user_id,),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def count_chat_active_giveaways(self, chat_id: int) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM giveaways WHERE chat_id = ? AND status = 'active'",
                (chat_id,),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def add_giveaway_participant(
        self,
        giveaway_id: int,
        user_id: int,
        user_name: str,
        username: str,
        max_participants: int,
    ) -> Tuple[str, int]:
        ts = now_ts()
        with self.transaction() as conn:
            g = conn.execute("SELECT status FROM giveaways WHERE id = ?", (giveaway_id,)).fetchone()
            if not g or g["status"] != "active":
                return "not_active", 0
            exists = conn.execute(
                "SELECT 1 FROM giveaway_participants WHERE giveaway_id = ? AND user_id = ?",
                (giveaway_id, user_id),
            ).fetchone()
            cnt = int(
                conn.execute(
                    "SELECT COUNT(*) AS cnt FROM giveaway_participants WHERE giveaway_id = ?",
                    (giveaway_id,),
                ).fetchone()["cnt"]
            )
            if exists:
                return "already_joined", cnt
            if cnt >= max_participants:
                return "limit_reached", cnt
            conn.execute(
                """
                INSERT INTO giveaway_participants (giveaway_id, user_id, user_name, username, joined_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (giveaway_id, user_id, user_name[:120], username[:64], ts),
            )
            return "joined", cnt + 1

    def get_giveaway_participants(self, giveaway_id: int) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM giveaway_participants WHERE giveaway_id = ? ORDER BY joined_at ASC",
                (giveaway_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_due_giveaways(self) -> List[GiveawayRecord]:
        ts = now_ts()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT g.*, (SELECT COUNT(*) FROM giveaway_participants gp WHERE gp.giveaway_id = g.id) AS p_cnt
                FROM giveaways g
                WHERE g.status = 'active' AND g.ends_at <= ?
                ORDER BY g.ends_at ASC
                """,
                (ts,),
            ).fetchall()
        return [self._row_to_giveaway(r, int(r["p_cnt"])) for r in rows]

    def finish_giveaway(self, giveaway_id: int, winners: List[Dict[str, Any]], status: str = "finished") -> bool:
        excluded_ids = [int(w["user_id"]) for w in winners if w.get("user_id")]
        with self.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE giveaways
                SET status = ?, winners_json = ?, excluded_winners_json = ?
                WHERE id = ? AND status = 'active'
                """,
                (
                    status,
                    json.dumps(winners, ensure_ascii=False),
                    json.dumps(excluded_ids),
                    giveaway_id,
                ),
            )
            return cur.rowcount == 1

    def update_giveaway_winners(
        self,
        giveaway_id: int,
        winners: List[Dict[str, Any]],
        all_excluded_ids: Optional[List[int]] = None,
    ) -> None:
        with self.transaction() as conn:
            if all_excluded_ids is not None:
                conn.execute(
                    "UPDATE giveaways SET winners_json = ?, excluded_winners_json = ? WHERE id = ?",
                    (
                        json.dumps(winners, ensure_ascii=False),
                        json.dumps(sorted(set(int(x) for x in all_excluded_ids))),
                        giveaway_id,
                    ),
                )
            else:
                conn.execute(
                    "UPDATE giveaways SET winners_json = ? WHERE id = ?",
                    (json.dumps(winners, ensure_ascii=False), giveaway_id),
                )

    @staticmethod
    def _row_to_giveaway(row: sqlite3.Row, p_cnt: int) -> GiveawayRecord:
        excl = row["excluded_winners_json"] if "excluded_winners_json" in row.keys() else "[]"
        return GiveawayRecord(
            id=int(row["id"]),
            chat_id=int(row["chat_id"]),
            owner_user_id=int(row["owner_user_id"]),
            title=str(row["title"]),
            description=str(row["description"]),
            winners_count=int(row["winners_count"]),
            require_subscription=bool(row["require_subscription"]),
            ends_at=int(row["ends_at"]),
            message_id=str(row["message_id"]),
            status=str(row["status"]),
            winners_json=str(row["winners_json"]),
            created_at=int(row["created_at"]),
            participants_count=p_cnt,
            excluded_winners_json=str(excl or "[]"),
        )

    # ---------------- Scheduled Posts ----------------

    def create_scheduled_post(
        self,
        chat_id: int,
        owner_user_id: int,
        text: str,
        publish_at: int,
        button_text: str = "",
        button_url: str = "",
    ) -> ScheduledPostRecord:
        ts = now_ts()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO scheduled_posts (chat_id, owner_user_id, text, button_text, button_url, publish_at, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (chat_id, owner_user_id, text[:3900], button_text[:64], button_url[:500], publish_at, ts),
            )
            pid = int(cur.lastrowid)
            row = conn.execute("SELECT * FROM scheduled_posts WHERE id = ?", (pid,)).fetchone()
        return self._row_to_scheduled_post(row)

    def count_pending_scheduled_posts(self, owner_user_id: int) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM scheduled_posts WHERE owner_user_id = ? AND status = 'pending'",
                (owner_user_id,),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def list_scheduled_posts(self, owner_user_id: int, status: str = "pending", limit: int = 100) -> List[ScheduledPostRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM scheduled_posts WHERE owner_user_id = ? AND status = ? ORDER BY publish_at ASC LIMIT ?",
                (owner_user_id, status, limit),
            ).fetchall()
        return [self._row_to_scheduled_post(r) for r in rows]

    def get_scheduled_post(self, post_id: int) -> Optional[ScheduledPostRecord]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM scheduled_posts WHERE id = ?", (post_id,)).fetchone()
        return self._row_to_scheduled_post(row) if row else None

    def list_accessible_scheduled_posts(
        self,
        user_id: int,
        chat_ids: Optional[List[int]] = None,
        status: str = "pending",
        limit: int = 100,
    ) -> List[ScheduledPostRecord]:
        cids = [int(c) for c in (chat_ids or [])]
        with self._lock:
            params: List[Any] = [user_id]
            if cids:
                ph = ",".join("?" for _ in cids)
                scope = f"(owner_user_id = ? OR chat_id IN ({ph}))"
                params.extend(cids)
            else:
                scope = "owner_user_id = ?"
            params.extend([status, limit])
            rows = self._conn.execute(
                f"SELECT * FROM scheduled_posts WHERE {scope} AND status = ? ORDER BY publish_at ASC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_scheduled_post(r) for r in rows]

    def cancel_scheduled_post(self, post_id: int, owner_user_id: int) -> bool:
        with self.transaction() as conn:
            cur = conn.execute(
                "UPDATE scheduled_posts SET status = 'cancelled' WHERE id = ? AND owner_user_id = ? AND status = 'pending'",
                (post_id, owner_user_id),
            )
            return cur.rowcount == 1

    def cancel_scheduled_post_by_id(self, post_id: int) -> bool:
        with self.transaction() as conn:
            cur = conn.execute(
                "UPDATE scheduled_posts SET status = 'cancelled' WHERE id = ? AND status = 'pending'",
                (post_id,),
            )
            return cur.rowcount == 1

    def pop_due_scheduled_posts(self, limit: int = 20) -> List[ScheduledPostRecord]:
        ts = now_ts()
        with self.transaction() as conn:
            rows = conn.execute(
                "SELECT * FROM scheduled_posts WHERE status = 'pending' AND publish_at <= ? ORDER BY publish_at ASC LIMIT ?",
                (ts, limit),
            ).fetchall()
            posts = [self._row_to_scheduled_post(r) for r in rows]
            if posts:
                ids = [p.id for p in posts]
                placeholders = ",".join("?" for _ in ids)
                conn.execute(f"UPDATE scheduled_posts SET status = 'publishing' WHERE id IN ({placeholders})", ids)
        return posts

    def recover_stuck_publishing_posts(self) -> int:
        """On container restart, recover posts stuck in 'publishing' state back to 'pending'."""
        with self.transaction() as conn:
            cur = conn.execute("UPDATE scheduled_posts SET status = 'pending' WHERE status = 'publishing'")
            return cur.rowcount

    def mark_scheduled_post_result(self, post_id: int, published_message_id: str = "", error_text: str = "") -> None:
        status = "published" if not error_text else "failed"
        with self.transaction() as conn:
            conn.execute(
                "UPDATE scheduled_posts SET status = ?, published_message_id = ?, error_text = ? WHERE id = ?",
                (status, published_message_id, error_text[:300], post_id),
            )

    @staticmethod
    def _row_to_scheduled_post(row: sqlite3.Row) -> ScheduledPostRecord:
        return ScheduledPostRecord(
            id=int(row["id"]),
            chat_id=int(row["chat_id"]),
            owner_user_id=int(row["owner_user_id"]),
            text=str(row["text"]),
            button_text=str(row["button_text"]),
            button_url=str(row["button_url"]),
            publish_at=int(row["publish_at"]),
            status=str(row["status"]),
            published_message_id=str(row["published_message_id"]),
            error_text=str(row["error_text"]),
            created_at=int(row["created_at"]),
        )

    # ---------------- Payments ----------------

    def create_payment(
        self,
        yookassa_payment_id: str,
        user_id: int,
        plan_code: str,
        amount_rub: int,
        days: int,
        confirmation_url: str,
    ) -> PaymentRecord:
        ts = now_ts()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO payments (yookassa_payment_id, user_id, plan_code, amount_rub, days, status, confirmation_url, created_at)
                VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (yookassa_payment_id, user_id, plan_code, amount_rub, days, confirmation_url, ts),
            )
            row = conn.execute(
                "SELECT * FROM payments WHERE yookassa_payment_id = ?",
                (yookassa_payment_id,),
            ).fetchone()
        return self._row_to_payment(row)

    def get_payment_by_yk_id(self, yookassa_payment_id: str) -> Optional[PaymentRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM payments WHERE yookassa_payment_id = ?",
                (yookassa_payment_id,),
            ).fetchone()
        return self._row_to_payment(row) if row else None

    def get_recent_pending_payment(self, user_id: int, plan_code: str, max_age_sec: int = 600) -> Optional[PaymentRecord]:
        cutoff = now_ts() - max_age_sec
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM payments
                WHERE user_id = ? AND plan_code = ? AND status = 'pending' AND created_at >= ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (user_id, plan_code, cutoff),
            ).fetchone()
        return self._row_to_payment(row) if row else None

    def get_latest_pending_payment(self, user_id: int) -> Optional[PaymentRecord]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM payments
                WHERE user_id = ? AND status = 'pending'
                ORDER BY created_at DESC LIMIT 1
                """,
                (user_id,),
            ).fetchone()
        return self._row_to_payment(row) if row else None

    def complete_payment_atomically(self, yookassa_payment_id: str) -> Tuple[bool, Optional[PaymentRecord], int]:
        ts = now_ts()
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM payments WHERE yookassa_payment_id = ?",
                (yookassa_payment_id,),
            ).fetchone()
            if not row:
                return False, None, 0
            if row["status"] == "succeeded":
                u = conn.execute("SELECT pro_until FROM users WHERE user_id = ?", (row["user_id"],)).fetchone()
                return False, self._row_to_payment(row), int(u["pro_until"]) if u else 0

            conn.execute(
                "UPDATE payments SET status = 'succeeded', paid_at = ? WHERE yookassa_payment_id = ?",
                (ts, yookassa_payment_id),
            )
            user_id = int(row["user_id"])
            days = int(row["days"])
            u = conn.execute("SELECT pro_until FROM users WHERE user_id = ?", (user_id,)).fetchone()
            if not u:
                new_until = ts + days * 86400
                conn.execute(
                    "INSERT INTO users (user_id, created_at, pro_until) VALUES (?, ?, ?)",
                    (user_id, ts, new_until),
                )
            else:
                base = max(ts, int(u["pro_until"]))
                new_until = base + days * 86400
                conn.execute(
                    """
                    UPDATE users
                    SET pro_until = ?, expiry_notified_3d = 0, expiry_notified_0d = 0
                    WHERE user_id = ?
                    """,
                    (new_until, user_id),
                )
            updated_row = conn.execute(
                "SELECT * FROM payments WHERE yookassa_payment_id = ?",
                (yookassa_payment_id,),
            ).fetchone()
        return True, self._row_to_payment(updated_row), new_until

    def mark_payment_canceled(self, yookassa_payment_id: str) -> None:
        with self.transaction() as conn:
            conn.execute(
                "UPDATE payments SET status = 'canceled' WHERE yookassa_payment_id = ? AND status = 'pending'",
                (yookassa_payment_id,),
            )

    @staticmethod
    def _row_to_payment(row: sqlite3.Row) -> PaymentRecord:
        return PaymentRecord(
            id=int(row["id"]),
            yookassa_payment_id=str(row["yookassa_payment_id"]),
            user_id=int(row["user_id"]),
            plan_code=str(row["plan_code"]),
            amount_rub=int(row["amount_rub"]),
            days=int(row["days"]),
            status=str(row["status"]),
            confirmation_url=str(row["confirmation_url"]),
            created_at=int(row["created_at"]),
            paid_at=int(row["paid_at"]),
        )

    # ---------------- FSM States ----------------

    def set_fsm(self, user_id: int, state: str, data: Optional[Dict[str, Any]] = None) -> None:
        ts = now_ts()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO fsm_states (user_id, state, data_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    state = excluded.state,
                    data_json = excluded.data_json,
                    updated_at = excluded.updated_at
                """,
                (user_id, state, json.dumps(data or {}, ensure_ascii=False), ts),
            )

    def get_fsm(self, user_id: int, max_age_sec: int = 3600) -> Optional[Tuple[str, Dict[str, Any]]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM fsm_states WHERE user_id = ?", (user_id,)).fetchone()
        if not row:
            return None
        if now_ts() - int(row["updated_at"]) > max_age_sec:
            self.clear_fsm(user_id)
            return None
        return str(row["state"]), json.loads(row["data_json"] or "{}")

    def pop_fsm(
        self,
        user_id: int,
        expected_state: Optional[str] = None,
        max_age_sec: int = 3600,
    ) -> Optional[Tuple[str, Dict[str, Any]]]:
        """Atomically reads and deletes FSM state (prevents double-click race conditions)."""
        with self.transaction() as conn:
            row = conn.execute("SELECT * FROM fsm_states WHERE user_id = ?", (user_id,)).fetchone()
            if not row:
                return None
            if now_ts() - int(row["updated_at"]) > max_age_sec:
                conn.execute("DELETE FROM fsm_states WHERE user_id = ?", (user_id,))
                return None
            st = str(row["state"])
            if expected_state is not None and st != expected_state:
                return None
            conn.execute("DELETE FROM fsm_states WHERE user_id = ?", (user_id,))
            return st, json.loads(row["data_json"] or "{}")

    def clear_fsm(self, user_id: int) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM fsm_states WHERE user_id = ?", (user_id,))

    # ---------------- Owner Global Stats ----------------

    def get_global_stats(self) -> Dict[str, Any]:
        ts = now_ts()
        with self._lock:
            users_total = int(self._conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
            users_pro = int(self._conn.execute("SELECT COUNT(*) FROM users WHERE pro_until > ?", (ts,)).fetchone()[0])
            chats_active = int(self._conn.execute("SELECT COUNT(*) FROM chats WHERE active = 1").fetchone()[0])
            channels_active = int(
                self._conn.execute("SELECT COUNT(*) FROM chats WHERE active = 1 AND chat_type = 'channel'").fetchone()[0]
            )
            giveaways_active = int(
                self._conn.execute("SELECT COUNT(*) FROM giveaways WHERE status = 'active'").fetchone()[0]
            )
            spam_deleted = int(
                self._conn.execute("SELECT COALESCE(SUM(deleted_spam_count), 0) FROM chats").fetchone()[0]
            )
            revenue_rub = int(
                self._conn.execute("SELECT COALESCE(SUM(amount_rub), 0) FROM payments WHERE status = 'succeeded'").fetchone()[0]
            )
            paid_count = int(
                self._conn.execute("SELECT COUNT(*) FROM payments WHERE status = 'succeeded'").fetchone()[0]
            )
        return {
            "users_total": users_total,
            "users_pro": users_pro,
            "chats_active": chats_active,
            "channels_active": channels_active,
            "giveaways_active": giveaways_active,
            "spam_deleted": spam_deleted,
            "revenue_rub": revenue_rub,
            "paid_count": paid_count,
        }
