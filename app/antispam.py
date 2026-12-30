from __future__ import annotations

import re
import time
import unicodedata
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from app.db import ChatSettings

MAX_INSPECT_LEN = 4000

_HOMOGLYPH_TO_CYRILLIC = str.maketrans(
    {
        "a": "а",
        "e": "е",
        "o": "о",
        "p": "р",
        "c": "с",
        "x": "х",
        "y": "у",
        "u": "и",
        "k": "к",
        "m": "м",
        "h": "н",
        "t": "т",
        "b": "в",
        "0": "о",
        "3": "з",
        "6": "б",
        "@": "а",
        "ё": "е",
    }
)

# Reverse homoglyph map (Cyrillic lookalikes -> Latin) for catching spoofed invites like "t.mе/scam"
_HOMOGLYPH_TO_LATIN = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "ё": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "к": "k",
        "м": "m",
        "н": "h",
        "т": "t",
        "в": "b",
    }
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]+")

# Linear-time explicit scheme / deep-link matcher (no nested quantifiers)
_SCHEME_URL_RE = re.compile(
    r'(?i)(?:https?://|www\.|tg://|viber://|whatsapp://)[^\s<>"\'\)\]]+'
)

# Linear-time obfuscated invite matcher (run on Latin-normalized copy too!)
_OBFUSCATED_INVITE_RE = re.compile(
    r"(?i)\b(?:"
    r"(?:t|telegram|wa)\s{0,3}\.\s{0,3}me|"
    r"vk\s{0,3}\.\s{0,3}cc|"
    r"bit\s{0,3}\.\s{0,3}ly|"
    r"clck\s{0,3}\.\s{0,3}ru|"
    r"max\s{0,3}\.\s{0,3}ru\s{0,2}/\s{0,2}join"
    r")\s{0,3}/\s{0,3}[a-z0-9_+-]{2,}"
)

_DEEPLINK_SCHEME_RE = re.compile(r"(?i)\b(?:tg|viber|whatsapp)://[^\s<>\"']+")
_BRACKET_DOT_RE = re.compile(r"(?i)\[\s*(?:\.|dot|точка)\s*\]|\(\s*(?:\.|dot|точка)\s*\)|\{\s*(?:\.|dot)\s*\}")
_TOKEN_SPLIT_RE = re.compile(r'[\s()\[\]{}<>«»,"\'`;!?]+')
_PURE_EMAIL_RE = re.compile(r"^[a-zа-яё0-9._%+-]+@[a-zа-яё0-9.-]+\.[a-zа-яё]{2,}$", re.IGNORECASE)
_IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d{1,5})?(?:/.*)?$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-zа-яё0-9](?:[a-zа-яё0-9-]{0,61}[a-zа-яё0-9])?$")

_KNOWN_TLDS = frozenset(
    {
        "ru", "su", "рф", "com", "net", "org", "me", "io", "cc", "gg", "tv", "ws",
        "xyz", "top", "site", "online", "shop", "store", "club", "info", "biz",
        "pro", "vip", "bet", "casino", "win", "click", "link", "ly", "gl", "to",
        "in", "co", "ai", "app", "dev", "by", "kz", "ua", "uz", "kg", "am", "ge",
        # Common spam / disposable TLDs
        "cfd", "icu", "pw", "space", "tk", "ml", "ga", "cf", "gq", "fun", "buzz",
        "live", "world", "today", "work", "money", "cash", "loan", "loans", "trade",
        "bid", "stream", "download", "party", "review", "racing", "science", "gdn",
        "mom", "lol", "monster", "rest", "bar", "surf", "sbs", "quest", "lat", "cam",
        "pics", "bond", "cyou", "ink", "wiki", "blog", "press", "host", "tech",
        "digital", "agency", "studio", "center", "zone", "life", "one",
    }
)


@dataclass(frozen=True)
class SpamCheckResult:
    is_spam: bool
    reason: str = ""
    rule: str = ""  # "link" | "invite" | "forward" | "stopword" | "flood"


def strip_invisible(text: str) -> str:
    if not text:
        return ""
    clipped = text[:MAX_INSPECT_LEN]
    cleaned = _ZERO_WIDTH_RE.sub("", clipped)
    return unicodedata.normalize("NFKC", cleaned)


def normalize_for_stopwords(text: str) -> str:
    cleaned = strip_invisible(text).lower()
    cleaned = re.sub(r"[^\w\s@]", " ", cleaned)
    cleaned = cleaned.replace("_", " ")
    cyr_norm = cleaned.translate(_HOMOGLYPH_TO_CYRILLIC)
    return re.sub(r"\s+", " ", cyr_norm).strip()


def normalize_plain(text: str) -> str:
    cleaned = strip_invisible(text).lower()
    cleaned = re.sub(r"[^\w\s]", " ", cleaned)
    cleaned = cleaned.replace("_", " ")
    return re.sub(r"\s+", " ", cleaned).strip()


def _is_valid_ipv4(token: str) -> Optional[str]:
    m = _IPV4_RE.match(token)
    if not m:
        return None
    octets = [int(m.group(i)) for i in range(1, 5)]
    if all(0 <= o <= 255 for o in octets):
        return ".".join(str(o) for o in octets)
    return None


def _extract_host_from_bare_token(raw_token: str) -> Optional[str]:
    """
    Linear-time O(L) extractor for bare domains, bracket-obfuscated domains (scam[.]ru),
    bare IPv4 addresses (185.12.34.56/bonus), and spoofed email-URLs (fake@evil.ru/bonus).
    Allows clean e-mail addresses (user@company.ru).
    """
    token = raw_token.strip(".,;:!?\"'()[]{}<>«»")
    if not token or len(token) > 300:
        return None

    if "@" in token:
        # Pure e-mail without path/query/fragment -> allow
        if _PURE_EMAIL_RE.match(token):
            return None
        # Spoofed userinfo or email+path like "fake@evil.ru/bonus" -> inspect right side of '@'
        token = token.rsplit("@", 1)[-1]
        if not token:
            return None

    if "." not in token:
        return None

    ip = _is_valid_ipv4(token)
    if ip:
        return ip

    host = token.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].split(":", 1)[0].lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or "." not in host or len(host) > 253:
        return None

    labels = host.split(".")
    if len(labels) < 2 or len(labels) > 10:
        return None
    if labels[-1] not in _KNOWN_TLDS:
        return None
    for lbl in labels:
        if not _DOMAIN_LABEL_RE.match(lbl):
            return None
    return host


def extract_domains(text: str) -> List[str]:
    cleaned = strip_invisible(text)
    if not cleaned:
        return []
    domains: List[str] = []
    seen = set()

    # 1. Explicit URLs with schemes (http://, https://, www., tg://)
    for match in _SCHEME_URL_RE.finditer(cleaned):
        raw = match.group(0).strip(".,;:!?)(")
        if not raw:
            continue
        low = raw.lower()
        if low.startswith(("tg://", "viber://", "whatsapp://")):
            scheme = low.split("://", 1)[0]
            if scheme not in seen:
                seen.add(scheme)
                domains.append(scheme)
            continue
        candidate = raw if re.match(r"(?i)^https?://", raw) else f"http://{raw}"
        try:
            parsed = urlparse(candidate)
            host = (parsed.hostname or "").lower().strip(".")
            if host.startswith("www."):
                host = host[4:]
            if host and host not in seen:
                seen.add(host)
                domains.append(host)
        except Exception:
            continue

    # 2. De-obfuscate bracketed dots BEFORE splitting on parens/brackets so "смотри(evil[.]ru)" works!
    deobf_text = _BRACKET_DOT_RE.sub(".", cleaned)
    for raw_tok in _TOKEN_SPLIT_RE.split(deobf_text):
        if not raw_tok:
            continue
        host = _extract_host_from_bare_token(raw_tok)
        if host and host not in seen:
            seen.add(host)
            domains.append(host)

    return domains


def _is_domain_allowed(domain: str, allowed_domains: Iterable[str]) -> bool:
    d = domain.lower().strip(".")
    for allowed in allowed_domains:
        a = allowed.lower().strip().lstrip(".")
        if a.startswith("http://") or a.startswith("https://"):
            a = (urlparse(a).hostname or "").lower()
        if a.startswith("www."):
            a = a[4:]
        if not a:
            continue
        if d == a or d.endswith(f".{a}"):
            return True
    return False


def _extract_spaced_char_runs(norm_text: str) -> List[str]:
    runs: List[str] = []
    buf: List[str] = []
    for tok in norm_text.split():
        if len(tok) == 1:
            buf.append(tok)
        else:
            if len(buf) >= 4:
                runs.append("".join(buf))
            buf.clear()
    if len(buf) >= 4:
        runs.append("".join(buf))
    return runs


class FloodTracker:
    def __init__(self) -> None:
        self._buckets: Dict[Tuple[int, int], Deque[float]] = defaultdict(deque)
        self._last_gc: float = time.monotonic()

    def record_and_check(
        self,
        chat_id: int,
        user_id: int,
        max_msgs: int,
        window_sec: int,
        now: Optional[float] = None,
    ) -> bool:
        ts = now if now is not None else time.monotonic()
        key = (chat_id, user_id)
        q = self._buckets[key]
        cutoff = ts - max(1, window_sec)
        while q and q[0] <= cutoff:
            q.popleft()
        q.append(ts)

        if ts - self._last_gc > 300:
            self._gc(ts)

        return len(q) > max(1, max_msgs)

    def reset_user(self, chat_id: int, user_id: int) -> None:
        self._buckets.pop((chat_id, user_id), None)

    def _gc(self, ts: float) -> None:
        self._last_gc = ts
        stale = [k for k, q in self._buckets.items() if not q or (ts - q[-1] > 120)]
        for k in stale:
            del self._buckets[k]


class AntiSpamEngine:
    def __init__(self) -> None:
        self.flood = FloodTracker()

    def check_message(
        self,
        settings: ChatSettings,
        user_id: int,
        text: str,
        is_forward: bool = False,
        is_edit: bool = False,
        allow_whitelist: bool = True,
        now: Optional[float] = None,
    ) -> SpamCheckResult:
        if not settings.antispam_enabled:
            return SpamCheckResult(False)

        if settings.block_forwards and is_forward:
            return SpamCheckResult(True, reason="пересылка сообщений запрещена", rule="forward")

        cleaned_text = strip_invisible(text or "")

        if settings.block_bots_invites and cleaned_text:
            latin_shadow = cleaned_text.lower().translate(_HOMOGLYPH_TO_LATIN)
            if (
                _DEEPLINK_SCHEME_RE.search(cleaned_text)
                or _OBFUSCATED_INVITE_RE.search(cleaned_text)
                or _OBFUSCATED_INVITE_RE.search(latin_shadow)
            ):
                return SpamCheckResult(True, reason="инвайт-ссылка запрещена", rule="invite")

        if settings.block_links and cleaned_text:
            domains = extract_domains(cleaned_text)
            effective_whitelist = settings.allowed_domains if allow_whitelist else ["max.ru"]
            for dom in domains:
                if not _is_domain_allowed(dom, effective_whitelist):
                    return SpamCheckResult(True, reason=f"ссылки запрещены ({dom})", rule="link")

        if settings.stopwords and cleaned_text:
            norm_cyr = normalize_for_stopwords(cleaned_text)
            norm_plain = normalize_plain(cleaned_text)
            padded_cyr = f" {norm_cyr}"
            padded_plain = f" {norm_plain}"
            spaced_runs = _extract_spaced_char_runs(norm_cyr)

            for raw_word in settings.stopwords:
                w = raw_word.strip()
                if not w:
                    continue
                w_cyr = normalize_for_stopwords(w)
                w_plain = normalize_plain(w)
                if (w_cyr and f" {w_cyr}" in padded_cyr) or (w_plain and f" {w_plain}" in padded_plain):
                    return SpamCheckResult(True, reason="запрещённое слово", rule="stopword")
                w_compact = w_cyr.replace(" ", "")
                if len(w_compact) >= 5 and spaced_runs:
                    if any(w_compact in run for run in spaced_runs):
                        return SpamCheckResult(True, reason="запрещённое слово", rule="stopword")

        if settings.flood_enabled and not is_edit:
            if self.flood.record_and_check(
                settings.chat_id,
                user_id,
                max_msgs=settings.flood_max_msgs,
                window_sec=settings.flood_window_sec,
                now=now,
            ):
                return SpamCheckResult(True, reason="флуд (слишком частые сообщения)", rule="flood")

        return SpamCheckResult(False)
