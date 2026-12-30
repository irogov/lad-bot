from __future__ import annotations

import html
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.config import FREE_LIMITS, PRO_LIMITS, TARIFF_PLANS, Settings
from app.db import ChatSettings, GiveawayRecord, PaymentRecord, ScheduledPostRecord, UserRecord
from app.max_client import cb_button, link_button

DEFAULT_SPAM_PACK = [
    "казино",
    "ставки на спорт",
    "заработок без вложений",
    "криптосигналы",
    "удаленная работа от 5000",
    "быстрый доход",
    "займ без отказа",
    "переходи в лс",
    "подработка в день",
    "раскрутка счета",
]


def esc(text: Any) -> str:
    return html.escape(str(text or ""), quote=False)


def fmt_dt(ts: int, tz_offset_hours: int = 3) -> str:
    if not ts:
        return "—"
    tz = timezone(timedelta(hours=tz_offset_hours))
    dt = datetime.fromtimestamp(ts, tz=tz)
    tz_label = "МСК" if tz_offset_hours == 3 else f"UTC+{tz_offset_hours}"
    return dt.strftime(f"%d.%m.%Y %H:%M ({tz_label})")


def badge_bool(val: bool) -> str:
    return "🟢 Вкл" if val else "🔴 Выкл"


def chat_icon(chat_type: str) -> str:
    return "📢" if chat_type == "channel" else "👥"


def chat_kind_label(chat_type: str) -> str:
    return "Канал" if chat_type == "channel" else "Группа"


def render_home(
    user: UserRecord,
    chats: List[ChatSettings],
    active_giveaways: int,
    pending_posts: int,
    settings: Settings,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    plan_line = (
        f"⭐ <b>Тариф Pro</b> (до {fmt_dt(user.pro_until, settings.timezone_offset_hours)})"
        if user.is_pro
        else "🔹 <b>Тариф Бесплатный</b>"
    )
    max_chats = user.limits["max_chats"]
    total_spam = sum(c.deleted_spam_count for c in chats)

    lines = [
        f"🛡 <b>{esc(settings.bot_brand_name)} — комбайн админа MAX</b>",
        "",
        plan_line,
        f"• Подключено площадок: <b>{len(chats)} / {max_chats}</b>",
        f"• Активных розыгрышей: <b>{active_giveaways}</b>",
        f"• Отложенных постов: <b>{pending_posts}</b>",
        f"• Удалено спама: <b>{total_spam}</b>",
        "",
        "Выберите раздел ниже:",
    ]

    buttons = [
        [
            cb_button(f"💬 Чаты и каналы ({len(chats)})", "chats:list"),
        ],
        [
            cb_button(f"🎁 Розыгрыши ({active_giveaways})", "gw:list"),
            cb_button(f"🗓 Посты ({pending_posts})", "posts:list"),
        ],
        [
            cb_button("⭐ Тариф Pro" if not user.is_pro else "⭐ Подписка", "billing:menu"),
            cb_button("📖 Как подключить", "help:setup"),
        ],
    ]
    return "\n".join(lines), buttons


def render_help_setup(settings: Settings, bot_username: str = "") -> Tuple[str, List[List[Dict[str, Any]]]]:
    bot_ref = f"<b>@{esc(bot_username)}</b>" if bot_username else f"<b>{esc(settings.bot_brand_name)}</b>"
    lines = [
        "📖 <b>Как подключить группу или канал за 1 минуту</b>",
        "",
        "1️⃣ Откройте нужную <b>группу</b> или <b>канал</b> в MAX.",
        f"2️⃣ Перейдите в <i>Настройки → Администраторы → Добавить администратора</i> и выберите {bot_ref}.",
        "3️⃣ Выдайте права: <b>чтение всех сообщений</b>, <b>отправка сообщений</b> и <b>удаление сообщений</b> (для групп также <b>удаление участников</b>, чтобы работал кик за спам и капчу).",
        "4️⃣ Готово! Площадка автоматически появится в разделе <b>«💬 Чаты и каналы»</b>.\n"
        "Если канал не появился сам, откройте этот раздел и нажмите <b>«🔄 Обновить список»</b> или <b>«🔗 Привязать канал»</b>.",
        "",
        "👥 <i>Если в группе несколько админов:</i> любой администратор может написать в группе команду <code>/manage</code> — бот удалит её и пришлёт меню управления в личку.",
        "",
        "💡 <i>Особенность каналов MAX:</i> платформа не позволяет ботам удалять подписчиков канала, зато бот проводит розыгрыши с проверкой подписки, публикует отложенные посты, оставляет автокомментарий и чистит спам в комментариях.",
    ]
    if settings.support_contact:
        lines.extend(["", f"🆘 Поддержка: {esc(settings.support_contact)}"])

    buttons = [
        [cb_button("💬 Чаты и каналы", "chats:list")],
        [cb_button("🔗 Привязать канал по коду", "chats:bind")],
        [cb_button("🏠 Главная", "home")],
    ]
    return "\n".join(lines), buttons


def _pager_row(prefix: str, page: int, total_pages: int) -> List[Dict[str, Any]]:
    if total_pages <= 1:
        return []
    row: List[Dict[str, Any]] = []
    if page > 0:
        row.append(cb_button("⬅️ Назад", f"{prefix}:{page - 1}"))
    row.append(cb_button(f"📄 {page + 1}/{total_pages}", f"{prefix}:{page}"))
    if page + 1 < total_pages:
        row.append(cb_button("Далее ➡️", f"{prefix}:{page + 1}"))
    return row


def render_chats_list(
    user: UserRecord,
    chats: List[ChatSettings],
    page: int = 0,
    per_page: int = 8,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    max_chats = user.limits["max_chats"]
    if not chats:
        text = (
            "💬 <b>Мои чаты и каналы</b>\n\n"
            "Пока ни одна площадка не подключена.\n"
            "Добавьте бота администратором в вашу группу или канал — он сразу появится здесь."
        )
        buttons = [
            [cb_button("🔄 Обновить список", "chats:sync"), cb_button("🔗 Привязать канал", "chats:bind")],
            [cb_button("📖 Инструкция по подключению", "help:setup")],
            [cb_button("🏠 Главная", "home")],
        ]
        return text, buttons

    total_pages = max(1, (len(chats) + per_page - 1) // per_page)
    page = max(0, min(page, total_pages - 1))
    chunk = chats[page * per_page : (page + 1) * per_page]

    page_suffix = f" • стр. {page + 1}/{total_pages}" if total_pages > 1 else ""
    lines = [
        f"💬 <b>Мои чаты и каналы ({len(chats)} / {max_chats}{page_suffix})</b>",
        "",
        "Нажмите на площадку, чтобы настроить защиту, приветствие или автокомментарии:",
    ]
    if len(chats) > max_chats:
        lines.append(
            f"\n⚠️ <i>На текущем тарифе доступно {max_chats} площадок. Оформите Pro, чтобы активно управлять всеми.</i>"
        )

    buttons: List[List[Dict[str, Any]]] = []
    for c in chunk:
        status_dot = "🛡" if c.antispam_enabled else "⏸"
        label = f"{chat_icon(c.chat_type)} {c.title[:26]} {status_dot}"
        buttons.append([cb_button(label, f"chat:{c.chat_id}")])

    pager = _pager_row("chats:list", page, total_pages)
    if pager:
        buttons.append(pager)
    buttons.append([cb_button("🔄 Обновить список", "chats:sync"), cb_button("🔗 Привязать канал", "chats:bind")])
    buttons.append([cb_button("📖 Инструкция", "help:setup"), cb_button("🏠 Главная", "home")])
    return "\n".join(lines), buttons


def render_chat_panel(
    chat: ChatSettings,
    user: UserRecord,
    chat_is_pro: Optional[bool] = None,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    is_channel = chat.chat_type == "channel"
    eff_pro = user.is_pro if chat_is_pro is None else chat_is_pro
    pro_tag = "" if eff_pro else " (Pro)"
    lines = [
        f"{chat_icon(chat.chat_type)} <b>{esc(chat.title)}</b> ({chat_kind_label(chat.chat_type)})",
        f"ID: <code>{chat.chat_id}</code>",
        "",
        f"• Антиспам: {badge_bool(chat.antispam_enabled)}",
        f"• Удалено спама: <b>{chat.deleted_spam_count}</b>"
        + (f" • Кикнуто: <b>{chat.kicked_count}</b>" if not is_channel else ""),
    ]

    if is_channel:
        lines.append(f"• Модерация комментариев{pro_tag}: {badge_bool(chat.moderate_comments)}")
        lines.append(f"• Автокомментарий под постом{pro_tag}: {badge_bool(chat.auto_comment_enabled)}")
    else:
        lines.append(f"• Приветствие новичков: {badge_bool(chat.welcome_enabled)}")
        lines.append(f"• Капча от ботов: {badge_bool(chat.captcha_enabled)}")

    lines.append(f"• Скрыть подпись бота{pro_tag}: {badge_bool(chat.hide_branding)}")

    buttons: List[List[Dict[str, Any]]] = [
        [cb_button("🛡 Настройки антиспама", f"as:{chat.chat_id}")],
    ]
    if is_channel:
        buttons.append([cb_button("💬 Автокомментарий к постам", f"ac:{chat.chat_id}")])
    else:
        buttons.append([cb_button("👋 Приветствие и капча", f"wc:{chat.chat_id}")])

    buttons.append(
        [
            cb_button("🎁 Розыгрыш", f"gw:new:{chat.chat_id}"),
            cb_button("🗓 Пост по таймеру", f"post:new:{chat.chat_id}"),
        ]
    )
    buttons.append(
        [
            cb_button(
                f"🏷 Подпись: {'скрыта' if chat.hide_branding else 'видна'}",
                f"toggle:{chat.chat_id}:hide_branding",
            ),
            cb_button("🔄 Обновить права", f"chat:sync:{chat.chat_id}"),
        ]
    )
    buttons.append([cb_button("⬅️ К чатам", "chats:list"), cb_button("🏠 Главная", "home")])
    return "\n".join(lines), buttons


def render_antispam_panel(
    chat: ChatSettings,
    user: UserRecord,
    chat_is_pro: Optional[bool] = None,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    is_channel = chat.chat_type == "channel"
    eff_pro = user.is_pro if chat_is_pro is None else chat_is_pro
    pro_tag = "" if eff_pro else " (Pro)"
    max_sw = (PRO_LIMITS if eff_pro else FREE_LIMITS)["max_stopwords"]
    lines = [
        f"🛡 <b>Антиспам • {esc(chat.title)}</b>",
        "",
        f"• Главный рубильник: {badge_bool(chat.antispam_enabled)}",
        f"• Блок внешних ссылок: {badge_bool(chat.block_links)}",
        f"• Блок инвайтов (t.me / vk.cc): {badge_bool(chat.block_bots_invites)}",
        f"• Блок пересылок: {badge_bool(chat.block_forwards)}",
        f"• Антифлуд ({chat.flood_max_msgs} сообщ. / {chat.flood_window_sec}с): {badge_bool(chat.flood_enabled)}",
        f"• Стоп-слова: <b>{len(chat.stopwords)} / {max_sw}</b>",
        f"• Белый список доменов: <code>{esc(', '.join(chat.allowed_domains) or 'нет')}</code>",
    ]
    if is_channel:
        lines.append(f"• Фильтр комментариев канала{pro_tag}: {badge_bool(chat.moderate_comments)}")
    else:
        lines.append(f"• Лимит предупреждений до бана: <b>{chat.warn_limit}</b>")

    buttons: List[List[Dict[str, Any]]] = [
        [
            cb_button(
                "🔴 Выключить антиспам" if chat.antispam_enabled else "🟢 Включить антиспам",
                f"toggle:{chat.chat_id}:antispam_enabled",
            )
        ],
        [
            cb_button(f"Ссылки: {'✅' if chat.block_links else '❌'}", f"toggle:{chat.chat_id}:block_links"),
            cb_button(f"Инвайты: {'✅' if chat.block_bots_invites else '❌'}", f"toggle:{chat.chat_id}:block_bots_invites"),
        ],
        [
            cb_button(f"Пересылки: {'✅' if chat.block_forwards else '❌'}", f"toggle:{chat.chat_id}:block_forwards"),
            cb_button(f"Антифлуд: {'✅' if chat.flood_enabled else '❌'}", f"toggle:{chat.chat_id}:flood_enabled"),
        ],
        [
            cb_button(f"📝 Стоп-слова ({len(chat.stopwords)})", f"sw:{chat.chat_id}"),
            cb_button("🌐 Белый список", f"dom:{chat.chat_id}"),
        ],
    ]
    if is_channel:
        buttons.append(
            [
                cb_button(
                    f"💬 Комментарии{pro_tag}: {'✅' if chat.moderate_comments else '❌'}",
                    f"toggle:{chat.chat_id}:moderate_comments",
                )
            ]
        )
    else:
        buttons.append(
            [
                cb_button(f"⚠️ Варнов до бана: {chat.warn_limit}", f"cycle:{chat.chat_id}:warn_limit"),
                cb_button(f"⚡ Флуд: {chat.flood_max_msgs}/{chat.flood_window_sec}с", f"cycle:{chat.chat_id}:flood_preset"),
            ]
        )
        buttons.append([cb_button("🧹 Сбросить все предупреждения чата", f"warns:clear:{chat.chat_id}")])

    buttons.append([cb_button("⬅️ К площадке", f"chat:{chat.chat_id}"), cb_button("🏠 Главная", "home")])
    return "\n".join(lines), buttons


def render_stopwords_panel(
    chat: ChatSettings,
    user: UserRecord,
    chat_is_pro: Optional[bool] = None,
    page: int = 0,
    per_page: int = 30,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    eff_pro = user.is_pro if chat_is_pro is None else chat_is_pro
    max_sw = (PRO_LIMITS if eff_pro else FREE_LIMITS)["max_stopwords"]
    total = len(chat.stopwords)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(0, min(page, total_pages - 1))
    chunk = chat.stopwords[page * per_page : (page + 1) * per_page]

    preview = ", ".join(esc(w) for w in chunk) if chunk else "<i>список пуст</i>"
    page_note = f" (стр. {page + 1}/{total_pages})" if total_pages > 1 else ""

    text = (
        f"📝 <b>Стоп-слова • {esc(chat.title)}</b>\n"
        f"Добавлено: <b>{total} / {max_sw}</b>{page_note}\n\n"
        "Фильтр автоматически распознаёт подмену букв (латиница, цифры, пробелы) и редактирование сообщений.\n\n"
        f"<b>Текущий список:</b>\n{preview}"
    )
    buttons: List[List[Dict[str, Any]]] = []
    pager = _pager_row(f"sw:page:{chat.chat_id}", page, total_pages)
    if pager:
        buttons.append(pager)
    if total > 0:
        buttons.append([cb_button(f"📋 Весь список ({total})", f"sw:view:{chat.chat_id}:0")])
    buttons.extend(
        [
            [
                cb_button("➕ Добавить слова", f"sw:add:{chat.chat_id}"),
                cb_button("➖ Удалить слово", f"sw:del:{chat.chat_id}"),
            ],
            [
                cb_button("📦 Базовый спам-пак", f"sw:pack:{chat.chat_id}"),
                cb_button("🗑 Очистить всё", f"sw:clear_ask:{chat.chat_id}"),
            ],
            [cb_button("⬅️ К антиспаму", f"as:{chat.chat_id}"), cb_button("🏠 Главная", "home")],
        ]
    )
    return text, buttons


def render_stopwords_full_list(
    chat: ChatSettings,
    page: int = 0,
    per_page: int = 40,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    total = len(chat.stopwords)
    if total == 0:
        text = f"📋 <b>Список стоп-слов • {esc(chat.title)}</b>\n\n<i>Список пока пуст.</i>"
        buttons = [
            [cb_button("➕ Добавить слова", f"sw:add:{chat.chat_id}"), cb_button("📦 Спам-пак", f"sw:pack:{chat.chat_id}")],
            [cb_button("⬅️ К стоп-словам", f"sw:{chat.chat_id}"), cb_button("🏠 Главная", "home")],
        ]
        return text, buttons

    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(0, min(page, total_pages - 1))
    start = page * per_page
    chunk = chat.stopwords[start : start + per_page]
    numbered = "\n".join(f"{start + idx + 1}. <code>{esc(w)}</code>" for idx, w in enumerate(chunk))
    page_note = f" • стр. {page + 1}/{total_pages}" if total_pages > 1 else ""

    text = (
        f"📋 <b>Все стоп-слова • {esc(chat.title)}</b> ({total}{page_note})\n\n"
        f"{numbered}"
    )
    buttons: List[List[Dict[str, Any]]] = []
    pager = _pager_row(f"sw:view:{chat.chat_id}", page, total_pages)
    if pager:
        buttons.append(pager)
    buttons.append(
        [
            cb_button("➕ Добавить", f"sw:add:{chat.chat_id}"),
            cb_button("➖ Удалить", f"sw:del:{chat.chat_id}"),
        ]
    )
    buttons.append([cb_button("⬅️ К стоп-словам", f"sw:{chat.chat_id}"), cb_button("🏠 Главная", "home")])
    return text, buttons


def render_domains_panel(
    chat: ChatSettings,
    user: UserRecord,
    chat_is_pro: Optional[bool] = None,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    eff_pro = user.is_pro if chat_is_pro is None else chat_is_pro
    domains_txt = ", ".join(f"<code>{esc(d)}</code>" for d in chat.allowed_domains) or "<i>пусто</i>"
    pro_note = "" if eff_pro else "\n\n🔒 <i>Редактирование белого списка доменов доступно на тарифе Pro владельца площадки.</i>"
    text = (
        f"🌐 <b>Белый список доменов • {esc(chat.title)}</b>\n\n"
        "Ссылки на эти домены не будут удаляться даже при включённой блокировке ссылок.\n\n"
        f"<b>Разрешённые домены:</b>\n{domains_txt}{pro_note}"
    )
    buttons: List[List[Dict[str, Any]]] = []
    if eff_pro:
        buttons.append(
            [
                cb_button("➕ Задать домены", f"dom:set:{chat.chat_id}"),
                cb_button("♻️ Сбросить (max.ru)", f"dom:reset:{chat.chat_id}"),
            ]
        )
    else:
        buttons.append([cb_button("⭐ Открыть Pro", "billing:menu", intent="positive")])
    buttons.append([cb_button("⬅️ К антиспаму", f"as:{chat.chat_id}"), cb_button("🏠 Главная", "home")])
    return text, buttons


def render_welcome_panel(chat: ChatSettings) -> Tuple[str, List[List[Dict[str, Any]]]]:
    mins = max(1, chat.captcha_timeout_sec // 60)
    text = (
        f"👋 <b>Приветствие и капча • {esc(chat.title)}</b>\n\n"
        f"• Приветствие новичков: {badge_bool(chat.welcome_enabled)}\n"
        f"• Капча «Я не бот»: {badge_bool(chat.captcha_enabled)}\n"
        f"• Время на прохождение капчи: <b>{mins} мин.</b>\n"
        f"• Автоудаление приветствия: <b>{chat.welcome_ttl_sec} сек.</b>\n\n"
        f"<b>Текст приветствия:</b>\n<code>{esc(chat.welcome_text)}</code>\n\n"
        "<i>Переменная {name} автоматически заменится на имя нового участника.</i>"
    )
    buttons = [
        [
            cb_button(f"Приветствие: {'✅' if chat.welcome_enabled else '❌'}", f"toggle:{chat.chat_id}:welcome_enabled"),
            cb_button(f"Капча: {'✅' if chat.captcha_enabled else '❌'}", f"toggle:{chat.chat_id}:captcha_enabled"),
        ],
        [
            cb_button("✏️ Изменить текст", f"wc:text:{chat.chat_id}"),
            cb_button(f"⏱ Капча: {mins} мин", f"cycle:{chat.chat_id}:captcha_timeout"),
        ],
        [cb_button("⬅️ К площадке", f"chat:{chat.chat_id}"), cb_button("🏠 Главная", "home")],
    ]
    return text, buttons


def render_autocomment_panel(
    chat: ChatSettings,
    user: UserRecord,
    chat_is_pro: Optional[bool] = None,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    eff_pro = user.is_pro if chat_is_pro is None else chat_is_pro
    pro_note = "" if eff_pro else "\n\n🔒 <i>Автокомментарий под постами канала доступен на тарифе Pro владельца площадки.</i>"
    preview = esc(chat.auto_comment_text) if chat.auto_comment_text else "<i>не задан</i>"
    text = (
        f"💬 <b>Автокомментарий под постами • {esc(chat.title)}</b>\n\n"
        f"• Статус: {badge_bool(chat.auto_comment_enabled)}\n"
        f"• Текст комментария:\n<code>{preview}</code>\n\n"
        "Бот будет автоматически оставлять этот комментарий под каждым новым постом в канале "
        "(удобно для правил обсуждения или полезной ссылки)."
        f"{pro_note}"
    )
    buttons = [
        [
            cb_button(
                "🔴 Выключить" if chat.auto_comment_enabled else "🟢 Включить",
                f"toggle:{chat.chat_id}:auto_comment_enabled",
            ),
            cb_button("✏️ Задать текст", f"ac:text:{chat.chat_id}"),
        ],
        [cb_button("⬅️ К площадке", f"chat:{chat.chat_id}"), cb_button("🏠 Главная", "home")],
    ]
    return text, buttons


def render_pick_chat(
    chats: List[ChatSettings],
    action_prefix: str,
    heading: str,
    back_cb: str,
    page: int = 0,
    per_page: int = 8,
    pager_prefix: str = "",
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    if not chats:
        text = (
            f"<b>{esc(heading)}</b>\n\n"
            "Сначала подключите хотя бы одну группу или канал (добавьте бота администратором)."
        )
        return text, [[cb_button("📖 Инструкция", "help:setup")], [cb_button("🏠 Главная", "home")]]

    total_pages = max(1, (len(chats) + per_page - 1) // per_page)
    page = max(0, min(page, total_pages - 1))
    chunk = chats[page * per_page : (page + 1) * per_page]
    page_suffix = f" (стр. {page + 1}/{total_pages})" if total_pages > 1 else ""

    text = f"<b>{esc(heading)}{page_suffix}</b>\n\nВыберите площадку:"
    buttons = [
        [cb_button(f"{chat_icon(c.chat_type)} {c.title[:30]}", f"{action_prefix}:{c.chat_id}")]
        for c in chunk
    ]
    if pager_prefix:
        pager = _pager_row(pager_prefix, page, total_pages)
        if pager:
            buttons.append(pager)
    buttons.append([cb_button("⬅️ Назад", back_cb), cb_button("🏠 Главная", "home")])
    return text, buttons


def render_giveaways_list(
    user: UserRecord,
    giveaways: List[GiveawayRecord],
    chats: List[ChatSettings],
    tz_offset: int,
    page: int = 0,
    per_page: int = 6,
    max_active_override: Optional[int] = None,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    chat_map = {c.chat_id: c.title for c in chats}
    active = [g for g in giveaways if g.status == "active"]
    finished = [g for g in giveaways if g.status != "active"]
    ordered = active + finished

    total_pages = max(1, (len(ordered) + per_page - 1) // per_page)
    page = max(0, min(page, total_pages - 1))
    chunk = ordered[page * per_page : (page + 1) * per_page]
    page_suffix = f" • стр. {page + 1}/{total_pages}" if total_pages > 1 else ""
    max_active = max_active_override if max_active_override is not None else user.limits["max_active_giveaways"]

    lines = [
        f"🎁 <b>Розыгрыши</b> (активных: <b>{len(active)} / {max_active}</b>{page_suffix})",
        "",
    ]
    if not ordered:
        lines.append("У вас пока нет розыгрышей. Создайте первый за 30 секунд — участники будут записываться в один клик!")
    else:
        for g in chunk:
            cname = chat_map.get(g.chat_id, f"ID {g.chat_id}")
            if g.status == "active":
                lines.append(
                    f"• 🟢 #{g.id} <b>{esc(g.title[:30])}</b> ({esc(cname[:16])}) — "
                    f"👥 {g.participants_count} • до {fmt_dt(g.ends_at, tz_offset)}"
                )
            else:
                st_label = "завершён" if g.status == "finished" else "отменён"
                lines.append(f"• 🏁 #{g.id} {esc(g.title[:30])} — 👥 {g.participants_count} ({st_label})")

    buttons: List[List[Dict[str, Any]]] = [[cb_button("➕ Создать розыгрыш", "gw:pick_chat", intent="positive")]]
    for g in chunk:
        icon = "⚙️" if g.status == "active" else "🏁"
        buttons.append([cb_button(f"{icon} #{g.id} {g.title[:24]} (👥 {g.participants_count})", f"gw:view:{g.id}")])

    pager = _pager_row("gw:list", page, total_pages)
    if pager:
        buttons.append(pager)
    buttons.append([cb_button("🏠 Главная", "home")])
    return "\n".join(lines), buttons


def render_giveaway_admin_detail(
    gw: GiveawayRecord,
    chat_title: str,
    tz_offset: int,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    status_ru = {"active": "🟢 Активен", "finished": "🏁 Завершён", "cancelled": "❌ Отменён"}.get(gw.status, gw.status)
    lines = [
        f"🎁 <b>Розыгрыш #{gw.id}: {esc(gw.title)}</b>",
        f"• Площадка: <b>{esc(chat_title)}</b>",
        f"• Статус: {status_ru}",
        f"• Участников: <b>{gw.participants_count}</b>",
        f"• Победителей: <b>{gw.winners_count}</b>",
        f"• Проверка подписки: {'🟢 Да' if gw.require_subscription else '🔴 Нет'}",
        f"• Окончание: {fmt_dt(gw.ends_at, tz_offset)}",
    ]
    winners = json.loads(gw.winners_json or "[]")
    if winners:
        lines.append("\n🏆 <b>Победители:</b>")
        for idx, w in enumerate(winners, 1):
            uname = f" (@{esc(w['username'])})" if w.get("username") else ""
            lines.append(f"{idx}. <b>{esc(w.get('user_name') or 'Участник')}</b>{uname} [ID: <code>{w['user_id']}</code>]")

    buttons: List[List[Dict[str, Any]]] = []
    if gw.status == "active":
        buttons.append([cb_button("🏁 Подвести итоги сейчас", f"gw:finish:{gw.id}", intent="positive")])
        buttons.append([cb_button("❌ Отменить розыгрыш", f"gw:cancel_ask:{gw.id}", intent="negative")])
    elif gw.status == "finished" and gw.participants_count > 0:
        buttons.append([cb_button("🎲 Перевыбрать победителей", f"gw:reroll:{gw.id}")])

    buttons.append([cb_button("⬅️ К розыгрышам", "gw:list"), cb_button("🏠 Главная", "home")])
    return "\n".join(lines), buttons


def render_giveaway_public_post(
    gw: GiveawayRecord,
    tz_offset: int,
    brand_name: str,
    hide_branding: bool = False,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    lines = [
        f"🎁 <b>РОЗЫГРЫШ: {esc(gw.title)}</b>",
        "",
    ]
    if gw.description:
        lines.extend([esc(gw.description), ""])
    lines.append(f"🏆 Победителей: <b>{gw.winners_count}</b>")
    lines.append(f"⏰ Итоги: <b>{fmt_dt(gw.ends_at, tz_offset)}</b>")
    if gw.require_subscription:
        lines.append("✅ Условие: быть участником этого чата / канала на момент подведения итогов.")
    lines.append("\nНажмите кнопку ниже, чтобы участвовать 👇")
    if not hide_branding:
        lines.append(f"\n<i>Проведено с помощью {esc(brand_name)}</i>")

    buttons = [[cb_button(f"🎁 Участвовать ({gw.participants_count})", f"gw_join:{gw.id}", intent="positive")]]
    return "\n".join(lines), buttons


def render_giveaway_finished_post(
    gw: GiveawayRecord,
    winners: List[Dict[str, Any]],
    brand_name: str,
    hide_branding: bool = False,
) -> str:
    lines = [
        f"🏁 <b>РОЗЫГРЫШ ЗАВЕРШЁН: {esc(gw.title)}</b>",
        "",
        f"👥 Всего участников: <b>{gw.participants_count}</b>",
        "",
    ]
    if winners:
        lines.append("🏆 <b>Победители:</b>")
        for idx, w in enumerate(winners, 1):
            uname = f" (@{esc(w['username'])})" if w.get("username") else ""
            lines.append(f"{idx}. <b>{esc(w.get('user_name') or 'Участник')}</b>{uname}")
        lines.append("\nПоздравляем! Администратор скоро свяжется с победителями 🎉")
    else:
        lines.append("К сожалению, подходящих участников для определения победителей не нашлось.")

    if not hide_branding:
        lines.append(f"\n<i>Честный выбор через {esc(brand_name)}</i>")
    return "\n".join(lines)


def render_scheduled_posts_list(
    user: UserRecord,
    posts: List[ScheduledPostRecord],
    chats: List[ChatSettings],
    tz_offset: int,
    page: int = 0,
    per_page: int = 6,
    has_pro_access: Optional[bool] = None,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    eff_pro = user.is_pro if has_pro_access is None else has_pro_access
    chat_map = {c.chat_id: c.title for c in chats}
    total_pages = max(1, (len(posts) + per_page - 1) // per_page)
    page = max(0, min(page, total_pages - 1))
    chunk = posts[page * per_page : (page + 1) * per_page]
    page_suffix = f" • стр. {page + 1}/{total_pages}" if total_pages > 1 else ""
    max_posts = PRO_LIMITS["max_scheduled_posts"] if eff_pro else 0

    header = (
        f"🗓 <b>Отложенные посты ({len(posts)} / {max_posts}{page_suffix})</b>"
        if eff_pro
        else "🗓 <b>Отложенные посты</b>"
    )
    lines = [header, ""]
    if not eff_pro:
        lines.append("🔒 Автопостинг доступен на тарифе <b>Pro</b>. Можно активировать бесплатный пробный период!")
    elif not posts:
        lines.append("Запланированных публикаций пока нет.")
    else:
        for p in chunk:
            cname = chat_map.get(p.chat_id, f"ID {p.chat_id}")
            snippet = p.text.replace("\n", " ")[:40]
            lines.append(f"• #{p.id} [{fmt_dt(p.publish_at, tz_offset)}] <b>{esc(cname[:18])}</b>: {esc(snippet)}…")

    buttons: List[List[Dict[str, Any]]] = []
    if eff_pro:
        buttons.append([cb_button("➕ Запланировать пост", "post:pick_chat", intent="positive")])
        for p in chunk:
            buttons.append([cb_button(f"❌ Отменить пост #{p.id}", f"post:cancel:{p.id}")])
        pager = _pager_row("posts:list", page, total_pages)
        if pager:
            buttons.append(pager)
    else:
        buttons.append([cb_button("⭐ Открыть Pro", "billing:menu", intent="positive")])
    buttons.append([cb_button("🏠 Главная", "home")])
    return "\n".join(lines), buttons


def render_billing_menu(user: UserRecord, settings: Settings) -> Tuple[str, List[List[Dict[str, Any]]]]:
    status_line = (
        f"✅ <b>Pro активен до {fmt_dt(user.pro_until, settings.timezone_offset_hours)}</b>\n"
        "<i>При продлении новые дни суммируются с оставшимися.</i>"
        if user.is_pro
        else "🔹 Текущий тариф: <b>Бесплатный</b>"
    )
    lines = [
        f"⭐ <b>Тариф Pro • {esc(settings.bot_brand_name)}</b>",
        "",
        status_line,
        "",
        "<b>Что открывает Pro:</b>",
        f"• До <b>{PRO_LIMITS['max_chats']}</b> групп и каналов (вместо {FREE_LIMITS['max_chats']})",
        f"• До <b>{PRO_LIMITS['max_stopwords']}</b> стоп-слов + белый список доменов",
        "• Модерация комментариев и автокомментарий в каналах",
        "• Безлимит участников в розыгрышах и до 25 активных гивов",
        "• Отложенные посты по расписанию",
        "• Отключение подписи бота (white-label)",
    ]
    if settings.yookassa_send_receipt:
        email_label = esc(user.email) if user.email else "не указан (спросим перед оплатой)"
        lines.append(f"\n🧾 E-mail для чека 54-ФЗ: <code>{email_label}</code>")

    buttons: List[List[Dict[str, Any]]] = []
    if not user.trial_used and settings.trial_days > 0:
        buttons.append([cb_button(f"🎁 Попробовать Pro {settings.trial_days} дня бесплатно", "billing:trial", intent="positive")])

    if settings.yookassa_enabled:
        for plan in TARIFF_PLANS.values():
            badge = f" • {plan.badge}" if plan.badge else ""
            buttons.append([cb_button(f"💳 {plan.title} — {plan.price_rub} ₽{badge}", f"billing:buy:{plan.code}")])
        if settings.yookassa_send_receipt and user.email:
            buttons.append([cb_button("✉️ Изменить e-mail для чека", "billing:email")])
    else:
        lines.append("\n⚠️ <i>Приём оплат ЮKassa ещё не настроен администратором бота.</i>")

    buttons.append([cb_button("🏠 Главная", "home")])
    return "\n".join(lines), buttons


def render_payment_invoice(
    payment: PaymentRecord,
    plan_title: str,
) -> Tuple[str, List[List[Dict[str, Any]]]]:
    text = (
        f"💳 <b>Счёт на оплату: {esc(plan_title)}</b>\n\n"
        f"• Сумма: <b>{payment.amount_rub} ₽</b>\n"
        f"• Срок: <b>+{payment.days} дн.</b> к тарифу Pro\n"
        "• Способ: банковская карта / СБП через ЮKassa\n\n"
        "1️⃣ Нажмите кнопку <b>«Оплатить»</b> ниже.\n"
        "2️⃣ После оплаты подписка активируется автоматически за 5–10 секунд.\n"
        "3️⃣ Если уведомление задержалось — нажмите <b>«🔄 Проверить оплату»</b>."
    )
    buttons = [
        [link_button(f"💳 Оплатить {payment.amount_rub} ₽ (ЮKassa)", payment.confirmation_url)],
        [cb_button("🔄 Проверить оплату", f"billing:check:{payment.yookassa_payment_id}", intent="positive")],
        [cb_button("⬅️ К тарифам", "billing:menu"), cb_button("🏠 Главная", "home")],
    ]
    return text, buttons


def render_owner_admin_stats(stats: Dict[str, Any], brand_name: str) -> Tuple[str, List[List[Dict[str, Any]]]]:
    text = (
        f"👑 <b>Панель владельца • {esc(brand_name)}</b>\n\n"
        f"• Всего пользователей: <b>{stats['users_total']}</b>\n"
        f"• Активных Pro: <b>{stats['users_pro']}</b>\n"
        f"• Активных площадок: <b>{stats['chats_active']}</b> (из них каналов: <b>{stats['channels_active']}</b>)\n"
        f"• Активных розыгрышей: <b>{stats['giveaways_active']}</b>\n"
        f"• Удалено спама всего: <b>{stats['spam_deleted']}</b>\n"
        f"• Успешных оплат: <b>{stats['paid_count']}</b> на сумму <b>{stats['revenue_rub']} ₽</b>\n\n"
        "Команды:\n"
        "<code>/grant_pro USER_ID DAYS</code> — выдать Pro (0 = снять)\n"
        "<code>/revoke_pro USER_ID</code> — отозвать Pro"
    )
    return text, [[cb_button("🔄 Обновить", "owner:stats"), cb_button("🏠 Главная", "home")]]


def render_cancel_keyboard(back_cb: str = "home") -> List[List[Dict[str, Any]]]:
    return [[cb_button("❌ Отмена", f"fsm:cancel:{back_cb}")]]
