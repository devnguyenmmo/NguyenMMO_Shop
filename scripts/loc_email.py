import pathlib as _pathlib, sys as _sys
_PROJECT_ROOT = str(_pathlib.Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in _sys.path:
    _sys.path.insert(0, _PROJECT_ROOT)
import asyncio
import json
import math
import queue
import re
import ssl
import threading
import time
import tkinter as tk
import tkinter.filedialog as tkfiledialog
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import aiohttp
import customtkinter as ctk
import requests
from requests.adapters import HTTPAdapter

import read_email


TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
TOKEN_SCOPE = "https://graph.microsoft.com/.default"
GRAPH_INBOX_URL = "https://graph.microsoft.com/v1.0/me/mailFolders/Inbox/messages?$select=id&$top=1"
FORM_HEADERS = {"Content-Type": "application/x-www-form-urlencoded"}
TRANSIENT_STATUS_CODES = {429, 500, 502, 503, 504}
TRANSIENT_OAUTH_ERRORS = {"temporarily_unavailable", "server_error"}

_ORIG_REFRESH_OAUTH_TOKEN = read_email.refresh_oauth_token
_ORIG_READ_OAUTH_MAIL = read_email.read_oauth_mail
_SSL_CONTEXT = None
CONFIG_PATH = Path(__file__).with_name("loc_email_config.json")
_FILENAME_RE = re.compile(r"^(\d+)_([\d.,]+)đ_", re.IGNORECASE)


def parse_folder_filename(name):
    """Parse '278_7.9đ_outlook.txt' → (278, 7.9) or None."""
    m = _FILENAME_RE.match(name)
    if not m:
        return None
    try:
        qty = int(m.group(1))
        cost_str = m.group(2).replace(",", ".")
        cost = float(cost_str)
        if qty <= 0 or cost < 0 or not math.isfinite(cost):
            return None
        return qty, cost
    except ValueError:
        return None


def _get_ssl_context():
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


def matches(line):
    fields = line.split("|")
    if len(fields) != 5:
        return False
    first = fields[0].strip().casefold().split("@")
    last = fields[-1].strip().casefold().split("@")
    return (
        len(first) == len(last) == 2
        and bool(first[0])
        and bool(first[1])
        and not any(char.isspace() for char in "".join(first + last))
        and first[0] == last[0]
        and last[1] == "fviainboxes.com"
    )


def dedupe_lines(text_or_lines):
    """Loại bỏ dòng trống và trùng lặp (ưu tiên khóa theo email, giữ dòng đầu tiên)."""
    raw_lines = (
        text_or_lines.splitlines()
        if isinstance(text_or_lines, str)
        else text_or_lines
    )
    seen = set()
    unique = []
    removed = 0
    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        first = stripped.split("|", 1)[0].strip().casefold()
        key = first if ("@" in first and not any(c.isspace() for c in first)) else stripped
        if key in seen:
            removed += 1
            continue
        seen.add(key)
        unique.append(line)
    return unique, removed


def _partition_lines(unique_lines):
    left, right = [], []
    for line in unique_lines:
        (right if matches(line) else left).append(line)
    return left, right


def split_lines(text):
    unique_lines, _ = dedupe_lines(text)
    return _partition_lines(unique_lines)


def parse_token_line(line):
    """Trích xuất (email, refresh_token, client_id) từ dòng 4 hoặc 5 trường."""
    fields = [part.strip() for part in line.split("|")]
    if len(fields) not in (4, 5):
        return None
    email, _, refresh_token, client_id = fields[:4]
    if (
        not email
        or "@" not in email
        or any(char.isspace() for char in email)
        or not refresh_token
        or not client_id
    ):
        return None
    return email, refresh_token, client_id


def _retry_delay(attempt, status_code=None, retry_after=None, fast=False):
    if status_code == 429 and retry_after:
        try:
            cap = 0.8 if fast else 5.0
            return max(0.05, min(float(retry_after), cap))
        except ValueError:
            pass
    base = 0.15 if fast else 0.6
    return base * (attempt + 1)


def _wait_for_retry(cancel_event, delay):
    return cancel_event is not None and cancel_event.wait(delay)


def _parse_json_dict(response):
    try:
        payload = response.json()
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def _parse_json_bytes(raw):
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _classify_token_response(status_code, payload):
    outcome = read_email.classify_oauth_refresh_response(status_code, payload)
    oauth_error = payload.get("error", "") if isinstance(payload, dict) else ""
    if outcome == "live":
        return "live", "", payload["access_token"]
    if outcome == "retry":
        return "retry", oauth_error or f"HTTP {status_code}", None
    return "die", oauth_error or f"HTTP {status_code}", None


def _check_token_once(email, refresh_token, client_id, *, check_read_mail, session):
    if check_read_mail:
        result = read_email.read_oauth_mail(email, refresh_token, client_id)
        if isinstance(result, dict) and result.get("status") is True:
            return "live", "", None
        detail = result.get("content", "") if isinstance(result, dict) else ""
        return "die", detail or "Không đọc được thư", None

    response = read_email.refresh_oauth_token(
        refresh_token, client_id, session=session
    )
    payload = _parse_json_dict(response)
    outcome, detail, _ = _classify_token_response(response.status_code, payload)
    return outcome, detail, response


def check_token_status(
    line,
    *,
    check_read_mail=False,
    session=None,
    cancel_event=None,
    max_retries=2,
):
    """Kiểm tra token live/die dựa vào read_email.py; trả về (status, detail)."""
    if cancel_event is not None and cancel_event.is_set():
        return "cancelled", ""

    parsed = parse_token_line(line)
    if parsed is None:
        return "error", "Sai định dạng hoặc thiếu token/client_id"
    email, refresh_token, client_id = parsed

    last_error = ""
    for attempt in range(max_retries + 1):
        if cancel_event is not None and cancel_event.is_set():
            return "cancelled", ""

        response = None
        try:
            outcome, detail, response = _check_token_once(
                email,
                refresh_token,
                client_id,
                check_read_mail=check_read_mail,
                session=session,
            )
            if outcome != "retry":
                return outcome, detail
            last_error = detail
        except (requests.RequestException, ValueError) as exc:
            last_error = str(exc) or exc.__class__.__name__

        status_code = response.status_code if response is not None else None
        retry_after = response.headers.get("Retry-After") if response is not None else None
        if attempt < max_retries and not _wait_for_retry(
            cancel_event, _retry_delay(attempt, status_code=status_code, retry_after=retry_after)
        ):
            continue
        if cancel_event is not None and cancel_event.is_set():
            return "cancelled", ""
        return "error", last_error or "Lỗi kết nối"

    return "error", last_error or "Lỗi không xác định"


async def _async_check_one(
    session,
    line,
    *,
    check_read_mail,
    async_cancel,
    max_retries=1,
    token_url=TOKEN_URL,
    graph_inbox_url=GRAPH_INBOX_URL,
):
    if async_cancel.is_set():
        return "cancelled", ""

    parsed = parse_token_line(line)
    if parsed is None:
        return "error", "Sai định dạng hoặc thiếu token/client_id"
    _, refresh_token, client_id = parsed

    form_body = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
            "scope": TOKEN_SCOPE,
        }
    ).encode("utf-8")

    last_error = ""
    for attempt in range(max_retries + 1):
        if async_cancel.is_set():
            return "cancelled", ""

        resp_status = None
        retry_after = None
        try:
            async with session.post(token_url, data=form_body, headers=FORM_HEADERS) as resp:
                resp_status = resp.status
                retry_after = resp.headers.get("Retry-After")
                raw = await resp.read()
            payload = _parse_json_bytes(raw)
            outcome, detail, access_token = _classify_token_response(resp_status, payload)

            if outcome == "live" and check_read_mail:
                async with session.get(
                    graph_inbox_url,
                    headers={"Authorization": f"Bearer {access_token}"},
                ) as gresp:
                    resp_status = gresp.status
                    retry_after = gresp.headers.get("Retry-After")
                    graw = await gresp.read()
                gpayload = _parse_json_bytes(graw)
                if resp_status == 401:
                    return "die", "Microsoft từ chối access token đọc thư."
                if (
                    resp_status == 200
                    and isinstance(gpayload, dict)
                    and isinstance(gpayload.get("value"), list)
                ):
                    return "live", ""
                if resp_status in TRANSIENT_STATUS_CODES or resp_status >= 500:
                    outcome = "retry"
                    detail = f"Graph HTTP {resp_status}"
                else:
                    return "error", f"Graph HTTP {resp_status}"

            if outcome != "retry":
                return outcome, detail
            last_error = detail
        except asyncio.CancelledError:
            return "cancelled", ""
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
            last_error = str(exc) or exc.__class__.__name__

        if attempt < max_retries:
            delay = _retry_delay(
                attempt, status_code=resp_status, retry_after=retry_after, fast=True
            )
            try:
                await asyncio.wait_for(async_cancel.wait(), timeout=delay)
                return "cancelled", ""
            except asyncio.TimeoutError:
                continue
        if async_cancel.is_set():
            return "cancelled", ""
        return "error", last_error or "Lỗi kết nối"

    return "error", last_error or "Lỗi không xác định"


def _check_batch_async(
    lines,
    *,
    max_workers=250,
    check_read_mail=False,
    cancel_event=None,
    on_result=None,
    cancel_hook_register=None,
    token_url=TOKEN_URL,
    graph_inbox_url=GRAPH_INBOX_URL,
):
    concurrency = max(1, min(int(max_workers), max(1, len(lines))))
    hook_lock = threading.Lock()
    state = {"loop": None, "trigger": None}

    def trigger_from_other_thread():
        with hook_lock:
            loop = state["loop"]
            trigger = state["trigger"]
            if loop is not None and trigger is not None and not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(trigger)
                except RuntimeError:
                    pass

    if cancel_hook_register is not None:
        cancel_hook_register(trigger_from_other_thread)

    async def runner():
        loop = asyncio.get_running_loop()
        async_cancel = asyncio.Event()
        tasks = []

        def trigger_cancel():
            async_cancel.set()
            for task in tasks:
                task.cancel()

        with hook_lock:
            state["loop"] = loop
            state["trigger"] = trigger_cancel

        try:
            if cancel_event is not None and cancel_event.is_set():
                async_cancel.set()
                return

            connector = aiohttp.TCPConnector(
                limit=concurrency,
                limit_per_host=concurrency,
                ttl_dns_cache=300,
                ssl=_get_ssl_context(),
                enable_cleanup_closed=True,
            )
            timeout = aiohttp.ClientTimeout(total=5, sock_connect=2.5, sock_read=4)
            it = iter(lines)

            async with aiohttp.ClientSession(
                connector=connector,
                cookie_jar=aiohttp.DummyCookieJar(),
                timeout=timeout,
                trust_env=True,
            ) as session:
                async def worker():
                    while not async_cancel.is_set():
                        try:
                            line = next(it)
                        except StopIteration:
                            return
                        status, detail = await _async_check_one(
                            session,
                            line,
                            check_read_mail=check_read_mail,
                            async_cancel=async_cancel,
                            max_retries=1,
                            token_url=token_url,
                            graph_inbox_url=graph_inbox_url,
                        )
                        if status != "cancelled" and not async_cancel.is_set() and on_result is not None:
                            on_result(status, line, detail)

                tasks = [asyncio.create_task(worker()) for _ in range(concurrency)]
                if cancel_event is not None and cancel_event.is_set():
                    trigger_cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            with hook_lock:
                state["loop"] = None
                state["trigger"] = None

    try:
        asyncio.run(runner())
    finally:
        if cancel_hook_register is not None:
            cancel_hook_register(None)


def _check_batch_threaded(
    lines,
    *,
    max_workers=200,
    check_read_mail=False,
    cancel_event=None,
    on_result=None,
):
    worker_count = max(1, min(int(max_workers), max(1, len(lines))))
    shared_session = None
    if not check_read_mail:
        shared_session = requests.Session()
        adapter = HTTPAdapter(pool_connections=worker_count, pool_maxsize=worker_count)
        shared_session.mount("https://", adapter)
        shared_session.mount("http://", adapter)

    def worker(line):
        if cancel_event is not None and cancel_event.is_set():
            return "cancelled", line, ""
        status, detail = check_token_status(
            line,
            check_read_mail=check_read_mail,
            session=shared_session,
            cancel_event=cancel_event,
        )
        return status, line, detail

    executor = ThreadPoolExecutor(max_workers=worker_count)
    try:
        futures = [executor.submit(worker, line) for line in lines]
        for future in as_completed(futures):
            if future.cancelled():
                continue
            status, line, detail = future.result()
            if status != "cancelled" and on_result is not None:
                on_result(status, line, detail)
            if cancel_event is not None and cancel_event.is_set():
                for pending in futures:
                    pending.cancel()
                break
    finally:
        if cancel_event is not None and cancel_event.is_set():
            executor.shutdown(wait=True, cancel_futures=True)
        else:
            executor.shutdown(wait=True)
        if shared_session is not None:
            shared_session.close()


def check_tokens_batch(
    lines,
    *,
    max_workers=250,
    check_read_mail=False,
    cancel_event=None,
    on_result=None,
    cancel_hook_register=None,
):
    """Chạy kiểm tra danh sách token tốc độ cao (aiohttp async khi dùng endpoint mặc định)."""
    if not lines:
        return
    can_use_async = (
        read_email.refresh_oauth_token is _ORIG_REFRESH_OAUTH_TOKEN
        and (not check_read_mail or read_email.read_oauth_mail is _ORIG_READ_OAUTH_MAIL)
    )
    if can_use_async:
        _check_batch_async(
            lines,
            max_workers=max_workers,
            check_read_mail=check_read_mail,
            cancel_event=cancel_event,
            on_result=on_result,
            cancel_hook_register=cancel_hook_register,
        )
        return
    _check_batch_threaded(
        lines,
        max_workers=max_workers,
        check_read_mail=check_read_mail,
        cancel_event=cancel_event,
        on_result=on_result,
    )


PALETTE = {
    "bg_window": ("#F1F5F9", "#0B1117"),
    "bg_card": ("#FFFFFF", "#131B24"),
    "bg_input": ("#F8FAFC", "#0D131A"),
    "border": ("#CBD5E1", "#243040"),
    "text_primary": ("#0F172A", "#E6EDF3"),
    "text_muted": ("#64748B", "#8B98A8"),
    "primary": ("#2563EB", "#3B82F6"),
    "primary_hover": ("#1D4ED8", "#2563EB"),
    "secondary": ("#E2E8F0", "#1F2937"),
    "secondary_hover": ("#CBD5E1", "#2D3B4E"),
    "danger": ("#DC2626", "#EF4444"),
    "danger_hover": ("#B91C1C", "#DC2626"),
    "neutral_badge_bg": ("#E2E8F0", "#1E293B"),
    "neutral_badge_fg": ("#334155", "#CBD5E1"),
    "neutral_badge_border": ("#CBD5E1", "#334155"),
    "die_accent": ("#DC2626", "#EF4444"),
    "die_badge_bg": ("#FEE2E2", "#2D161A"),
    "die_badge_fg": ("#B91C1C", "#F87171"),
    "die_badge_border": ("#FECACA", "#6E2832"),
    "live_accent": ("#059669", "#10B981"),
    "live_badge_bg": ("#D1FAE5", "#112E24"),
    "live_badge_fg": ("#047857", "#34D399"),
    "live_badge_border": ("#A7F3D0", "#1E5642"),
    "error_accent": ("#D97706", "#F59E0B"),
    "error_badge_bg": ("#FEF3C7", "#2E2311"),
    "error_badge_fg": ("#B45309", "#FBBF24"),
    "error_badge_border": ("#FDE68A", "#684C1B"),
}

FONT_TITLE = ("Segoe UI", 18, "bold")
FONT_SUBTITLE = ("Segoe UI", 12)
FONT_SECTION = ("Segoe UI", 13, "bold")
FONT_UI = ("Segoe UI", 12)
FONT_UI_BOLD = ("Segoe UI", 12, "bold")
FONT_BADGE = ("Segoe UI", 11, "bold")
FONT_MONO = ("Consolas", 12)


def _make_badge(
    parent,
    textvariable_or_text,
    bg_color,
    text_color,
    *,
    is_var=False,
    border_color=None,
):
    pill = ctk.CTkFrame(
        parent,
        fg_color=bg_color,
        border_width=1 if border_color else 0,
        border_color=border_color or bg_color,
        corner_radius=12,
    )
    kwargs = {"textvariable": textvariable_or_text} if is_var else {"text": textvariable_or_text}
    label = ctk.CTkLabel(
        pill,
        fg_color="transparent",
        text_color=text_color,
        font=FONT_BADGE,
        **kwargs,
    )
    label.pack(padx=11, pady=2)
    return pill, label


def _make_input_card(parent, title, on_paste, on_clear):
    card = ctk.CTkFrame(
        parent,
        fg_color=PALETTE["bg_card"],
        border_width=1,
        border_color=PALETTE["border"],
        corner_radius=12,
    )
    card.columnconfigure(0, weight=1)
    card.rowconfigure(1, weight=1)

    header = ctk.CTkFrame(card, fg_color="transparent")
    header.grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 6))
    header.columnconfigure(1, weight=1)

    ctk.CTkLabel(
        header, text=title, font=FONT_SECTION, text_color=PALETTE["text_primary"]
    ).grid(row=0, column=0, sticky="w")

    input_count = ctk.StringVar(value="0 dòng")
    count_pill, _ = _make_badge(
        header,
        input_count,
        PALETTE["bg_input"],
        PALETTE["text_primary"],
        is_var=True,
        border_color=PALETTE["border"],
    )
    count_pill.grid(row=0, column=1, sticky="w", padx=(10, 0))

    btns = ctk.CTkFrame(header, fg_color="transparent")
    btns.grid(row=0, column=2, sticky="e")
    ctk.CTkButton(
        btns,
        text="Dán",
        width=76,
        height=32,
        corner_radius=8,
        border_width=1,
        border_color=PALETTE["border"],
        font=FONT_UI_BOLD,
        fg_color=PALETTE["bg_input"],
        hover_color=PALETTE["secondary_hover"],
        text_color=PALETTE["text_primary"],
        command=on_paste,
    ).pack(side="left", padx=(0, 6))
    ctk.CTkButton(
        btns,
        text="Xóa",
        width=76,
        height=32,
        corner_radius=8,
        border_width=1,
        border_color=PALETTE["border"],
        font=FONT_UI_BOLD,
        fg_color=PALETTE["bg_input"],
        hover_color=PALETTE["secondary_hover"],
        text_color=PALETTE["text_primary"],
        command=on_clear,
    ).pack(side="left")

    textbox = ctk.CTkTextbox(
        card,
        wrap="none",
        height=145,
        corner_radius=8,
        border_width=1,
        border_color=PALETTE["border"],
        fg_color=PALETTE["bg_input"],
        text_color=PALETTE["text_primary"],
        font=FONT_MONO,
        undo=True,
    )
    textbox.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 12))
    textbox.input_count = input_count

    def update_count(_event=None):
        if textbox.edit_modified():
            count = sum(bool(line.strip()) for line in textbox.get("1.0", "end-1c").splitlines())
            input_count.set(f"{count:,} dòng")
            textbox.edit_modified(False)

    textbox.bind("<<Modified>>", update_count, add="+")
    textbox.edit_modified(False)
    return card, textbox


def _make_result_panel(
    parent,
    column,
    title,
    on_copy,
    *,
    accent_color,
    badge_bg,
    badge_fg,
    badge_border=None,
    initial_badge="0 dòng",
    padx=(0, 0),
):
    card = ctk.CTkFrame(
        parent,
        fg_color=PALETTE["bg_card"],
        border_width=1,
        border_color=PALETTE["border"],
        corner_radius=12,
    )
    card.grid(row=0, column=column, sticky="nsew", padx=padx)
    card.columnconfigure(0, weight=1)
    card.rowconfigure(2, weight=1)

    header = ctk.CTkFrame(card, fg_color="transparent")
    header.grid(row=0, column=0, sticky="ew", padx=14, pady=(11, 9))
    header.columnconfigure(2, weight=1)

    accent_bar = ctk.CTkFrame(header, width=4, height=18, corner_radius=2, fg_color=accent_color)
    accent_bar.grid(row=0, column=0, padx=(0, 9))

    ctk.CTkLabel(
        header, text=title, font=FONT_SECTION, text_color=PALETTE["text_primary"]
    ).grid(row=0, column=1, sticky="w")

    count = ctk.StringVar(value=initial_badge)
    ctk.CTkLabel(
        header, textvariable=count, font=("Segoe UI", 18, "bold"),
        text_color=PALETTE["text_primary"],
    ).grid(row=1, column=0, columnspan=3, sticky="w", pady=(4, 0))

    ctk.CTkFrame(card, height=1, fg_color=PALETTE["border"]).grid(
        row=1, column=0, sticky="ew", padx=12
    )

    textbox = ctk.CTkTextbox(
        card,
        wrap="none",
        height=200,
        corner_radius=8,
        border_width=1,
        border_color=PALETTE["border"],
        fg_color=PALETTE["bg_input"],
        text_color=PALETTE["text_primary"],
        font=FONT_MONO,
        state="disabled",
    )
    textbox.grid(row=2, column=0, sticky="nsew", padx=12, pady=(10, 12))

    ctk.CTkButton(
        header,
        text="Sao chép",
        width=86,
        height=32,
        corner_radius=8,
        border_width=1,
        border_color=PALETTE["border"],
        font=FONT_UI_BOLD,
        fg_color=PALETTE["bg_input"],
        hover_color=PALETTE["secondary_hover"],
        text_color=PALETTE["text_primary"],
        command=lambda: on_copy(textbox),
    ).grid(row=0, column=3, sticky="e")

    return card, textbox, count


def _set_text_lines(widget, counter, lines):
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    if lines:
        widget.insert("1.0", "\n".join(lines))
    widget.configure(state="disabled")
    if counter is not None:
        counter.set(f"{len(lines):,} dòng")


def _append_text_lines(widget, counter, existing_count, new_lines):
    if not new_lines:
        return existing_count
    prefix = "\n" if existing_count > 0 else ""
    widget.configure(state="normal")
    widget.insert("end", prefix + "\n".join(new_lines))
    widget.configure(state="disabled")
    new_total = existing_count + len(new_lines)
    if counter is not None:
        counter.set(f"{new_total:,} dòng")
    return new_total


def _copy_widget_lines(widget, status_var):
    text = widget.get("1.0", "end-1c")
    if not text:
        status_var.set("Danh sách này đang trống.")
        return
    widget.clipboard_clear()
    widget.clipboard_append(text)
    status_var.set(f"Đã sao chép {len(text.splitlines())} dòng.")


def _paste_into_textbox(textbox, status_var):
    try:
        clip = textbox.clipboard_get()
    except tk.TclError:
        status_var.set("Clipboard đang trống.")
        return
    if not clip:
        status_var.set("Clipboard đang trống.")
        return
    textbox.edit_separator()
    textbox.delete("1.0", "end")
    textbox.insert("1.0", clip)
    lines = [line for line in clip.splitlines() if line.strip()]
    status_var.set(f"Đã dán {len(lines)} dòng.")


class FilterTab(ctk.CTkFrame):
    """Tab lọc danh sách theo email trùng tên trước @ và @fviainboxes.com."""

    def __init__(self, parent):
        super().__init__(parent, fg_color="transparent")
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        self.rowconfigure(2, weight=2)

        self.status = ctk.StringVar(value="Sẵn sàng")

        input_card, self.source = _make_input_card(
            self,
            "Danh sách đầu vào",
            lambda: _paste_into_textbox(self.source, self.status),
            self.clear_all,
        )
        input_card.grid(row=0, column=0, sticky="nsew", padx=8, pady=(8, 8))

        actions = ctk.CTkFrame(self, fg_color="transparent")
        actions.grid(row=1, column=0, sticky="ew", padx=8, pady=(0, 8))
        actions.columnconfigure(1, weight=1)

        ctk.CTkButton(
            actions,
            text="Lọc danh sách",
            width=150,
            height=38,
            corner_radius=8,
            font=FONT_UI_BOLD,
            text_color="#FFFFFF",
            fg_color=PALETTE["primary"],
            hover_color=PALETTE["primary_hover"],
            command=self.filter_lines,
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            actions,
            text="Tự động bỏ trùng và dòng trống\nKhớp: cùng tên trước @, email cuối thuộc @fviainboxes.com",
            font=FONT_UI,
            text_color=PALETTE["text_muted"],
            justify="left", anchor="w", wraplength=470,
        ).grid(row=0, column=1, sticky="w", padx=(16, 0))

        results = ctk.CTkFrame(self, fg_color="transparent")
        results.grid(row=2, column=0, sticky="nsew", padx=8, pady=(0, 8))
        results.columnconfigure((0, 1), weight=1, uniform="results")
        results.rowconfigure(0, weight=1)

        self.left_title = "Không khớp"
        self.right_title = "Khớp điều kiện"
        self.left_frame, self.left_text, self.left_count = _make_result_panel(
            results,
            0,
            self.left_title,
            self.copy_all,
            accent_color=PALETTE["text_muted"],
            badge_bg=PALETTE["neutral_badge_bg"],
            badge_fg=PALETTE["neutral_badge_fg"],
            badge_border=PALETTE["neutral_badge_border"],
            padx=(0, 6),
        )
        self.right_frame, self.right_text, self.right_count = _make_result_panel(
            results,
            1,
            self.right_title,
            self.copy_all,
            accent_color=PALETTE["live_accent"],
            badge_bg=PALETTE["live_badge_bg"],
            badge_fg=PALETTE["live_badge_fg"],
            badge_border=PALETTE["live_badge_border"],
            padx=(6, 0),
        )

        ctk.CTkLabel(
            self,
            textvariable=self.status,
            font=FONT_UI,
            text_color=PALETTE["text_muted"],
            anchor="w",
        ).grid(row=3, column=0, sticky="ew", padx=10, pady=(0, 6))

    def clear_all(self):
        self.source.edit_separator()
        self.source.delete("1.0", "end")
        _set_text_lines(self.left_text, self.left_count, [])
        _set_text_lines(self.right_text, self.right_count, [])
        self.status.set("Đã xóa dữ liệu tab Lọc.")

    def filter_lines(self):
        unique_lines, removed = dedupe_lines(self.source.get("1.0", "end-1c"))
        left, right = _partition_lines(unique_lines)
        if removed:
            self.source.edit_separator()
            self.source.delete("1.0", "end")
            self.source.insert("1.0", "\n".join(unique_lines))
        for widget, counter, lines in (
            (self.left_text, self.left_count, left),
            (self.right_text, self.right_count, right),
        ):
            _set_text_lines(widget, counter, lines)
        dedupe_note = f" (đã xóa {removed} trùng)" if removed else ""
        self.status.set(f"Đã lọc {len(left) + len(right)} dòng{dedupe_note}.")

    def copy_all(self, widget):
        _copy_widget_lines(widget, self.status)


_THOUSAND_COMMA_RE = re.compile(r"^\d{1,3}(?:,\d{3})+(?:\.\d+)?$")


def parse_money_input(raw):
    """Phân tích chuỗi tiền tệ không âm; trả về (giá_trị_hoặc_None, hợp_lệ)."""
    text = raw.strip()
    if not text:
        return None, True
    if _THOUSAND_COMMA_RE.match(text):
        normalized = text.replace(",", "")
    elif "," in text and "." not in text and text.count(",") == 1:
        normalized = text.replace(",", ".")
    else:
        normalized = text
    try:
        value = float(normalized)
    except ValueError:
        return None, False
    if not math.isfinite(value) or value < 0:
        return None, False
    return value, True


def format_money(value):
    """Định dạng số tiền với dấu phẩy ngăn cách hàng nghìn."""
    if abs(value - round(value)) < 1e-9:
        return f"{int(round(value)):,}"
    return f"{value:,.2f}".rstrip("0").rstrip(".")


def format_signed_money(value):
    """Định dạng số tiền kèm dấu +/- cho tổng lãi/lỗ."""
    if abs(value) < 1e-9:
        return "0"
    formatted = format_money(value)
    return f"+{formatted}" if value > 0 else formatted


def calculate_die_rate(counts):
    """Tính tỉ lệ die (%) trên tổng số token đã kiểm tra."""
    live = counts.get("live", 0)
    die = counts.get("die", 0)
    error = counts.get("error", 0)
    checked = live + die + error
    if checked <= 0:
        return 0.0
    return (die / checked) * 100.0


def calculate_profit_metrics(counts, cost_per_acc, sell_price):
    """Tính vốn, doanh thu và tổng lãi từ số lượng Live/Die/Lỗi và đơn giá."""
    if cost_per_acc is None and sell_price is None:
        return None
    live = counts.get("live", 0)
    die = counts.get("die", 0)
    error = counts.get("error", 0)
    checked = live + die + error
    total_cost = checked * (cost_per_acc or 0.0)
    total_revenue = live * (sell_price or 0.0)
    return {
        "checked": checked,
        "total_cost": total_cost,
        "total_revenue": total_revenue,
        "cost_per_live": total_cost / live if live > 0 and cost_per_acc is not None else None,
        "profit": total_revenue - total_cost,
    }


def format_token_summary(counts, profit_metrics=None):
    """Định dạng chuỗi thống kê Live/Die/Lỗi, tỉ lệ die và tổng lãi."""
    live = counts.get("live", 0)
    die = counts.get("die", 0)
    error = counts.get("error", 0)
    parts = [f"Live: {live:,}", f"Die: {die:,}"]
    if error:
        parts.append(f"Lỗi: {error:,}")
    parts.append(f"Tỉ lệ die: {calculate_die_rate(counts):.2f}%")
    if profit_metrics is not None:
        parts.append(f"Tổng lãi: {format_signed_money(profit_metrics['profit'])}")
    return " | ".join(parts)


class TokenCheckTab(ctk.CTkFrame):
    """Tab check token live/die độc lập dựa vào read_email.py."""

    def __init__(self, parent):
        super().__init__(parent, fg_color="transparent")
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        self.rowconfigure(4, weight=2)

        self._closing = False
        self._after_id = None
        self._cancel_event = None
        self._cancel_hook = None
        self._result_queue = queue.Queue()
        self._run_id = 0
        self._checking = False
        self._start_time = 0.0
        self._last_run_elapsed = None
        self._last_run_stopped = False
        self._removed_dupes = 0
        self._total_to_check = 0
        self._counts = {"live": 0, "die": 0, "error": 0}
        self._error_visible = False
        self._folder_mode = False
        self._folder_files = []  # list of (filename, cost_per_acc, [lines])
        self._folder_line_cost = {}  # line -> cost_per_acc
        self._folder_checked_cost = 0.0

        self.status = ctk.StringVar(value="Sẵn sàng")

        input_card, self.source = _make_input_card(
            self,
            "Danh sách cần check",
            lambda: _paste_into_textbox(self.source, self.status),
            self.clear_all,
        )
        input_card.grid(row=0, column=0, sticky="nsew", padx=8, pady=(8, 8))

        actions = ctk.CTkFrame(self, fg_color="transparent")
        actions.grid(row=1, column=0, sticky="ew", padx=8, pady=(0, 8))

        self.check_btn = ctk.CTkButton(
            actions,
            text="Check token",
            width=150,
            height=38,
            corner_radius=8,
            font=FONT_UI_BOLD,
            text_color="#FFFFFF",
            fg_color=PALETTE["primary"],
            hover_color=PALETTE["primary_hover"],
            command=self.start_token_check,
        )
        self.check_btn.pack(side="left")

        self.stop_btn = ctk.CTkButton(
            actions,
            text="Dừng",
            width=84,
            height=38,
            corner_radius=8,
            border_width=1,
            border_color=PALETTE["die_badge_border"],
            font=FONT_UI_BOLD,
            text_color=PALETTE["text_primary"],
            fg_color=PALETTE["die_badge_bg"],
            hover_color=PALETTE["secondary_hover"],
            command=self.stop_token_check,
            state="disabled",
        )
        self.stop_btn.pack(side="left", padx=(8, 0))

        self.folder_btn = ctk.CTkButton(
            actions,
            text="📁 Chọn thư mục",
            width=150,
            height=38,
            corner_radius=8,
            border_width=1,
            border_color=PALETTE["border"],
            font=FONT_UI_BOLD,
            text_color=PALETTE["text_primary"],
            fg_color=PALETTE["bg_input"],
            hover_color=PALETTE["secondary_hover"],
            command=self._load_folder,
        )
        self.folder_btn.pack(side="left", padx=(8, 0))

        self.check_mail_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            actions,
            text="Kiểm tra đọc thư (Graph)",
            variable=self.check_mail_var,
            font=FONT_UI,
            checkbox_width=20,
            checkbox_height=20,
            corner_radius=6,
            fg_color=PALETTE["primary"],
            hover_color=PALETTE["primary_hover"],
            text_color=PALETTE["text_primary"],
        ).pack(side="right")

        self.threads_var = ctk.StringVar(value="250")
        self.threads_entry = ctk.CTkEntry(
            actions,
            width=64,
            height=32,
            corner_radius=8,
            justify="center",
            font=FONT_UI_BOLD,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
            textvariable=self.threads_var,
        )
        self.threads_entry.pack(side="right", padx=(6, 14))
        ctk.CTkLabel(
            actions, text="Luồng (1-500):", font=FONT_UI, text_color=PALETTE["text_muted"]
        ).pack(side="right")

        finance_card = ctk.CTkFrame(
            self,
            fg_color=PALETTE["bg_card"],
            border_width=1,
            border_color=PALETTE["border"],
            corner_radius=10,
        )
        finance_card.grid(row=2, column=0, sticky="ew", padx=8, pady=(0, 8))

        finance_left = ctk.CTkFrame(finance_card, fg_color="transparent")
        finance_left.pack(fill="x", padx=12, pady=(10, 6))

        ctk.CTkFrame(
            finance_left, width=4, height=18, corner_radius=2, fg_color=PALETTE["primary"]
        ).pack(side="left", padx=(0, 8))
        ctk.CTkLabel(
            finance_left,
            text="Chi phí / acc đầu vào:",
            font=FONT_UI,
            text_color=PALETTE["text_muted"],
        ).pack(side="left")
        self.cost_entry = ctk.CTkEntry(
            finance_left,
            width=82,
            height=30,
            corner_radius=7,
            justify="center",
            font=FONT_UI_BOLD,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
            placeholder_text="VD: 20",
        )
        self.cost_entry.pack(side="left", padx=(6, 14))

        ctk.CTkLabel(
            finance_left,
            text="Giá bán / acc:",
            font=FONT_UI,
            text_color=PALETTE["text_muted"],
        ).pack(side="left")
        saved_price = "60"
        try:
            config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(config, dict):
                value, valid = parse_money_input(str(config.get("sell_price", "60")))
                if valid and value is not None:
                    saved_price = str(config.get("sell_price", "60"))
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            self.status.set(f"Không đọc được cấu hình giá bán: {exc}")
        self.price_var = ctk.StringVar(value=saved_price)
        self.price_entry = ctk.CTkEntry(
            finance_left,
            textvariable=self.price_var,
            width=82,
            height=30,
            corner_radius=7,
            justify="center",
            font=FONT_UI_BOLD,
            fg_color=PALETTE["bg_input"],
            border_color=PALETTE["border"],
            placeholder_text="VD: 60",
        )
        self.price_entry.pack(side="left", padx=(6, 0))
        self.price_var.trace_add("write", self._save_sell_price)

        for entry in (self.cost_entry, self.price_entry):
            entry.bind("<KeyRelease>", self._on_finance_changed)
            entry.bind("<FocusOut>", self._on_finance_changed)

        finance_right = ctk.CTkFrame(finance_card, fg_color="transparent")
        finance_right.pack(fill="x", padx=12, pady=(0, 6))
        finance_right.columnconfigure((0, 1, 2, 3), weight=1, uniform="finance")

        self.live_cost_text = ctk.StringVar(value="—")
        self.cost_badge_text = ctk.StringVar(value="—")
        self.revenue_badge_text = ctk.StringVar(value="—")
        self.profit_badge_text = ctk.StringVar(value="—")
        for column, (title, variable) in enumerate((
            ("Chi phí / acc Live", self.live_cost_text),
            ("Tổng vốn đã kiểm tra", self.cost_badge_text),
            ("Doanh thu dự kiến", self.revenue_badge_text),
            ("Lãi / lỗ dự kiến", self.profit_badge_text),
        )):
            tile = ctk.CTkFrame(
                finance_right,
                fg_color=PALETTE["bg_input"],
                border_width=1,
                border_color=PALETTE["primary"] if column == 0 else PALETTE["border"],
                corner_radius=8,
            )
            tile.grid(row=0, column=column, sticky="nsew", padx=(0 if column == 0 else 6, 0))
            ctk.CTkLabel(
                tile, text=title, font=FONT_UI, text_color=PALETTE["text_muted"],
            ).pack(anchor="w", padx=10, pady=(4, 0))
            label = ctk.CTkLabel(
                tile, textvariable=variable, font=("Segoe UI", 18, "bold"),
                text_color=PALETTE["text_primary"],
            )
            label.pack(anchor="w", padx=10, pady=(0, 4))
            if column == 3:
                self.profit_badge_pill, self.profit_badge_label = tile, label

        ctk.CTkLabel(
            finance_card,
            text="Chi phí / acc Live = tổng vốn đã kiểm tra ÷ số Live. Vốn gồm cả Die và Lỗi; chưa có Live hiển thị —.",
            font=("Segoe UI", 11), text_color=PALETTE["text_muted"],
            anchor="w", wraplength=700, justify="left",
        ).pack(fill="x", padx=12, pady=(0, 6))

        self.progress = ctk.CTkProgressBar(
            self,
            height=8,
            corner_radius=4,
            fg_color=PALETTE["neutral_badge_bg"],
            progress_color=PALETTE["live_accent"],
        )
        self.progress.set(0.0)
        self.progress.grid(row=3, column=0, sticky="ew", padx=8, pady=(0, 8))

        self.results = ctk.CTkFrame(self, fg_color="transparent")
        self.results.grid(row=4, column=0, sticky="nsew", padx=8, pady=(0, 8))
        self.results.columnconfigure((0, 1), weight=1, uniform="results")
        self.results.rowconfigure(0, weight=1)

        self.left_title = "Die"
        self.right_title = "Live"
        self.error_title = "Lỗi kiểm tra"

        self.left_frame, self.left_text, self.left_count = _make_result_panel(
            self.results,
            0,
            self.left_title,
            self.copy_all,
            accent_color=PALETTE["die_accent"],
            badge_bg=PALETTE["die_badge_bg"],
            badge_fg=PALETTE["die_badge_fg"],
            badge_border=PALETTE["die_badge_border"],
            initial_badge="0 • 0.00%",
            padx=(0, 6),
        )
        self.right_frame, self.right_text, self.right_count = _make_result_panel(
            self.results,
            1,
            self.right_title,
            self.copy_all,
            accent_color=PALETTE["live_accent"],
            badge_bg=PALETTE["live_badge_bg"],
            badge_fg=PALETTE["live_badge_fg"],
            badge_border=PALETTE["live_badge_border"],
            initial_badge="0 • 0.00%",
            padx=(6, 0),
        )
        self.error_frame, self.error_text, self.error_count = _make_result_panel(
            self.results,
            2,
            self.error_title,
            self.copy_all,
            accent_color=PALETTE["error_accent"],
            badge_bg=PALETTE["error_badge_bg"],
            badge_fg=PALETTE["error_badge_fg"],
            badge_border=PALETTE["error_badge_border"],
            initial_badge="0 • 0.00%",
            padx=(6, 0),
        )
        self.error_frame.grid_remove()

        ctk.CTkLabel(
            self,
            textvariable=self.status,
            font=FONT_UI,
            text_color=PALETTE["text_muted"],
            anchor="w",
        ).grid(row=5, column=0, sticky="ew", padx=10, pady=(0, 6))

    def _update_panel_badges(self):
        checked = self._counts["live"] + self._counts["die"] + self._counts["error"]
        for key, counter in (
            ("die", self.left_count),
            ("live", self.right_count),
            ("error", self.error_count),
        ):
            value = self._counts[key]
            pct = (value / checked * 100.0) if checked > 0 else 0.0
            counter.set(f"{value:,} • {pct:.2f}%")

    def _refresh_finance_metrics(self):
        price_val, price_ok = parse_money_input(self.price_entry.get())
        self.price_entry.configure(
            border_color=PALETTE["border"] if price_ok else PALETTE["danger"]
        )

        if self._folder_mode:
            # Folder mode: cost from filenames, not from cost_entry
            if not price_ok:
                self._set_finance_empty()
                return None
            total_cost = self._folder_checked_cost
            live = self._counts.get("live", 0)
            checked = live + self._counts.get("die", 0) + self._counts.get("error", 0)
            total_revenue = live * (price_val or 0.0)
            cost_per_live = total_cost / live if live > 0 else None
            profit = total_revenue - total_cost
            metrics = {
                "checked": checked,
                "total_cost": total_cost,
                "total_revenue": total_revenue,
                "cost_per_live": cost_per_live,
                "profit": profit,
            }
            self._apply_finance_display(metrics)
            return metrics

        cost_val, cost_ok = parse_money_input(self.cost_entry.get())
        self.cost_entry.configure(
            border_color=PALETTE["border"] if cost_ok else PALETTE["danger"]
        )

        metrics = (
            calculate_profit_metrics(self._counts, cost_val, price_val)
            if (cost_ok and price_ok)
            else None
        )
        if metrics is None:
            self._set_finance_empty()
            return None
        self._apply_finance_display(metrics)
        return metrics

    def _set_finance_empty(self):
        self.live_cost_text.set("—")
        self.cost_badge_text.set("—")
        self.revenue_badge_text.set("—")
        self.profit_badge_text.set("—")
        self.profit_badge_pill.configure(
            fg_color=PALETTE["neutral_badge_bg"],
            border_color=PALETTE["neutral_badge_border"],
        )
        self.profit_badge_label.configure(text_color=PALETTE["text_primary"])

    def _apply_finance_display(self, metrics):
        live_cost = metrics["cost_per_live"]
        self.live_cost_text.set(format_money(live_cost) if live_cost is not None else "—")
        self.cost_badge_text.set(format_money(metrics["total_cost"]))
        self.revenue_badge_text.set(format_money(metrics["total_revenue"]))
        profit = metrics["profit"]
        self.profit_badge_text.set(format_signed_money(profit))
        if profit > 1e-9:
            bg, fg, border = (
                PALETTE["live_badge_bg"],
                PALETTE["live_badge_fg"],
                PALETTE["live_badge_border"],
            )
        elif profit < -1e-9:
            bg, fg, border = (
                PALETTE["die_badge_bg"],
                PALETTE["die_badge_fg"],
                PALETTE["die_badge_border"],
            )
        else:
            bg, fg, border = (
                PALETTE["neutral_badge_bg"],
                PALETTE["neutral_badge_fg"],
                PALETTE["neutral_badge_border"],
            )
        self.profit_badge_pill.configure(fg_color=bg, border_color=border)
        self.profit_badge_label.configure(text_color=PALETTE["text_primary"])

    def _load_folder(self):
        if self._checking:
            return
        folder = tkfiledialog.askdirectory(title="Chọn thư mục chứa file token")
        if not folder:
            return
        folder_path = Path(folder)
        txt_files = sorted(folder_path.glob("*.txt"))
        if not txt_files:
            self.status.set(f"Không tìm thấy file .txt trong {folder}")
            return

        all_lines = []
        file_info = []  # (filename, cost_per_acc, line_count)
        warnings = []
        for fp in txt_files:
            parsed = parse_folder_filename(fp.name)
            if parsed is None:
                warnings.append(f"Bỏ qua {fp.name} (tên không đúng dạng số_giáđ_*.txt)")
                continue
            expected_qty, cost = parsed
            try:
                raw = fp.read_text(encoding="utf-8-sig", errors="replace")
            except OSError as exc:
                warnings.append(f"Lỗi đọc {fp.name}: {exc}")
                continue
            if "\x00" in raw:
                warnings.append(f"{fp.name}: đã bỏ {raw.count(chr(0))} ký tự NUL")
                raw = raw.replace("\x00", "")
            lines, _ = dedupe_lines(raw)
            if not lines:
                warnings.append(f"Bỏ qua {fp.name} (rỗng)")
                continue
            if len(lines) != expected_qty:
                warnings.append(f"{fp.name}: tên ghi {expected_qty} dòng, thực tế {len(lines)} dòng")
            file_info.append((fp.name, cost, lines))
            all_lines.extend(lines)

        if not all_lines:
            self.status.set("Không có dữ liệu hợp lệ trong thư mục.")
            return

        # Dedupe across files
        all_lines, cross_removed = dedupe_lines(all_lines)

        self._folder_mode = True
        self._folder_files = file_info
        line_cost = {}
        for _, cost, lines in file_info:
            for line in lines:
                line_cost.setdefault(line, cost)
        self._folder_line_cost = line_cost
        self._folder_checked_cost = 0.0
        self.source.edit_separator()
        self.source.delete("1.0", "end")
        self.source.insert("1.0", "\n".join(all_lines))
        # Disable cost entry in folder mode — cost from filenames
        self.cost_entry.configure(state="disabled")
        self.cost_entry.delete(0, "end")

        file_summary = ", ".join(f"{name} ({len(lines)} dòng × {cost}đ)" for name, cost, lines in file_info)
        warn_text = f" ⚠ {'; '.join(warnings)}" if warnings else ""
        cross_text = f" (xóa {cross_removed} trùng liên file)" if cross_removed else ""
        self.status.set(f"Đã tải {len(all_lines)} dòng từ {len(file_info)} file{cross_text}: {file_summary}{warn_text}")

    def _save_sell_price(self, *_args):
        raw = self.price_var.get().strip()
        value, valid = parse_money_input(raw)
        if not valid or value is None:
            return
        temp_path = CONFIG_PATH.with_suffix(".json.tmp")
        try:
            temp_path.write_text(json.dumps({"sell_price": raw}, ensure_ascii=False), encoding="utf-8")
            temp_path.replace(CONFIG_PATH)
        except OSError as exc:
            self.status.set(f"Không lưu được giá bán: {exc}")

    def _on_finance_changed(self, _event=None):
        metrics = self._refresh_finance_metrics()
        if not self._checking and self._last_run_elapsed is not None:
            self._set_finished_status(
                self._last_run_elapsed,
                stopped=self._last_run_stopped,
                profit_metrics=metrics,
            )

    def _set_finished_status(self, elapsed, *, stopped, profit_metrics):
        checked = self._counts["live"] + self._counts["die"] + self._counts["error"]
        prefix = "Đã dừng" if stopped else "Đã check xong"
        summary = format_token_summary(self._counts, profit_metrics)
        dedupe_note = (
            f" (đã xóa {self._removed_dupes} trùng)" if self._removed_dupes else ""
        )
        self.status.set(
            f"{prefix} {checked}/{self._total_to_check} ({elapsed:.2f}s) — {summary}{dedupe_note}"
        )

    def clear_all(self):
        if self._checking:
            return
        self.source.edit_separator()
        self.source.delete("1.0", "end")
        self._set_error_panel_visible(False)
        for result_widget, counter in (
            (self.left_text, self.left_count),
            (self.right_text, self.right_count),
            (self.error_text, self.error_count),
        ):
            _set_text_lines(result_widget, counter, [])
        self._counts = {"live": 0, "die": 0, "error": 0}
        self._total_to_check = 0
        self._removed_dupes = 0
        self._last_run_elapsed = None
        self._last_run_stopped = False
        self._folder_mode = False
        self._folder_files = []
        self._folder_line_cost = {}
        self._folder_checked_cost = 0.0
        self.cost_entry.configure(state="normal")
        self._update_panel_badges()
        self._refresh_finance_metrics()
        self.progress.set(0.0)
        self.status.set("Đã xóa dữ liệu tab Check.")

    def _set_error_panel_visible(self, visible):
        if visible == self._error_visible:
            return
        self._error_visible = visible
        if visible:
            self.right_frame.grid_configure(padx=(6, 6))
            self.results.columnconfigure(2, weight=1, uniform="results")
            self.error_frame.grid()
        else:
            self.error_frame.grid_remove()
            self.results.columnconfigure(2, weight=0, uniform="")
            self.right_frame.grid_configure(padx=(6, 0))

    def _set_running_state(self, running):
        self._checking = running
        self.check_btn.configure(state="disabled" if running else "normal")
        self.stop_btn.configure(state="normal" if running else "disabled")
        self.threads_entry.configure(state="disabled" if running else "normal")

    def _get_worker_count(self):
        try:
            count = int(self.threads_var.get().strip())
        except ValueError:
            count = 250
        count = max(1, min(500, count))
        self.threads_var.set(str(count))
        return count

    def _register_cancel_hook(self, hook):
        self._cancel_hook = hook

    def start_token_check(self):
        if self._checking:
            return
        lines, removed = dedupe_lines(self.source.get("1.0", "end-1c"))
        if not lines:
            self.status.set("Danh sách đầu vào đang trống.")
            return
        if removed:
            self.source.edit_separator()
            self.source.delete("1.0", "end")
            self.source.insert("1.0", "\n".join(lines))

        self._set_error_panel_visible(False)
        for result_widget, counter in (
            (self.left_text, self.left_count),
            (self.right_text, self.right_count),
            (self.error_text, self.error_count),
        ):
            _set_text_lines(result_widget, counter, [])

        self._run_id += 1
        run_id = self._run_id
        self._start_time = time.perf_counter()
        self._last_run_elapsed = None
        self._last_run_stopped = False
        self._removed_dupes = removed
        self._total_to_check = len(lines)
        self._counts = {"live": 0, "die": 0, "error": 0}
        self._folder_checked_cost = 0.0
        self._update_panel_badges()
        metrics = self._refresh_finance_metrics()
        cancel_event = threading.Event()
        self._cancel_event = cancel_event
        self._cancel_hook = None
        self._result_queue = queue.Queue()
        worker_count = self._get_worker_count()
        check_read_mail = bool(self.check_mail_var.get())

        self.progress.set(0.0)
        self._set_running_state(True)
        dedupe_note = f" (đã xóa {removed} trùng)" if removed else ""
        summary = format_token_summary(self._counts, metrics)
        self.status.set(f"Đang check: 0/{len(lines)} — {summary}{dedupe_note}")

        result_queue = self._result_queue

        def runner():
            try:
                check_tokens_batch(
                    lines,
                    max_workers=worker_count,
                    check_read_mail=check_read_mail,
                    cancel_event=cancel_event,
                    on_result=lambda status, line, detail: result_queue.put(
                        ("item", run_id, status, line, detail)
                    ),
                    cancel_hook_register=self._register_cancel_hook,
                )
            finally:
                result_queue.put(("done", run_id, cancel_event.is_set()))

        threading.Thread(target=runner, daemon=True).start()
        self._schedule_poll()

    def _schedule_poll(self):
        if not self._closing:
            self._after_id = self.after(40, self._poll_queue)

    def _poll_queue(self):
        self._after_id = None
        if self._closing:
            return

        batches = {"live": [], "die": [], "error": []}
        finished = None
        while True:
            try:
                event = self._result_queue.get_nowait()
            except queue.Empty:
                break
            kind = event[0]
            if event[1] != self._run_id:
                continue
            if kind == "item":
                _, _, status, line, _ = event
                if status in batches:
                    batches[status].append(line)
                    if self._folder_mode:
                        self._folder_checked_cost += self._folder_line_cost.get(line, 0.0)
            elif kind == "done":
                finished = event[2]

        if batches["die"]:
            self._counts["die"] = _append_text_lines(
                self.left_text, self.left_count, self._counts["die"], batches["die"]
            )
        if batches["live"]:
            self._counts["live"] = _append_text_lines(
                self.right_text, self.right_count, self._counts["live"], batches["live"]
            )
        if batches["error"]:
            self._set_error_panel_visible(True)
            self._counts["error"] = _append_text_lines(
                self.error_text, self.error_count, self._counts["error"], batches["error"]
            )
        if batches["die"] or batches["live"] or batches["error"]:
            self._update_panel_badges()

        checked = self._counts["live"] + self._counts["die"] + self._counts["error"]
        if self._total_to_check > 0:
            self.progress.set(min(1.0, checked / self._total_to_check))
        metrics = self._refresh_finance_metrics()
        summary = format_token_summary(self._counts, metrics)
        dedupe_note = f" (đã xóa {self._removed_dupes} trùng)" if self._removed_dupes else ""

        if finished is not None:
            elapsed = time.perf_counter() - self._start_time
            self._last_run_elapsed = elapsed
            self._last_run_stopped = finished
            self._set_running_state(False)
            self._cancel_event = None
            self._cancel_hook = None
            self._set_finished_status(elapsed, stopped=finished, profit_metrics=metrics)
            return

        if self._cancel_event is not None and self._cancel_event.is_set():
            self.status.set(f"Đang dừng ({checked}/{self._total_to_check}) — {summary}{dedupe_note}")
        else:
            self.status.set(f"Đang check: {checked}/{self._total_to_check} — {summary}{dedupe_note}")
        self._schedule_poll()

    def stop_token_check(self):
        if self._cancel_event is not None:
            self._cancel_event.set()
            hook = self._cancel_hook
            if hook is not None:
                hook()
            self.stop_btn.configure(state="disabled")
            self.status.set("Đang dừng kiểm tra...")

    def copy_all(self, widget):
        _copy_widget_lines(widget, self.status)

    def shutdown(self):
        self._closing = True
        if self._cancel_event is not None:
            self._cancel_event.set()
        hook = self._cancel_hook
        if hook is not None:
            hook()
        if self._after_id is not None:
            try:
                self.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None


class EmailFilter(ctk.CTk):
    def __init__(self):
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        super().__init__()
        self.title("Lọc Email & Check Token")
        self.geometry("1200x780")
        self.minsize(840, 560)
        self.configure(fg_color=PALETTE["bg_window"])
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=18, pady=(14, 4))
        header.columnconfigure(0, weight=1)

        title_box = ctk.CTkFrame(header, fg_color="transparent")
        title_box.grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(
            title_box,
            text="Lọc Email & Check Token",
            font=FONT_TITLE,
            text_color=PALETTE["text_primary"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            title_box,
            text="Microsoft OAuth2 • Auto xóa trùng • Async tốc độ cao",
            font=FONT_SUBTITLE,
            text_color=PALETTE["text_muted"],
        ).pack(anchor="w")

        self.theme_switch = ctk.CTkSegmentedButton(
            header,
            values=["Tối", "Sáng"],
            width=132,
            height=34,
            corner_radius=8,
            font=FONT_UI_BOLD,
            fg_color=PALETTE["border"],
            selected_color=PALETTE["primary"],
            selected_hover_color=PALETTE["primary_hover"],
            unselected_color=PALETTE["bg_card"],
            unselected_hover_color=PALETTE["secondary_hover"],
            text_color=("#0F172A", "#FFFFFF"),
            command=self._set_theme,
        )
        self.theme_switch.set("Tối")
        self.theme_switch.grid(row=0, column=1, sticky="e")

        self.notebook = ctk.CTkTabview(
            self,
            corner_radius=12,
            border_width=1,
            border_color=PALETTE["border"],
            fg_color=PALETTE["bg_window"],
            anchor="nw",
            segmented_button_fg_color=PALETTE["border"],
            segmented_button_selected_color=PALETTE["primary"],
            segmented_button_selected_hover_color=PALETTE["primary_hover"],
            segmented_button_unselected_color=PALETTE["bg_card"],
            segmented_button_unselected_hover_color=PALETTE["secondary_hover"],
            text_color=("#0F172A", "#FFFFFF"),
        )
        self.notebook.grid(row=1, column=0, sticky="nsew", padx=16, pady=(4, 14))

        filter_container = self.notebook.add("Lọc email")
        check_container = self.notebook.add("Check token")
        self.notebook._segmented_button.configure(font=FONT_UI_BOLD, height=36, corner_radius=8)
        for container in (filter_container, check_container):
            container.columnconfigure(0, weight=1)
            container.rowconfigure(0, weight=1)

        self.filter_tab = FilterTab(filter_container)
        self.filter_tab.grid(row=0, column=0, sticky="nsew")

        self.check_tab = TokenCheckTab(check_container)
        self.check_tab.grid(row=0, column=0, sticky="nsew")

        self._closing = False
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    def _set_theme(self, choice):
        ctk.set_appearance_mode("dark" if choice == "Tối" else "light")

    def on_close(self):
        self._closing = True
        self.check_tab.shutdown()
        self.destroy()


if __name__ == "__main__":
    EmailFilter().mainloop()
