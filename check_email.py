"""Async OAuth checker with an optional customtkinter desktop interface."""

import asyncio
import collections
import json
import math
import queue
import re
import ssl
import threading
try:
    import tkinter as tk
except ImportError:
    tk = None
import urllib.parse

import aiohttp
from yarl import URL
try:
    import customtkinter as ctk
except ImportError:
    ctk = None


TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"


TOKEN_SCOPE = "https://graph.microsoft.com/.default"


GRAPH_INBOX_URL = "https://graph.microsoft.com/v1.0/me/mailFolders/Inbox/messages?$select=id&$top=1"


FORM_HEADERS = {"Content-Type": "application/x-www-form-urlencoded"}


TRANSIENT_STATUS_CODES = {429, 500, 502, 503, 504}


TRANSIENT_OAUTH_ERRORS = {"temporarily_unavailable", "server_error"}


_SSL_CONTEXT = None


def _get_ssl_context():
    global _SSL_CONTEXT
    if _SSL_CONTEXT is None:
        _SSL_CONTEXT = ssl.create_default_context()
    return _SSL_CONTEXT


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


_LINE_PRICE_RE = re.compile(r"^(\d+(?:[.,]\d+)?)\s*([đd])?$", re.IGNORECASE)


def split_line_price(line):
    """Tách |giá ở cuối dòng nếu có (VD: |6.5, |6.5đ, |6.5d, |7). Trả về (fields, price)."""
    fields = [part.strip() for part in line.split("|")]
    if len(fields) < 5:
        return fields, None
    match = _LINE_PRICE_RE.fullmatch(fields[-1])
    if not match:
        return fields, None
    num_str, suffix = match.group(1), match.group(2)
    # Số nguyên >= 8 chữ số không có hậu tố đ/d là Unix timestamp, không phải giá.
    if suffix is None and num_str.isdigit() and len(num_str) >= 8:
        return fields, None
    try:
        price = float(num_str.replace(",", "."))
    except ValueError:
        return fields, None
    if not math.isfinite(price) or price < 0:
        return fields, None
    fields.pop()
    return fields, price


def split_line_timestamp(line):
    fields, _ = split_line_price(line)
    timestamp = None
    if len(fields) >= 5 and re.fullmatch(r"[0-9]{8,}", fields[-1]):
        timestamp = fields.pop()
    return fields, timestamp


def parse_token_line(line):
    """Trích xuất token từ 4/5 trường, cho phép thêm Unix time cuối dòng."""
    fields, _ = split_line_timestamp(line)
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


def _parse_json_bytes(raw):
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _batch_request_options(urls):
    """Resolve system proxy/netrc once per endpoint, not on every token request."""
    options = {}
    netrc = aiohttp.helpers.netrc_from_env()
    for raw_url in dict.fromkeys(urls):
        url = URL(raw_url)
        settings = {}
        try:
            proxy, proxy_auth = aiohttp.helpers.get_env_proxy_for_url(url)
            settings.update(proxy=proxy, proxy_auth=proxy_auth)
        except LookupError:
            pass
        if url.host:
            try:
                settings['auth'] = aiohttp.helpers.basicauth_from_netrc(netrc, url.host)
            except LookupError:
                pass
        options[raw_url] = settings
    return options


def _classify_token_response(status_code, payload):
    if status_code == 200 and isinstance(payload, dict) and payload.get("access_token"):
        return "live", "", payload["access_token"]

    raw_error = payload.get("error", "") if isinstance(payload, dict) else ""
    oauth_error = raw_error if isinstance(raw_error, str) else ""
    is_transient = (
        status_code in TRANSIENT_STATUS_CODES
        or oauth_error in TRANSIENT_OAUTH_ERRORS
        or (not isinstance(payload, dict) and (status_code == 200 or status_code >= 500))
    )
    if is_transient:
        return "retry", oauth_error or f"HTTP {status_code}", None
    try:
        codes = {int(code) for code in ((payload.get("error_codes") or []) if isinstance(payload, dict) else [])}
    except (TypeError, ValueError):
        codes = set()
    description = str(payload.get("error_description") or "").lower() if isinstance(payload, dict) else ""
    if codes & {50057} or "user account is disabled" in description:
        return "die", oauth_error or f"HTTP {status_code}", None
    return "unknown", oauth_error or f"HTTP {status_code}", None


async def _async_check_one(
    session,
    line,
    *,
    check_read_mail,
    async_cancel,
    max_retries=1,
    token_url=TOKEN_URL,
    graph_inbox_url=GRAPH_INBOX_URL,
    request_options=None,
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
            async with session.post(token_url, data=form_body, headers=FORM_HEADERS,
                                    **(request_options or {}).get(token_url, {})) as resp:
                resp_status = resp.status
                retry_after = resp.headers.get("Retry-After")
                raw = await resp.read()
            payload = _parse_json_bytes(raw)
            outcome, detail, access_token = _classify_token_response(resp_status, payload)

            if outcome == "live" and check_read_mail:
                async with session.get(
                    graph_inbox_url,
                    headers={"Authorization": f"Bearer {access_token}"},
                    **{key: value for key, value in (request_options or {}).get(graph_inbox_url, {}).items() if key != 'auth'},
                ) as gresp:
                    resp_status = gresp.status
                    retry_after = gresp.headers.get("Retry-After")
                    graw = await gresp.read()
                gpayload = _parse_json_bytes(graw)
                if resp_status == 401:
                    return "unknown", "Microsoft từ chối access token đọc thư."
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


def check_oauth2_accounts_headless(lines, *, max_workers=80, on_result=None, deadline_seconds=30.0):
    """Headless API adapter returning status by original line index."""
    indexed = list(enumerate(lines))
    by_line = collections.defaultdict(collections.deque)
    for index, line in indexed:
        by_line[line].append(index)
    results = {index: "unknown" for index, _ in indexed}
    def receive(status, line, detail):
        indices = by_line.get(line)
        if not indices:
            return
        index = indices.popleft()
        results[index] = status if status in {"live", "die"} else "unknown"
        if on_result is not None:
            on_result(index, results[index], detail)
    check_tokens_batch([line for _, line in indexed], max_workers=max_workers, check_read_mail=False, on_result=receive, deadline_seconds=deadline_seconds)
    return results


def check_tokens_batch(
    lines,
    *,
    max_workers=250,
    check_read_mail=False,
    cancel_event=None,
    on_result=None,
    cancel_hook_register=None,
    token_url=TOKEN_URL,
    graph_inbox_url=GRAPH_INBOX_URL,
    deadline_seconds=None,
):
    concurrency = max(1, min(int(max_workers), 500, max(1, len(lines))))
    if deadline_seconds is not None and deadline_seconds <= 0:
        return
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
            # Hundreds of TLS handshakes share the event loop; avoid timing out
            # healthy sockets during the initial 500-connection burst.
            timeout = (aiohttp.ClientTimeout(total=12, sock_connect=8, sock_read=8)
                       if concurrency > 250 else aiohttp.ClientTimeout(total=5, sock_connect=2.5, sock_read=4))
            request_options = _batch_request_options(
                [token_url, graph_inbox_url] if check_read_mail else [token_url])
            it = iter(lines)

            async with aiohttp.ClientSession(
                connector=connector,
                cookie_jar=aiohttp.DummyCookieJar(),
                timeout=timeout,
                trust_env=False,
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
                            request_options=request_options,
                        )
                        if status != "cancelled" and not async_cancel.is_set() and on_result is not None:
                            on_result(status, line, detail)

                tasks = [asyncio.create_task(worker()) for _ in range(concurrency)]
                if cancel_event is not None and cancel_event.is_set():
                    trigger_cancel()
                try:
                    await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=deadline_seconds)
                except asyncio.TimeoutError:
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
    compact=False,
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
    header.grid(row=0, column=0, sticky="ew", padx=8 if compact else 14, pady=(5, 3) if compact else (11, 9))
    header.columnconfigure(2, weight=1)

    accent_bar = ctk.CTkFrame(header, width=4, height=18, corner_radius=2, fg_color=accent_color)
    accent_bar.grid(row=0, column=0, padx=(0, 9))

    ctk.CTkLabel(
        header, text=title, font=FONT_SECTION, text_color=PALETTE["text_primary"]
    ).grid(row=0, column=1, sticky="w")

    count = ctk.StringVar(value=initial_badge)
    ctk.CTkLabel(
        header, textvariable=count, font=("Segoe UI", 13 if compact else 18, "bold"),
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
    textbox.grid(row=2, column=0, sticky="nsew", padx=8 if compact else 12,
                 pady=(3, 5) if compact else (10, 12))

    ctk.CTkButton(
        header,
        text="Copy" if compact else "Sao chép",
        width=54 if compact else 86,
        height=26 if compact else 32,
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


class CheckEmail(ctk.CTk if ctk is not None else object):
    def __init__(self):
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        super().__init__()
        self.title("Check Token — Live / Die")
        self.geometry("1100x720")
        self.minsize(800, 560)
        self.configure(fg_color=PALETTE["bg_window"])
        self.columnconfigure(0, weight=1)
        self.rowconfigure(0, weight=1)
        self.rowconfigure(2, weight=2)
        self._checking = False
        self._cancel = threading.Event()
        self._queue = queue.Queue()
        self._counts = {"live": 0, "die": 0, "error": 0}
        self._total = 0
        self.status = ctk.StringVar(value="Sẵn sàng")

        card, self.source = _make_input_card(
            self, "Danh sách cần check",
            lambda: _paste_into_textbox(self.source, self.status), self.clear_all,
        )
        card.grid(row=0, column=0, sticky="nsew", padx=12, pady=12)
        actions = ctk.CTkFrame(self, fg_color="transparent")
        actions.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 12))
        self.check_btn = ctk.CTkButton(
            actions, text="Check token", command=self.start_check, font=FONT_UI_BOLD,
        )
        self.check_btn.pack(side="left")
        self.stop_btn = ctk.CTkButton(
            actions, text="Dừng", width=80, command=self.stop_check, state="disabled",
        )
        self.stop_btn.pack(side="left", padx=8)
        ctk.CTkLabel(actions, text="Luồng (1–500):", font=FONT_UI).pack(side="left")
        self.threads = ctk.CTkEntry(actions, width=65)
        self.threads.insert(0, "250")
        self.threads.pack(side="left", padx=8)
        self.check_mail = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            actions, text="Kiểm tra đọc thư (Graph)", variable=self.check_mail,
        ).pack(side="right")

        results = ctk.CTkFrame(self, fg_color="transparent")
        results.grid(row=2, column=0, sticky="nsew", padx=12, pady=(0, 12))
        results.columnconfigure((0, 1), weight=1, uniform="results")
        results.rowconfigure(0, weight=1)
        self.panels = {}
        for column, status in enumerate(("live", "die")):
            self.panels[status] = _make_result_panel(
                results, column, status.title(),
                lambda widget: _copy_widget_lines(widget, self.status),
                accent_color=PALETTE[f"{status}_accent"],
                badge_bg=PALETTE[f"{status}_badge_bg"],
                badge_fg=PALETTE[f"{status}_badge_fg"],
                padx=(0, 6) if column == 0 else (6, 0),
            )
        ctk.CTkLabel(
            self, textvariable=self.status, font=FONT_UI, anchor="w",
            wraplength=1000,
        ).grid(row=3, column=0, sticky="ew", padx=12, pady=(0, 8))
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self._after_id = self.after(100, self._poll_results)

    def clear_all(self):
        if self._checking:
            return
        self.source.edit_separator()
        self.source.delete("1.0", "end")
        for _, textbox, counter in self.panels.values():
            _set_text_lines(textbox, counter, [])
        self.status.set("Đã xóa dữ liệu.")

    def start_check(self):
        if self._checking:
            return
        lines, _ = dedupe_lines(self.source.get("1.0", "end-1c"))
        if not lines:
            self.status.set("Danh sách đầu vào đang trống.")
            return
        try:
            workers = int(self.threads.get().strip())
        except ValueError:
            workers = 0
        if not 1 <= workers <= 500:
            self.status.set("Số luồng phải là số nguyên từ 1 đến 500.")
            return
        for _, textbox, counter in self.panels.values():
            _set_text_lines(textbox, counter, [])
        self._counts = {"live": 0, "die": 0, "error": 0}
        self._total = len(lines)
        self._last_error = ""
        self._cancel = threading.Event()
        self._checking = True
        self.check_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status.set(f"Đang check {self._total:,} dòng...")
        threading.Thread(
            target=self._run_check,
            args=(lines, workers, bool(self.check_mail.get()), self._cancel),
            daemon=True,
        ).start()

    def _run_check(self, lines, workers, check_mail, cancel):
        try:
            check_tokens_batch(
                lines, max_workers=workers, check_read_mail=check_mail,
                cancel_event=cancel,
                on_result=lambda status, line, detail: self._queue.put((status, line, detail)),
            )
        except Exception as exc:
            self._queue.put(("failed", "", str(exc)))
        finally:
            self._queue.put(("done", "", ""))

    def _poll_results(self):
        batches = {"live": [], "die": []}
        done = False
        for _ in range(1000):
            try:
                status, line, detail = self._queue.get_nowait()
            except queue.Empty:
                break
            if status == "done":
                done = True
            elif status == "failed":
                self._last_error = detail
            elif status in self._counts:
                if status in batches:
                    batches[status].append(line)
                else:
                    self._counts[status] += 1
                    self._last_error = detail
        for status, lines in batches.items():
            _, textbox, counter = self.panels[status]
            self._counts[status] = _append_text_lines(
                textbox, counter, self._counts[status], lines,
            )
        if self._checking:
            prefix = ("Đã dừng" if self._cancel.is_set() else "Đã check xong") if done else "Đang check"
            counts = self._counts
            error = f" | Lỗi gần nhất: {self._last_error}" if self._last_error else ""
            self.status.set(
                f"{prefix} {sum(counts.values()):,}/{self._total:,}"
                f" | Live: {counts['live']:,} | Die: {counts['die']:,}"
                f" | Lỗi: {counts['error']:,}{error}"
            )
        if done:
            self._checking = False
            self.check_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")
        self._after_id = self.after(100, self._poll_results)

    def stop_check(self):
        if self._checking:
            self._cancel.set()
            self.stop_btn.configure(state="disabled")
            self.status.set("Đang dừng, chờ yêu cầu đang chạy hoàn tất...")

    def on_close(self):
        self._cancel.set()
        self.after_cancel(self._after_id)
        self.destroy()


if __name__ == "__main__":
    CheckEmail().mainloop()
