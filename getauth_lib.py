#!/usr/bin/env python3
"""MSA OTC login from get_auth1.har — Outlook Web OAuth with PKCE."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import sys
import time
import uuid
from contextlib import redirect_stdout
from email.utils import parsedate_to_datetime
from html import unescape
from urllib.parse import parse_qs, quote, unquote, urlencode, urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

CLIENT_ID = "9e5f94bc-e8a4-4e73-b8be-63364c29d753"
SCOPE = "offline_access https://graph.microsoft.com/Mail.Read"
REDIRECT = "https://localhost"
TOKEN_URL = "https://login.microsoftonline.com/consumers/oauth2/v2.0/token"
CODE_TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36"
)


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(32)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


def _default_non_vn_proxy() -> str:
    raw = (os.environ.get("GETAUTH_PROXY") or os.environ.get("REGHOT_PROXY") or os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or "").strip()
    if not raw:
        try:
            cfg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proxy_config.json")
            if os.path.isfile(cfg_path):
                with open(cfg_path, "r", encoding="utf-8") as f:
                    raw = (json.load(f).get("proxy") or "").strip()
        except Exception:
            pass
    if not raw:
        raw = "global.socksnode.com:9000:d2uxr779p2:tGeDPK73pi2ypFFw"
    sid = secrets.token_hex(4)
    raw = re.sub(r"-country-vn\b", "-country-nl", raw, flags=re.I)
    raw = re.sub(r"session-[A-Za-z0-9_]+", f"session-{sid}", raw)
    if "://" in raw:
        return raw
    m = re.match(r"^([^:]+):([^@]+)@([^:]+):(\d+)$", raw)
    if m:
        u, pw, h, p = m.groups()
        parts = [h, p, u, pw]
    else:
        parts = raw.split(":")
    if len(parts) == 4:
        h, p, u, pw = parts
        base_u = re.split(r"-(?:country|session|lifetime)-", u)[0]
        c_code = "nl"
        m_c = re.search(r"-country-([^-:]+)", u, re.I)
        if m_c and m_c.group(1).lower() not in ("", "all", "*", "auto", "vn"):
            c_code = m_c.group(1).lower()
        u_final = f"{base_u}-country-{c_code}-session-{sid}-lifetime-60"
        return f"http://{quote(u_final, safe='-._~')}:{quote(pw, safe='-._~')}@{h}:{p}"
    return f"http://{raw}"


def session() -> requests.Session:
    s = requests.Session()
    s.headers.update(
        {
            "User-Agent": UA,
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
        }
    )
    px = _default_non_vn_proxy()
    if px:
        s.proxies = {"http": px, "https": px}
    retry = Retry(total=3, backoff_factor=0.4, status_forcelist=(502, 503, 504))
    s.mount("https://", HTTPAdapter(max_retries=retry))
    return s


def parse_server_data(html: str) -> dict:
    m = re.search(r"(?:\bServerData|\$Config)\s*=\s*(\{)", html)
    if not m:
        raise RuntimeError("no ServerData or $Config assignment")
    try:
        return json.JSONDecoder().raw_decode(html[m.start(1):])[0]
    except json.JSONDecodeError as exc:
        raise RuntimeError("invalid ServerData or $Config JSON") from exc


def ppft_from_sd(sd: dict) -> str:
    tag = sd.get("sFT") or ""
    if tag and not tag.startswith("<"):
        return tag
    tag = sd.get("sFTTag") or ""
    m = re.search(r'value="([^"]+)"', tag)
    if not m:
        raise RuntimeError("no PPFT")
    return unescape(m.group(1))


def hidden_form(html: str) -> tuple[str, dict]:
    m = re.search(r'<form[^>]*action=["\']([^"\']+)["\']', html, re.I)
    if not m:
        raise RuntimeError("no form action")
    action = unescape(m.group(1))
    fields = {}
    for inp in re.finditer(r"<input[^>]*>", html, re.I):
        tag = inp.group(0)
        n = re.search(r'name=["\']([^"\']+)["\']', tag, re.I)
        if not n:
            continue
        v = re.search(r'value=["\']([^"\']*)["\']', tag, re.I)
        fields[unescape(n.group(1))] = unescape(v.group(1) if v else "")
    return action, fields


def _mail_get(s: requests.Session, url: str, **kw):
    last = None
    for attempt in range(4):
        try:
            response = s.get(url, timeout=30, **kw)
            if response.status_code in (429, 502, 503, 504):
                status = response.status_code
                delay = 10 * (2 ** attempt)
                retry_after = response.headers.get("Retry-After", "")
                if retry_after:
                    try:
                        delay = max(0, int(retry_after))
                    except ValueError:
                        try:
                            delay = max(0, parsedate_to_datetime(retry_after).timestamp() - time.time())
                        except (ValueError, TypeError, OverflowError):
                            pass
                response.close()
                if attempt == 3 or delay > 60:
                    raise RuntimeError(
                        f"Recovery mailbox {urlparse(url).hostname} unavailable/rate limited (HTTP {status}); "
                        f"wait {delay:.0f}s before retrying. "
                        "Reduce concurrent logins; no OTP resend."
                    )
                print(f"Mailbox HTTP {status}; waiting {delay:.0f}s before retrying read")
                time.sleep(max(1, delay))
                continue
            if response.status_code == 403 and urlparse(url).hostname == "fviainboxes.com":
                try:
                    error = response.json().get("error")
                except (ValueError, AttributeError):
                    error = None
                if error == "captcha_required":
                    raise RuntimeError(
                        "Recovery mailbox requires CAPTCHA verification at https://fviainboxes.com/. "
                        "Automatic mailbox access has no verified session; login stopped."
                    )
                raise RuntimeError("Recovery mailbox access denied (HTTP 403); check mailbox service authentication.")
            return response
        except requests.RequestException as e:
            last = e
            time.sleep(1.5)
    raise last


PAIR_PAT = re.compile(
    r"loadInboxClientSide\('([^']+)'\).*?subj_div_45g45gg\">([^<]+)",
    re.I | re.S,
)
BODY_PAT = re.compile(r"(?:single-use code is|security code|confirmation code|verification code|mã bảo mật|mã xác minh)\s*:\s*(\d{6})\b", re.I)


def _mail_session(recovery_email: str) -> tuple[requests.Session, str]:
    ms = session()
    # _mail_get owns mailbox retries; avoid multiplying requests in the adapter.
    ms.mount("https://", HTTPAdapter(max_retries=0))
    username, separator, domain = recovery_email.rpartition("@")
    if not separator or not username or not domain:
        raise RuntimeError("Invalid recovery email")
    if domain.lower() == "fviainboxes.com":
        token = os.environ.get("FVIA_TOKEN", "").strip()
        if not token:
            raise RuntimeError("Missing fviainboxes token; enter a token issued after website verification.")
        if "\r" in token or "\n" in token:
            raise RuntimeError("Invalid fviainboxes token")
        ms.headers.update({
            "Authorization": f"Bearer {token}",
            "Referer": "https://fviainboxes.com/",
        })
        ms.params.update({"username": username, "domain": domain.lower()})
        return ms, "https://fviainboxes.com/messages"
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,32}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", recovery_email):
        raise RuntimeError("Invalid generator.email address")
    ms.headers.update({"Referer": "https://generator.email/inbox8/", "Cache-Control": "no-cache"})
    page = _mail_get(ms, "https://generator.email/inbox8/")
    page.raise_for_status()
    match = re.search(r'url_inbox:\s*"(/inbox[0-9]+/)"', page.text)
    path = match.group(1) if match else "/inbox8/"
    select_generator_ctx(ms, f"{domain.lower()}/{username.lower()}/")
    return ms, "https://generator.email" + path


def select_generator_ctx(ms, context):
    for cookie in list(ms.cookies):
        if cookie.name == "inbox_ctx" and cookie.domain.lstrip(".") == "generator.email":
            ms.cookies.clear(cookie.domain, cookie.path, cookie.name)
    ms.cookies.set("inbox_ctx", quote(context, safe=""), domain=".generator.email", path="/", secure=True)


def generator_ctxs(ms, html):
    context = next((unquote(cookie.value) for cookie in ms.cookies
                    if cookie.name == "inbox_ctx" and cookie.domain.lstrip(".") == "generator.email"), "")
    mailbox = context.split("/")[:2]
    links = re.findall(r"loadInboxClientSide\(['\"]([^'\"]+)['\"]\)", unescape(html))
    current = re.search(r'cur_msg_id:\s*"([A-Za-z0-9_-]{1,128})"', html)
    if current:
        links.append("/".join(mailbox + [current.group(1)]))
    result = []
    for link in links:
        parts = unquote(link).strip("/").split("/")
        if (len(parts) == 3 and [part.lower() for part in parts[:2]] == mailbox
                and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", parts[2])
                and not parts[2].startswith("page_is_")):
            ctx = "/".join(parts)
            if ctx not in result:
                result.append(ctx)
    return result


def _otc_ctxs(html: str) -> list[str]:
    return [
        mid
        for mid, subj in PAIR_PAT.findall(html)
        if "single-use code" in subj.lower()
    ]


def _mail_ctxs(ms: requests.Session, inbox: str) -> list[str]:
    r = _mail_get(ms, inbox)
    r.raise_for_status()
    if urlparse(inbox).hostname == "fviainboxes.com":
        payload = r.json()
        messages = payload.get("result") if isinstance(payload, dict) else None
        if not isinstance(messages, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("id"), str)
            or not isinstance(item.get("subject"), str) for item in messages
        ):
            raise RuntimeError("Invalid mailbox messages response")
        return [item["id"] for item in messages if "single-use code" in item["subject"].lower()]
    return generator_ctxs(ms, r.text)


def _open_ctx(ms: requests.Session, inbox: str, ctx: str) -> str:
    if urlparse(inbox).hostname == "fviainboxes.com":
        r = _mail_get(ms, "https://fviainboxes.com/message", params={"id": ctx})
        r.raise_for_status()
        body = r.json()
        if not isinstance(body, str):
            raise RuntimeError("Invalid mailbox message response")
        return body
    select_generator_ctx(ms, ctx)
    response = _mail_get(ms, inbox)
    response.raise_for_status()
    return unescape(re.sub(r"<[^>]+>", " ", response.text))


def snapshot_ctxs(recovery_email: str) -> set[str]:
    ms, inbox = _mail_session(recovery_email)
    with ms:
        return set(_mail_ctxs(ms, inbox))


def latest_otc(recovery_email: str) -> str:
    ms, inbox = _mail_session(recovery_email)
    ctxs = _mail_ctxs(ms, inbox)
    if not ctxs:
        raise RuntimeError("no otc mail")
    html = _open_ctx(ms, inbox, ctxs[0])
    m = BODY_PAT.search(html)
    if not m:
        raise RuntimeError("otc body missing")
    print("otc_ctx", ctxs[0])
    return m.group(1)


def poll_otc(recovery_email: str, timeout: int = 60, seen_ctx: set | None = None) -> str:
    seen_ctx = seen_ctx or set()
    ms, inbox = _mail_session(recovery_email)
    deadline = time.time() + timeout
    while time.time() < deadline:
        for ctx in _mail_ctxs(ms, inbox):
            if ctx in seen_ctx:
                continue
            html = _open_ctx(ms, inbox, ctx)
            m = BODY_PAT.search(html)
            if m:
                print("otc_ctx", ctx)
                return m.group(1)
        time.sleep(3)
    raise RuntimeError("OTC timeout")


def check_password_response(response):
    html = response.text or ""
    if re.search(r"(?:\bServerData|\$Config)\s*=\s*\{", html):
        config = parse_server_data(html)
        if config.get("sErrTxt"):
            raise RuntimeError(f"Password login failed: {unescape(config['sErrTxt'])}")
    targets = [response.url or "", response.headers.get("Location") or ""]
    if re.search(r"<form", html, re.I):
        try:
            targets.append(hidden_form(html)[0])
        except RuntimeError:
            pass
    if any(any(marker in target.lower() for marker in (
        "/identity/confirm", "/proofs/", "/recover", "/abuse", "/accountlocked"
    )) for target in targets):
        raise RuntimeError("Microsoft requires additional verification/MFA; complete interactive sign-in")


def login(email: str, recovery_email: str, password: str = "", proxy: str | None = None) -> dict:
    s = session()
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
        s.verify = False

    verifier, challenge = pkce()
    nonce = secrets.token_hex(16)
    client_request_id = str(uuid.uuid4())
    msal_authorize = (
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?"
        + urlencode(
            {
                "client_id": CLIENT_ID,
                "scope": SCOPE,
                "redirect_uri": REDIRECT,
                "client-request-id": client_request_id,
                "response_mode": "fragment",
                "client_info": "1",
                "clidata": "1",
                "prompt": "select_account",
                "nonce": nonce,
                "state": "state",
                "claims": '{"access_token":{"xms_cc":{"values":["CP1"]}}}',
                "x-client-SKU": "msal.js.browser",
                "x-client-VER": "5.12.0",
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "cobrandid": "ab0455a0-8d03-46b9-b18b-df2f57b9e44c",
                "fl": "dob,flname,wld",
            }
        )
    )
    msal = s.get(msal_authorize, timeout=30)
    msal.raise_for_status()
    msal_cfg = parse_server_data(msal.text)
    if str(msal_cfg.get("stsErrorCode")) == "50168":
        reload_url = urljoin(msal.url, msal_cfg.get("urlPost") or "")
        endpoint = urlparse(reload_url)
        if (endpoint.scheme, endpoint.netloc, endpoint.path) != (
            "https", "login.microsoftonline.com", "/common/oauth2/v2.0/authorize"
        ) or parse_qs(endpoint.query).get("sso_reload") != ["True"]:
            raise RuntimeError("Unexpected SSO reload URL")
        msal = s.get(reload_url, timeout=30)
        msal.raise_for_status()
        msal_cfg = parse_server_data(msal.text)
    gct_url = msal_cfg.get("urlGetCredentialType") or "https://login.microsoftonline.com/common/GetCredentialType?mkt=en-US"
    gct = s.post(
        gct_url,
        json={
            "username": email,
            "isOtherIdpSupported": True,
            "checkPhones": False,
            "isRemoteNGCSupported": True,
            "isCookieBannerShown": False,
            "isFidoSupported": True,
            "originalRequest": msal_cfg.get("sCtx") or "",
            "country": msal_cfg.get("country") or "",
            "forceotclogin": False,
            "isExternalFederationDisallowed": False,
            "isRemoteConnectSupported": False,
            "federationFlags": 0,
            "isSignup": False,
            "flowToken": msal_cfg.get("sFT") or "",
            "isAccessPassSupported": True,
            "isQrCodePinSupported": True,
        },
        headers={
            "Content-Type": "application/json; charset=UTF-8",
            "Origin": "https://login.microsoftonline.com",
            "Referer": msal_authorize,
        },
        timeout=30,
    )
    gct.raise_for_status()
    auth_url = next((
        item.get("IdpSignInUrl", "")
        for item in msal_cfg.get("arrExternalTrustedRealmFederatedIdps", [])
        if item.get("IdpType") == 400
    ), "")
    endpoint = urlparse(auth_url)
    if (endpoint.scheme, endpoint.netloc, endpoint.path) != (
        "https", "login.live.com", "/oauth20_authorize.srf"
    ):
        raise RuntimeError("Missing or unexpected Microsoft account federation URL")
    # Preserve the server-issued federation context and its own PKCE challenge.
    auth_params = parse_qs(endpoint.query, keep_blank_values=True)
    auth_params.pop("idp_hint", None)
    auth_params.update({"username": [email], "login_hint": [email], "jshs": ["2"]})
    auth_url = endpoint._replace(query=urlencode(auth_params, doseq=True)).geturl()
    r = s.get(auth_url, timeout=30)
    r.raise_for_status()
    if "ServerData" not in r.text:
        raise RuntimeError(f"no ServerData url={r.url} len={len(r.text)} head={r.text[:200]!r}")
    sd = parse_server_data(r.text)
    ppft = ppft_from_sd(sd)
    uaid = sd.get("sUnauthSessionID") or ""
    url_post = sd["urlPost"]
    cred = (sd.get("oGetCredTypeResult") or {}).get("Credentials") or {}
    proofs = cred.get("OtcLoginEligibleProofs") or []
    if recovery_email and not proofs:
        raise RuntimeError("no OTC proof")
    proof = next((p for p in proofs if p.get("isDefault")), proofs[0] if proofs else {})
    alt_e = proof.get("data", "")

    def send_otc(token: str) -> str:
        gotc = s.post(
            "https://login.live.com/GetOneTimeCode.srf",
            params={"id": "292841", "client_id": "00000000487A244A"},
            data={
                "login": email,
                "flowtoken": token,
                "purpose": "eOTT_OtcLogin",
                "channel": "Email",
                "ChallengeViewSupported": "1",
                "uaid": uaid,
                "AltEmailE": alt_e,
                "lcid": "1033",
                "ProofConfirmation": recovery_email,
            },
            headers={
                "Origin": "https://login.live.com",
                "Referer": r.url,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            timeout=30,
        )
        gotc.raise_for_status()
        gj = gotc.json()
        state = gj.get("State")
        print("gotc", state)
        if state != 201:
            reason = {
                200: "OTP service error",
                202: "Interactive verification required",
                203: "Login flow token expired or invalid",
                204: "Invalid OTP request input",
                205: "Invalid OTP destination",
                206: "Microsoft throttled OTP requests; wait before trying again",
                300: "OTP request timed out",
            }.get(state, "OTP delivery not confirmed")
            raise RuntimeError(
                f"GetOneTimeCode State={state}; {reason}; no automatic resend"
            )
        return gj.get("FlowToken") or token

    def post27(token: str, otc: str, post_url: str):
        body = {
            "SentProofIDE": alt_e,
            "ProofConfirmation": recovery_email,
            "ProofType": "1",
            "otc": otc,
            "ps": "3",
            "psRNGCDefaultType": "",
            "psRNGCEntropy": "",
            "psRNGCSLK": "",
            "canary": "",
            "ctx": "",
            "hpgrequestid": "",
            "PPFT": token,
            "PPSX": (sd.get("sRandomBlob") or "'Pas'").strip("'") or "Pas",
            "NewUser": "1",
            "FoundMSAs": "",
            "fspost": "0",
            "i21": "0",
            "CookieDisclosure": "0",
            "IsFidoSupported": "1",
            "isSignupPost": "0",
            "isRecoveryAttemptPost": "0",
            "i13": "0",
            "login": email,
            "loginfmt": email,
            "type": "27",
            "LoginOptions": "3",
            "lrt": "",
            "lrtPartition": "",
            "hisRegion": "",
            "hisScaleUnit": "",
            "cpr": "0",
        }
        return s.post(
            post_url,
            data=body,
            headers={
                "Origin": "https://login.live.com",
                "Referer": r.url,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            timeout=30,
            allow_redirects=False,
        )

    html = ""
    loc = ""
    r2 = None
    if recovery_email:
        seen_ctx = snapshot_ctxs(recovery_email)
        print("seen_ctx", len(seen_ctx))
    else:
        if not password:
            raise RuntimeError("Password required when recovery email is absent")
        endpoint = urlparse(url_post)
        if (endpoint.scheme, endpoint.netloc, endpoint.path) != (
            "https", "login.live.com", "/ppsecure/post.srf"
        ):
            raise RuntimeError("Unexpected password login endpoint")
        r2 = s.post(
            url_post,
            data={"login": email, "loginfmt": email, "passwd": password,
                  "PPFT": ppft, "type": "11", "LoginOptions": "3",
                  "PPSX": (sd.get("sRandomBlob") or "Pas").strip("'"),
                  "NewUser": "1", "i13": "0", "i21": "0"},
            headers={"Origin": "https://login.live.com", "Referer": r.url},
            timeout=30, allow_redirects=False,
        )
        r2.raise_for_status()
        html = r2.text
        loc = r2.headers.get("Location") or ""
        check_password_response(r2)
        print("password login", r2.status_code)
    for cycle in range(1 if recovery_email else 0):
        ppft = send_otc(ppft)
        try:
            otc = poll_otc(recovery_email, timeout=75, seen_ctx=seen_ctx)
        except RuntimeError as exc:
            raise RuntimeError("No new OTP received; no automatic resend") from exc
        print("OTP received")
        time.sleep(2)
        r2 = post27(ppft, otc, url_post)
        html = r2.text
        loc = r2.headers.get("Location") or ""
        print("post27", r2.status_code, "loc", (loc or "")[:160])
        err = ""
        sd27 = {}
        if "ServerData" in html:
            sd27 = parse_server_data(html)
            err = sd27.get("sErrTxt") or ""
            print("sErrTxt", err)
            if sd27.get("urlPost"):
                url_post = sd27["urlPost"]
            npt = ppft_from_sd(sd27) if sd27.get("sFT") or sd27.get("sFTTag") else ""
            if npt:
                ppft = npt
        if err and "didn't work" in err.lower() and sd27.get("urlPost"):
            r2 = post27(ppft, otc, url_post)
            html = r2.text
            loc = r2.headers.get("Location") or ""
            if "ServerData" in html:
                sd27 = parse_server_data(html)
                err = sd27.get("sErrTxt") or ""
                print("retry sErrTxt", err)
                if sd27.get("urlPost"):
                    url_post = sd27["urlPost"]
                try:
                    ppft = ppft_from_sd(sd27)
                except RuntimeError:
                    pass
        if loc or (html and ("fmHF" in html or "interrupt/passkey" in html or "#code=" in html)):
            if not err or "didn't work" not in err.lower():
                break
        seen_ctx = snapshot_ctxs(recovery_email)
        time.sleep(5)
    if r2 is None:
        raise RuntimeError("otc post never sent")

    for _ in range(6):
        if not recovery_email:
            check_password_response(r2)
        if loc:
            if "interrupt/passkey" not in loc:
                break
            r2 = s.get(loc, timeout=30, allow_redirects=False)
            r2.raise_for_status()
            html = r2.text
            loc = r2.headers.get("Location") or ""
            continue
        if urlparse(r2.url).path == "/consumers/fido/create":
            config = parse_server_data(html)
            enroll = config.get("urlPost") or ""
            canary = config.get("sCanary") or ""
            endpoint = urlparse(enroll)
            if (endpoint.scheme != "https" or endpoint.netloc != "account.live.com"
                    or endpoint.path != "/interrupt/passkey/enroll" or not canary):
                raise RuntimeError("invalid passkey enrollment URL or missing sCanary")
            r2 = s.post(
                enroll,
                data={
                    "canary": canary,
                    "error_code": "NotAllowedError",
                    "error_message": (
                        "The operation either timed out or was not allowed. See: "
                        "https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client."
                    ),
                    "authenticator": "",
                    "transports": "",
                    "aaguid": "",
                    "credentialDeviceType": "",
                    "credentialBackedUp": "",
                    "attestationParseError": "",
                    "suberror_code": "",
                    "mediation": "",
                    "clientDataJson": "",
                    "attestationObject": "",
                    "credentialId": "",
                    "clientExtensionResults": "",
                    "i19": "",
                },
                headers={
                    "Origin": "https://login.microsoft.com",
                    "Referer": "https://login.microsoft.com/",
                    "Content-Type": "application/x-www-form-urlencoded",
                },
                timeout=30,
                allow_redirects=False,
            )
            r2.raise_for_status()
            loc = r2.headers.get("Location") or ""
            html = r2.text
            print("skip-enroll", r2.status_code)
            continue
        if "interrupt/passkey" in html or "fido/create" in html:
            action, fields = hidden_form(html)
            endpoint = urlparse(action)
            if (endpoint.scheme != "https" or (endpoint.netloc, endpoint.path) not in (
                    ("account.live.com", "/interrupt/passkey"),
                    ("login.microsoft.com", "/consumers/fido/create"))):
                raise RuntimeError("unexpected passkey form action")
            source = urlparse(r2.url)
            r2 = s.post(
                action,
                data=fields,
                headers={"Origin": f"{source.scheme}://{source.netloc}", "Referer": r2.url},
                timeout=30,
                allow_redirects=False,
            )
            r2.raise_for_status()
            html = r2.text
            loc = r2.headers.get("Location") or ""
            print("passkey hop", r2.status_code)
            continue
        break

    if loc and "oauth20_authorize" in loc:
        r3 = s.get(loc, timeout=30, allow_redirects=False)
        r3.raise_for_status()
        r2 = r3
        loc = r3.headers.get("Location") or ""
        html = r3.text
        if not loc and "ServerData" in html:
            sd2 = parse_server_data(r3.text)
            ppft2 = ppft_from_sd(sd2)
            r2 = s.post(
                sd2["urlPost"],
                data={
                    "PPFT": ppft2,
                    "canary": "",
                    "LoginOptions": "3",
                    "type": "28",
                    "hpgrequestid": "",
                    "ctx": "",
                },
                headers={
                    "Origin": "https://login.live.com",
                    "Referer": r3.url,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
                timeout=30,
                allow_redirects=False,
            )
            loc = r2.headers.get("Location") or ""
            html = r2.text

    hops = 0
    while hops < 12:
        if not recovery_email:
            check_password_response(r2)
        hops += 1
        if loc and "code=" in loc:
            break
        blob = (loc or "") + " " + (html or "")
        action = ""
        fields = {}
        try:
            if html and re.search(r"<form", html, re.I):
                action, fields = hidden_form(html)
        except RuntimeError:
            action = ""
        if "Abuse" in blob or "Abuse" in action:
            raise RuntimeError(
                "Microsoft account verification required; complete sign-in at "
                "https://account.live.com/ before retrying"
            )
        if "Consent/Update" in blob or "Consent/Update" in action:
            if not action:
                m = re.search(r'action="(https://account.live.com/Consent/Update[^"]*)"', html or "")
                action = unescape(m.group(1)) if m else (loc if "Consent" in loc else "")
            if not fields and html:
                try:
                    _, fields = hidden_form(html)
                except RuntimeError:
                    fields = {}
            fields["ucaction"] = "Yes"
            r2 = s.post(
                action,
                data=fields,
                headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://account.live.com"},
                timeout=30,
                allow_redirects=False,
            )
            loc = r2.headers.get("Location") or ""
            html = r2.text
            print("consent", r2.status_code, loc[:200])
            continue
        if any(x in blob or x in action for x in ("interrupt/Add", "/Add?mkt", "identity/confirm", "recover")):
            fields["action"] = "Skip"
            if action:
                r2 = s.post(action, data=fields, timeout=30, allow_redirects=False)
                loc = r2.headers.get("Location") or ""
                html = r2.text
                print("skip-int", r2.status_code, loc[:160])
                continue
        if action and ("fmHF" in html or "login.live.com" in action or "account.live.com" in action or "localhost" in action):
            r2 = s.post(action, data=fields, timeout=30, allow_redirects=False)
            loc = r2.headers.get("Location") or ""
            html = r2.text
            print("hop", r2.status_code, action[:140], loc[:160])
            continue
        if loc and loc.startswith("https://localhost"):
            break
        if loc:
            r2 = s.get(loc, timeout=30, allow_redirects=False)
            loc = r2.headers.get("Location") or ""
            html = r2.text
            print("get-hop", r2.status_code, loc[:160])
            continue
        break

    target = loc or (getattr(r2, "url", "") or "")
    if not target or "code=" not in target:
        silent = auth_url
        rs = s.get(silent, timeout=30, allow_redirects=False)
        loc2 = rs.headers.get("Location") or ""
        print("silent", rs.status_code, loc2[:220], rs.url[:180])
        if "code=" in loc2:
            loc = loc2
            target = loc2
        elif "code=" in (rs.url or ""):
            target = rs.url
        elif rs.status_code == 200 and "ServerData" in rs.text:
            html = rs.text
            loc = loc2
            target = loc2 or rs.url

    target = loc or target or (getattr(r2, "url", "") or "")
    frag = urlparse(target).fragment
    qs = parse_qs(frag) if frag else parse_qs(urlparse(target).query)
    code = (qs.get("code") or [""])[0]
    if not code and html and "code=" in html:
        m = re.search(r"code=([^&\"']+)", html)
        if m:
            code = unquote(m.group(1))

    cookies = requests.utils.dict_from_cookiejar(s.cookies)
    tokens = {}
    if code:
        token_url = (
            CODE_TOKEN_URL + "?"
            + urlencode(
                {
                    "cobrandid": "ab0455a0-8d03-46b9-b18b-df2f57b9e44c",
                    "fl": "dob,flname,wld",
                    "client-request-id": client_request_id,
                }
            )
        )
        tr = s.post(
            token_url,
            data={
                "client_id": CLIENT_ID,
                "redirect_uri": REDIRECT,
                "scope": SCOPE,
                "code": code,
                "x-client-SKU": "msal.js.browser",
                "x-client-VER": "5.12.0",
                "x-ms-lib-capability": "retry-after, h429",
                "x-client-current-telemetry": "5|865,0,,,|,",
                "x-client-last-telemetry": "5|0|||0,0",
                "code_verifier": verifier,
                "grant_type": "authorization_code",
                "client_info": "1",
                "claims": '{"access_token":{"xms_cc":{"values":["CP1"]}}}',
            },
            headers={
                "Content-Type": "application/x-www-form-urlencoded;charset=utf-8",
            },
            timeout=30,
        )
        try:
            tokens = tr.json()
        except Exception:
            tokens = {"status": tr.status_code, "text": tr.text[:500]}
        print("token", tr.status_code, tokens.get("error") or tokens.get("token_type") or "",
              (tokens.get("error_description") or "")[:300], tokens.get("error_codes") or "")
    refresh = tokens.get("refresh_token") or ""
    return {
        "email": email,
        "pass": password,
        "client_id": CLIENT_ID,
        "code": code,
        "location": target,
        "access_token": tokens.get("access_token"),
        "refresh_token": refresh,
        "expires_in": tokens.get("expires_in"),
        "scope": tokens.get("scope"),
        "token_raw": {k: v for k, v in tokens.items() if k not in ("access_token", "refresh_token")}
        if tokens
        else {},
        "cookies": cookies,
        "line": f"{email}|{password}|{refresh}|{CLIENT_ID}|{recovery_email}",
    }


def parse_line(raw: str) -> dict:
    parts = [p.strip() for p in raw.strip().split("|")]
    if len(parts) == 2:
        parts.append("")
    if len(parts) == 3:
        parts = [parts[0], parts[1], "", CLIENT_ID, parts[2]]
    elif len(parts) != 5:
        raise RuntimeError("Expected email|password[|recovery_email] or email|password|refresh_token|client_id|recovery_email")
    return {
        "email": parts[0],
        "password": parts[1],
        "refresh": parts[2],
        "client_id": parts[3] or CLIENT_ID,
        "recovery": parts[4],
    }


def fmt_line(email: str, password: str, refresh: str, client_id: str, recovery: str) -> str:
    return f"{email}|{password}|{refresh}|{client_id}|{recovery}"


def refresh_login(refresh_token: str, client_id: str) -> dict:
    s = session()
    r = s.post(
        TOKEN_URL,
        data={
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "scope": SCOPE,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        },
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
        },
        timeout=30,
    )
    try:
        j = r.json()
    except Exception:
        j = {"error": r.text[:400], "status": r.status_code}
    print("refresh", r.status_code, j.get("error") or j.get("token_type") or "")
    return j


def apply_client(client_id: str) -> None:
    global CLIENT_ID
    CLIENT_ID = client_id or CLIENT_ID


def main():
    raw = ""
    if len(sys.argv) > 1 and "|" in sys.argv[1]:
        raw = sys.argv[1]
    elif not sys.stdin.isatty():
        blob = sys.stdin.read().strip()
        raw = blob.splitlines()[0] if blob else ""
    if not raw:
        raise RuntimeError("Expected email|password[|recovery_email] via argv or stdin")
    acc = parse_line(raw)
    apply_client(acc["client_id"])
    email, password, recovery = acc["email"], acc["password"], acc["recovery"]
    proxy = None
    if acc["refresh"]:
        with redirect_stdout(sys.stderr):
            tok = refresh_login(acc["refresh"], CLIENT_ID)
        rt = tok.get("refresh_token") or ""
        if tok.get("access_token") or rt:
            print(fmt_line(email, password, rt or acc["refresh"], CLIENT_ID, recovery))
            return
        print("refresh fail, otc login", file=sys.stderr)
    with redirect_stdout(sys.stderr):
        out = login(email, recovery, password, proxy)
    if not out.get("refresh_token"):
        raise RuntimeError("Login did not return a refresh token")
    print(fmt_line(email, password, out["refresh_token"], CLIENT_ID, recovery))


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, requests.RequestException) as exc:
        print(f"Authentication failed: {exc}", file=sys.stderr)
        sys.exit(1)
