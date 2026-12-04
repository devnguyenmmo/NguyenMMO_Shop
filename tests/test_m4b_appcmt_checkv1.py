"""M4b security & regression tests for appcmt.py, facebook_comment_checker.py, checkv1/*, and .gitignore."""

import base64
import gzip
import importlib
import io
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch
import zlib

from flask import Flask
from flask_login import LoginManager, login_required
import zstandard as zstd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import appcmt
from services import facebook_comment_checker as fcc


_TINY_VALID_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
)

_TINY_VALID_JPEG = (
    b"\xff\xd8"
    + b"\xff\xe0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00"
    + b"\xff\xdb\x00C\x00" + (b"\x01" * 64)
    + b"\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00"
    + b"\xff\xc4\x00\x1f\x00\x00\x01\x05\x01\x01\x01\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b"
    + b"\xff\xda\x00\x08\x01\x01\x00\x00?\x00\x7f\x00"
    + b"\xff\xd9"
)

_TINY_VALID_GIF = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff"
    b"!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
)


def _make_jpeg_with_exif(secret_tag: bytes = b"SECRET_EXIF_GPS_TAG") -> bytes:
    payload = b"Exif\x00\x00" + secret_tag
    app1 = b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload
    return _TINY_VALID_JPEG[:2] + app1 + _TINY_VALID_JPEG[2:]


def _make_pixel_bomb_png(width: int = 50000, height: int = 50000) -> bytes:
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr_crc = zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF
    ihdr_chunk = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + struct.pack(">I", ihdr_crc)
    iend_crc = zlib.crc32(b"IEND") & 0xFFFFFFFF
    iend_chunk = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", iend_crc)
    return b"\x89PNG\r\n\x1a\n" + ihdr_chunk + iend_chunk


def _make_mock_response(*, status_code=200, body=b"", headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = dict(headers or {})
    resp.content = body
    resp.text = body.decode("utf-8", errors="replace")
    resp.cookies = {}

    def _iter_content(chunk_size=8192, decode_unicode=False):
        for idx in range(0, len(body), chunk_size):
            yield body[idx:idx + chunk_size]

    resp.iter_content = _iter_content
    return resp


class _DummyUser:
    def __init__(self, uid: int, admin: bool = False):
        self.id = uid
        self._admin = admin
        self.is_authenticated = True
        self.is_active = True
        self.is_anonymous = False
        self.comment_token_concurrency_limit = 3

    def get_id(self):
        return str(self.id)

    def is_admin(self):
        return self._admin


class AppcmtSecurityTests(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp_dir.cleanup)
        self.upload_dir = os.path.join(self.tmp_dir.name, "uploads")
        os.makedirs(self.upload_dir, exist_ok=True)
        self.enterContext(patch.object(appcmt, "UPLOAD_DIR", self.upload_dir))
        self.enterContext(patch.dict(appcmt._jobs, {}, clear=True))
        self.enterContext(patch.dict(appcmt._jobs_last_access, {}, clear=True))

    def _build_mounted_app(self, uid=11, is_admin=False):
        flask_app = Flask(__name__)
        flask_app.config.update(
            TESTING=True,
            SECRET_KEY="m4b-mounted-test-secret",
            UPLOAD_FOLDER=self.upload_dir,
        )
        lm = LoginManager(flask_app)
        user = _DummyUser(uid=uid, admin=is_admin)
        users_map = {str(uid): user, "22": _DummyUser(uid=22, admin=False)}
        lm.user_loader(lambda x: users_map.get(str(x)))

        flask_app.add_url_rule("/upload_image", view_func=login_required(appcmt.upload_image), methods=["POST"])
        flask_app.add_url_rule("/preview_image", view_func=login_required(appcmt.preview_image), methods=["GET"])
        flask_app.add_url_rule("/check_tokens", view_func=login_required(appcmt.check_tokens), methods=["POST"])
        flask_app.add_url_rule("/start", view_func=login_required(appcmt.start), methods=["POST"])
        flask_app.add_url_rule("/save_config", view_func=login_required(appcmt.save_config_route), methods=["POST"])

        client = flask_app.test_client()
        with client.session_transaction() as sess:
            sess["_user_id"] = str(uid)
            sess["_fresh"] = True
        return flask_app, client

    def test_resolve_local_image_path_blocks_traversal_and_raw_bypass(self):
        outside_file = os.path.join(self.tmp_dir.name, "outside_secret.png")
        with open(outside_file, "wb") as f:
            f.write(_TINY_VALID_PNG)

        # Even valid image outside upload_dir or project root files must be rejected
        for bad in (
            ".env",
            "key_ai.txt",
            "app.py",
            "../.env",
            "..\\..\\app.py",
            outside_file,
            os.path.basename(outside_file),
            f"../uploads/u11_{'a' * 32}.png",
            f"u11_{'a' * 32}.png\x00.txt",
        ):
            self.assertIsNone(appcmt._resolve_local_image_path(bad, owner_user_id=11), msg=f"Accepted {bad!r}")

        # Cross-user ownership is blocked
        other_user_file = f"u99_{'b' * 32}.png"
        with open(os.path.join(self.upload_dir, other_user_file), "wb") as f:
            f.write(_TINY_VALID_PNG)
        self.assertIsNone(appcmt._resolve_local_image_path(other_user_file, owner_user_id=11))

        # Same-user file resolves inside upload_dir
        own_file = f"u11_{'c' * 32}.png"
        own_path = os.path.join(self.upload_dir, own_file)
        with open(own_path, "wb") as f:
            f.write(_TINY_VALID_PNG)
        resolved = appcmt._resolve_local_image_path(own_file, owner_user_id=11)
        self.assertEqual(os.path.abspath(resolved), os.path.abspath(own_path))

    def test_upload_image_magic_bytes_size_exif_and_per_user_preview(self):
        flask_app, client = self._build_mounted_app(uid=11)

        # Reject >5 MB upload
        big_png = _TINY_VALID_PNG + (b"\x00" * (5 * 1024 * 1024 + 100))
        r_big = client.post("/upload_image", data={"file": (io.BytesIO(big_png), "big.png")})
        self.assertIn(r_big.status_code, (400, 413))

        # Reject HTML/SVG/mismatch/polyglot/pixel-bomb
        bad_files = [
            ("evil.html", b"<script>alert(1)</script>"),
            ("evil.svg", b"<svg onload=alert(1)></svg>"),
            ("mismatch.jpg", _TINY_VALID_PNG),
            ("poly.gif", b"GIF89a<html><script>1</script></html>"),
            ("bomb.png", _make_pixel_bomb_png(50000, 50000)),
            ("empty.png", b""),
        ]
        for fname, payload in bad_files:
            resp = client.post("/upload_image", data={"file": (io.BytesIO(payload), fname)})
            self.assertIn(resp.status_code, (400, 413, 415), msg=f"Accepted {fname}")

        # Accept valid PNG, GIF, and JPEG (with EXIF stripped)
        for fname, payload in (
            ("ok.png", _TINY_VALID_PNG),
            ("ok.gif", _TINY_VALID_GIF),
            ("ok.jpg", _make_jpeg_with_exif(b"SECRET_EXIF_GPS_TAG")),
        ):
            r_ok = client.post("/upload_image", data={"file": (io.BytesIO(payload), fname)})
            self.assertEqual(r_ok.status_code, 200, msg=r_ok.get_data(as_text=True))
            saved = r_ok.get_json()["filename"]
            self.assertTrue(saved.startswith("u11_"))
            with client.get("/preview_image", query_string={"path": saved}) as r_prev:
                self.assertEqual(r_prev.status_code, 200)
                self.assertEqual(r_prev.headers.get("X-Content-Type-Options"), "nosniff")
                if fname == "ok.jpg":
                    self.assertNotIn(b"SECRET_EXIF_GPS_TAG", r_prev.get_data())

        # User 22 cannot preview user 11's uploaded image
        r_up = client.post("/upload_image", data={"file": (io.BytesIO(_TINY_VALID_PNG), "priv.png")})
        saved_11 = r_up.get_json()["filename"]
        client_22 = flask_app.test_client()
        with client_22.session_transaction() as sess:
            sess["_user_id"] = "22"
            sess["_fresh"] = True
        r_cross = client_22.get("/preview_image", query_string={"path": saved_11})
        self.assertEqual(r_cross.status_code, 403)

    def test_upload_image_prunes_old_files(self):
        _, client = self._build_mounted_app(uid=11)
        stale_name = f"u11_{'d' * 32}.png"
        stale_path = os.path.join(self.upload_dir, stale_name)
        with open(stale_path, "wb") as f:
            f.write(_TINY_VALID_PNG)
        old_ts = time.time() - (appcmt.UPLOAD_FILE_TTL_SECONDS + 120)
        os.utime(stale_path, (old_ts, old_ts))

        resp = client.post("/upload_image", data={"file": (io.BytesIO(_TINY_VALID_PNG), "fresh.png")})
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(os.path.exists(stale_path))

    def test_download_image_url_ssrf_tls_and_size_cap(self):
        # Blocked SSRF schemes and internal IPs before any HTTP call
        with patch("requests.Session.request", side_effect=AssertionError("Must not issue HTTP call")):
            for bad_url in (
                "http://127.0.0.1:8080/a.png",
                "http://169.254.169.254/latest/meta-data/",
                "http://10.0.0.1/a.png",
                "http://[::1]/a.png",
                "file:///etc/passwd",
                "http://2130706433/a.png",
            ):
                p, err = appcmt.download_image_url(bad_url, owner_user_id=11)
                self.assertIsNone(p)
                self.assertTrue(err)

        # Redirect to internal IP blocked
        def _fake_redirect(self_sess, method, url, **kwargs):
            self.assertIsNot(kwargs.get("verify"), False)
            return _make_mock_response(status_code=302, headers={"Location": "http://127.0.0.1/secret"})

        with (
            patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]),
            patch("requests.Session.request", new=_fake_redirect),
        ):
            p, err = appcmt.download_image_url("https://cdn.example.com/pic.png", owner_user_id=11)
            self.assertIsNone(p)
            self.assertTrue(err)

        # >5 MB download rejected cleanly
        over_5mb = _TINY_VALID_PNG + (b"\x00" * (5 * 1024 * 1024 + 10))
        with (
            patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]),
            patch("requests.Session.request", return_value=_make_mock_response(status_code=200, body=over_5mb)),
        ):
            p, err = appcmt.download_image_url("https://cdn.example.com/huge.png", owner_user_id=11)
            self.assertIsNone(p)
            self.assertIn("5MB", err)

        # Non-image HTML payload rejected even with HTTP 200
        with (
            patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]),
            patch("requests.Session.request", return_value=_make_mock_response(status_code=200, body=b"<html>bad</html>")),
        ):
            p, err = appcmt.download_image_url("https://cdn.example.com/fake.png", owner_user_id=11)
            self.assertIsNone(p)
            self.assertTrue(err)

        # Valid public PNG succeeds with verify=True and masked error on exception
        seen_verify = []

        def _ok_png(self_sess, method, url, **kwargs):
            seen_verify.append(kwargs.get("verify"))
            return _make_mock_response(status_code=200, body=_TINY_VALID_PNG, headers={"content-type": "image/png"})

        with (
            patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]),
            patch("requests.Session.request", new=_ok_png),
        ):
            p, err = appcmt.download_image_url("https://cdn.example.com/ok.png", owner_user_id=11)
            self.assertIsNone(err)
            self.assertTrue(os.path.isfile(p))
            self.assertEqual(seen_verify, [True])

        with (
            patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]),
            patch("requests.Session.request", side_effect=RuntimeError("SECRET_INTERNAL_NET_PATH")),
        ):
            p, err = appcmt.download_image_url("https://cdn.example.com/err.png", owner_user_id=11)
            self.assertIsNone(p)
            self.assertNotIn("SECRET_INTERNAL_NET_PATH", err)

    def test_parse_static_proxy_line_blocks_internal_targets(self):
        for bad in (
            "127.0.0.1:8080",
            "10.0.0.1:3128:u:p",
            "169.254.169.254:80",
            "http://[::1]:8080",
            "100.64.0.1:8080",
            "2130706433:8080",
            "http://1.2.3.4:8080/path",
        ):
            self.assertIsNone(appcmt.parse_static_proxy_line(bad), msg=f"Accepted proxy {bad!r}")

        self.assertEqual(
            appcmt.parse_static_proxy_line("1.2.3.4:8080:myuser:myp@ss"),
            "http://myuser:myp%40ss@1.2.3.4:8080",
        )

    def test_json_bounds_non_dict_and_kiot_wait_cap_and_jobs_eviction(self):
        _, client = self._build_mounted_app(uid=11)

        # Non-dict JSON returns 400
        for raw_json in ("[]", "123", '"hello"', "null"):
            for ep in ("/start", "/check_tokens", "/save_config"):
                r = client.post(ep, data=raw_json, content_type="application/json")
                self.assertEqual(r.status_code, 400, msg=f"{ep} with {raw_json} returned {r.status_code}")

        # >50 tokens / >50 post_ids rejected before validate_comment_tokens
        with patch.object(appcmt, "validate_comment_tokens", side_effect=AssertionError("Should not run")):
            r_tok = client.post("/check_tokens", json={"tokens": "\n".join(f"tok_{i}" for i in range(51))})
            self.assertEqual(r_tok.status_code, 400)

            r_start_tok = client.post(
                "/start",
                json={
                    "tokens": "\n".join(f"tok_{i}" for i in range(51)),
                    "post_ids": "123",
                    "fixed": "hi",
                    "use_proxy": False,
                },
            )
            self.assertEqual(r_start_tok.status_code, 400)

            r_start_posts = client.post(
                "/start",
                json={
                    "tokens": "tok_1",
                    "post_ids": "\n".join(str(1000 + i) for i in range(51)),
                    "fixed": "hi",
                    "use_proxy": False,
                },
            )
            self.assertEqual(r_start_posts.status_code, 400)

        # kiot_get_new_proxy fails fast when ttc > MAX_KIOT_WAIT_SECONDS without sleeping
        with (
            patch.object(appcmt, "kiot_api", return_value={"success": True, "data": {"ttc": 120}}),
            patch.object(appcmt.time, "sleep", side_effect=AssertionError("Must not sleep on huge ttc")),
        ):
            res = appcmt.kiot_get_new_proxy("k", "random", wait_until_ready=True)
            self.assertIsNone(res["proxy_url"])
            self.assertIn("cooldown", res["error"])

        # _jobs eviction removes stale non-running jobs and bounds MAX_JOBS
        old_now = time.time() - (appcmt.JOB_IDLE_TTL_SECONDS + 60)
        for uid in range(1, 210):
            appcmt._jobs[uid] = appcmt.JobState(owner_user_id=uid)
            appcmt._jobs_last_access[uid] = old_now if uid < 50 else time.time() - uid
        job = appcmt._get_user_job(9999, create=True)
        self.assertIsNotNone(job)
        self.assertLessEqual(len(appcmt._jobs), appcmt.MAX_JOBS)
        self.assertNotIn(1, appcmt._jobs)

    def test_standalone_app_fail_closed_auth_and_security_headers(self):
        self.assertEqual(appcmt.app.config.get("MAX_CONTENT_LENGTH"), 8 * 1024 * 1024)
        self.assertEqual(appcmt._DEFAULT_KIOT_KEY, os.environ.get("KIOTPROXY_DEFAULT_KEY", "").strip())

        standalone_client = appcmt.app.test_client()
        # Unauthenticated standalone requests must fail closed (401), never fall back to user_id=0
        for method, path in (
            ("GET", "/"),
            ("GET", "/status"),
            ("GET", "/preview_image?path=x.png"),
            ("POST", "/start"),
            ("POST", "/check_tokens"),
            ("POST", "/upload_image"),
        ):
            r = standalone_client.open(path, method=method)
            self.assertEqual(r.status_code, 401, msg=f"{method} {path} returned {r.status_code}")
            self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn("default-src 'self'", r.headers.get("Content-Security-Policy", ""))

        # Configured bearer token grants access to standalone status without CSRF
        with patch.dict(appcmt.app.config, {"STANDALONE_AUTH_TOKEN": "m4b-standalone-token-secret"}):
            r_bad = standalone_client.get("/status", headers={"Authorization": "Bearer wrong-token"})
            self.assertEqual(r_bad.status_code, 401)
            r_ok = standalone_client.get("/status", headers={"Authorization": "Bearer m4b-standalone-token-secret"})
            self.assertEqual(r_ok.status_code, 200)
            r_reset_get = standalone_client.get("/reset", headers={"Authorization": "Bearer m4b-standalone-token-secret"})
            self.assertEqual(r_reset_get.status_code, 405)


class FacebookCommentCheckerSecurityTests(unittest.TestCase):
    def test_check_comment_blocks_ssrf_and_story_php_bypass(self):
        with patch("requests.Session.request", side_effect=AssertionError("Must not issue HTTP request")):
            for bad_url in (
                "http://127.0.0.1/story.php?story_fbid=1&id=2&comment_id=3",
                "http://169.254.169.254/latest/meta-data/?comment_id=1",
                "https://evil-attacker.example.com/?comment_id=1",
                "file:///etc/passwd?comment_id=1",
            ):
                res = fcc.check_comment(bad_url)
                self.assertIn("error", res, msg=f"Accepted {bad_url!r}")

        # DNS rebinding on facebook subdomain
        with (
            patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]),
            patch("requests.Session.request", side_effect=AssertionError("Must not connect to private IP")),
        ):
            res = fcc.check_comment("https://rebind.facebook.com/?comment_id=123")
            self.assertIn("error", res)

    def test_decode_response_bytes_caps_decompression_bombs(self):
        payload = b"A" * (12 * 1024 * 1024)
        zstd_bomb = zstd.ZstdCompressor(level=3).compress(payload)
        gzip_bomb = gzip.compress(payload)
        deflate_bomb = zlib.compress(payload)

        for enc, compressed in (("zstd", zstd_bomb), ("gzip", gzip_bomb), ("deflate", deflate_bomb)):
            fake_resp = _make_mock_response(body=compressed, headers={"Content-Encoding": enc})
            with self.assertRaises(ValueError, msg=f"{enc} bomb was not rejected"):
                fcc._decode_response_bytes(compressed, enc, fake_resp)

    def test_extract_comment_data_resists_redos_on_large_html(self):
        # Adversarial payload with thousands of comment_rendering_instance / creation_time markers and no match
        adversarial = ('{"comment_rendering_instance":{"comments":{"x":1}},"creation_time":1700000000} ' * 15000)
        t0 = time.monotonic()
        data = fcc._extract_comment_data(adversarial, "999999999999")
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5)
        self.assertEqual(data["count"], 0)


class Checkv1AndGitHygieneTests(unittest.TestCase):
    def test_checkv1_hardened_auth_hashing_csrf_and_no_default_admin(self):
        import checkv1.app as checkv1_app

        tmp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(tmp_dir.cleanup)
        db_path = os.path.join(tmp_dir.name, "test_checkv1.db")

        self.assertNotEqual(checkv1_app.app.secret_key, "change-this-in-production-use-env-var")
        self.assertEqual(checkv1_app.PROXIES, {})

        with patch.dict(checkv1_app.app.config, {"CHECKV1_DB_PATH": db_path, "SECRET_KEY": "test-checkv1-secret", "WTF_CSRF_ENABLED": True}):
            checkv1_app.init_db()
            checkv1_app.create_default_admin()
            self.assertEqual(checkv1_app.get_bot_token(), "")

            conn = checkv1_app.get_db_connection()
            rows = conn.execute("SELECT * FROM users").fetchall()
            conn.close()
            # No hardcoded nguyenmmo/123 created
            self.assertEqual(len(rows), 0)

            # Seed an admin with hashed password and verify CSRF + no plaintext echo + hashing
            from werkzeug.security import generate_password_hash
            conn = checkv1_app.get_db_connection()
            conn.execute(
                "INSERT INTO users (username, password, role, is_active) VALUES (?, ?, ?, ?)",
                ("admin_v1", generate_password_hash("AdminPass123!"), "admin", 1),
            )
            conn.commit()
            conn.close()

            client = checkv1_app.app.test_client()
            # POST without CSRF token must fail with 400
            r_no_csrf = client.post("/login", data={"username": "admin_v1", "password": "AdminPass123!"})
            self.assertEqual(r_no_csrf.status_code, 400)

            # Authenticate via session_transaction to test /api/admin/users/create CSRF & hashing
            with client.session_transaction() as sess:
                sess["_user_id"] = "1"
                sess["_fresh"] = True

            r_api_nocsrf = client.post("/api/admin/users/create", json={"username": "newu", "password": "StrongPass123!"})
            self.assertEqual(r_api_nocsrf.status_code, 400)

            # Obtain valid CSRF token from Flask-WTF
            with checkv1_app.app.test_request_context():
                from flask_wtf.csrf import generate_csrf
                token = generate_csrf()
                # Also set raw csrf token in session via test client cookie/session
            with client.session_transaction() as sess:
                from itsdangerous import URLSafeTimedSerializer
                from flask_wtf.csrf import generate_csrf
                with checkv1_app.app.test_request_context():
                    raw_csrf = generate_csrf()
                    from flask import session as flask_sess
                    sess["csrf_token"] = flask_sess["csrf_token"]
                token = raw_csrf

            # Weak password < 8 chars rejected
            r_weak = client.post(
                "/api/admin/users/create",
                json={"username": "newu1", "password": "123", "role": "user"},
                headers={"X-CSRFToken": token},
            )
            self.assertEqual(r_weak.status_code, 400)

            # Valid user creation stores hashed password and does NOT echo plaintext password
            r_create = client.post(
                "/api/admin/users/create",
                json={"username": "newu1", "password": "StrongUserPass123!", "role": "user"},
                headers={"X-CSRFToken": token},
            )
            self.assertEqual(r_create.status_code, 200)
            body = r_create.get_json()
            self.assertTrue(body["success"])
            self.assertNotIn("password", body["user"])

            conn = checkv1_app.get_db_connection()
            created_row = conn.execute("SELECT password FROM users WHERE username = 'newu1'").fetchone()
            conn.close()
            self.assertNotEqual(created_row["password"], "StrongUserPass123!")
            self.assertTrue(created_row["password"].startswith(("scrypt:", "pbkdf2:")))

    def test_checkv1_test_url_and_bot_import_safe_and_gitignore_complete(self):
        with patch("requests.Session.get", side_effect=AssertionError("Import must not perform network requests")):
            import checkv1.test_url as test_url_mod
            importlib.reload(test_url_mod)
            import checkv1.bot as bot_mod
            importlib.reload(bot_mod)

        self.assertFalse(hasattr(bot_mod, "BOT_TOKEN"))

        gitignore_path = Path(__file__).resolve().parents[1] / ".gitignore"
        gitignore_lines = {line.strip() for line in gitignore_path.read_text(encoding="utf-8").splitlines()}
        for required in ("key_ai.txt", "config_cmt.json", "*.db.backup", "checkv1/users.db", "uploads/", ".env"):
            self.assertIn(required, gitignore_lines)


if __name__ == "__main__":
    unittest.main()
