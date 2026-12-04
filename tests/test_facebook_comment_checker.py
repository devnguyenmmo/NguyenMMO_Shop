"""Unit tests for Facebook comment checker IPv4 preference, login-wall detection, and status mapping."""

import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import appcmt
from services import facebook_comment_checker as checker


class IPv4FirstAdapterTests(unittest.TestCase):
    def test_create_session_mounts_ipv4_first_adapter_only_without_proxies(self):
        direct = checker.create_session()
        try:
            self.assertIsInstance(direct.get_adapter("https://www.facebook.com"), checker._IPv4FirstHTTPAdapter)
            self.assertIsInstance(direct.get_adapter("http://www.facebook.com"), checker._IPv4FirstHTTPAdapter)
        finally:
            direct.close()

        proxied = checker.create_session(proxies={"https": "http://1.1.1.1:8080"})
        try:
            self.assertNotIsInstance(proxied.get_adapter("https://www.facebook.com"), checker._IPv4FirstHTTPAdapter)
        finally:
            proxied.close()

    def test_new_conn_prefers_ipv4_over_ipv6(self):
        conn = checker._IPv4FirstHTTPSConnection("www.facebook.com", port=443, timeout=5)
        fake_sock = Mock()
        with patch.object(
            checker.socket,
            "getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("57.145.12.1", 443))],
        ) as gai_mock, patch.object(
            checker._urllib3_connection,
            "create_connection",
            return_value=fake_sock,
        ) as create_mock:
            sock = conn._new_conn()
        self.assertIs(sock, fake_sock)
        gai_mock.assert_called_once_with("www.facebook.com", 443, socket.AF_INET, socket.SOCK_STREAM)
        create_mock.assert_called_once()
        self.assertEqual(create_mock.call_args.args[0], ("57.145.12.1", 443))

    def test_new_conn_falls_back_to_super_when_ipv4_fails(self):
        conn = checker._IPv4FirstHTTPSConnection("www.facebook.com", port=443, timeout=5)
        fallback_sock = Mock()
        with patch.object(
            checker.socket,
            "getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("57.145.12.1", 443))],
        ), patch.object(
            checker._urllib3_connection,
            "create_connection",
            side_effect=OSError("no ipv4 route"),
        ), patch.object(
            checker._Urllib3HTTPSConnection,
            "_new_conn",
            return_value=fallback_sock,
        ) as super_conn:
            sock = conn._new_conn()
        self.assertIs(sock, fallback_sock)
        super_conn.assert_called_once()


class LoginAndEchoDetectionTests(unittest.TestCase):
    COMMENT_ID = "4468984153431829"
    LOGIN_HTML = (
        '<!DOCTYPE html><html><head><title>Facebook</title>'
        '<link rel="canonical" href="https://en-gb.facebook.com/login" />'
        '<noscript><meta http-equiv="refresh" content="0; URL=/login/?next=https%3A%2F%2Fwww.facebook.com%2F1576054304556020%2F%3Fcomment_id%3D4468984153431829" /></noscript>'
        '</head><body><form id="login_form"><input name="email" /><input name="pass" /></form>'
        '<a href="/login.php?next=https%3A%2F%2Fwww.facebook.com%2F1576054304556020%2F%3Fcomment_id%3D4468984153431829">Log in</a>'
        '</body></html>'
    )

    def test_login_wall_html_is_detected_and_does_not_report_found_comment(self):
        self.assertTrue(checker._is_login_required_response(self.LOGIN_HTML))
        self.assertEqual(
            checker._detect_recheck_reason(
                self.LOGIN_HTML,
                primary_url="https://www.facebook.com/login/?next=https%3A%2F%2Fwww.facebook.com%2F1576054304556020%2F%3Fcomment_id%3D4468984153431829",
            ),
            checker.RECHECK_REASON_LOGIN_REQUIRED,
        )
        detection = checker.detect_comment_image(self.LOGIN_HTML, self.COMMENT_ID)
        self.assertFalse(detection["foundComment"])
        self.assertFalse(detection["hasImage"])

    def test_safari_js_login_redirect_is_detected(self):
        js_redirect = (
            '<html><head><title>Redirecting...</title>'
            '<script>window.location.replace("https:\\/\\/www.facebook.com\\/login\\/?next=123");</script>'
            '</head></html>'
        )
        self.assertTrue(checker._is_login_required_response(js_redirect))
        self.assertEqual(checker._detect_recheck_reason(js_redirect), checker.RECHECK_REASON_LOGIN_REQUIRED)

    def test_hidden_comment_url_echo_on_public_post_is_not_marked_found(self):
        public_post_without_comment = (
            '<html><head><title>Him+ - Post</title></head><body>'
            '<script type="application/json">{"focusCommentID":"4468984153431829","params":{"comment_id":"4468984153431829"}}</script>'
            '<a href="https://www.facebook.com/stttttamtrang/posts/pfbid123?comment_id=4468984153431829">link</a>'
            '</body></html>'
        )
        detection = checker.detect_comment_image(public_post_without_comment, self.COMMENT_ID)
        self.assertFalse(detection["foundComment"])

    def test_check_comment_clears_false_positive_fields_on_login_wall(self):
        fake_resp = Mock(
            url="https://www.facebook.com/login/?next=https%3A%2F%2Fwww.facebook.com%2F1576054304556020%2F%3Fcomment_id%3D4468984153431829"
        )
        with patch.object(checker, "validate_external_url", return_value=(True, "")), \
             patch.object(checker, "get_facebook_cookies", return_value="datr=abc"), \
             patch.object(checker, "_fetch_text", return_value=(fake_resp, self.LOGIN_HTML)):
            result = checker.check_comment(f"https://www.facebook.com/1576054304556020/?comment_id={self.COMMENT_ID}")

        self.assertEqual(result["count"], 0)
        self.assertIsNone(result["source_dialect"])
        self.assertEqual(result["recheck_reason"], checker.RECHECK_REASON_LOGIN_REQUIRED)
        self.assertFalse(result["image_detection"]["foundComment"])

    def test_appcmt_visibility_check_does_not_mark_recheck_as_hien(self):
        fake_result = {
            "comment_id": self.COMMENT_ID,
            "count": 0,
            "href": None,
            "comment_created_time": None,
            "recheck_reason": checker.RECHECK_REASON_LOGIN_REQUIRED,
            "image_detection": {"foundComment": False},
        }
        with patch.object(checker, "check_comment", return_value=fake_result):
            status = appcmt._check_comment_visibility_status(
                f"https://www.facebook.com/1576054304556020/?comment_id={self.COMMENT_ID}"
            )
        self.assertEqual(status, "Lỗi check")


class CheckCmtRouteStatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fd, db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.environ.setdefault("DATABASE_URL", f"sqlite:///{db_path}")
        os.environ.setdefault("SECRET_KEY", "test-secret")
        import routes.tools as tools_mod
        cls.tools_mod = tools_mod

    def test_build_result_status_variants(self):
        url = "https://www.facebook.com/1576054304556020/?comment_id=4468984153431829"
        hien = self.tools_mod._check_cmt_build_result(url, {
            "comment_created_time": "24/11/2026 19:02:11",
            "comment_content": "hello",
            "recheck_reason": None,
        })
        self.assertEqual(hien["trang_thai"], "Hiện")
        self.assertEqual(hien["recheck_reason"], "")

        recheck = self.tools_mod._check_cmt_build_result(url, {
            "comment_created_time": None,
            "comment_content": None,
            "like_count": 0,
            "share_count": 0,
            "cmt_count": 0,
            "recheck_reason": checker.RECHECK_REASON_LOGIN_REQUIRED,
        })
        self.assertEqual(recheck["trang_thai"], "Cần check lại")
        self.assertEqual(recheck["recheck_reason"], checker.RECHECK_REASON_LOGIN_REQUIRED)

        hidden = self.tools_mod._check_cmt_build_result(url, {
            "comment_created_time": None,
            "comment_content": None,
            "creation_time": "13/11/2026 21:25:03",
            "like_count": 303,
        })
        self.assertEqual(hidden["trang_thai"], "Ẩn")


if __name__ == "__main__":
    unittest.main()
