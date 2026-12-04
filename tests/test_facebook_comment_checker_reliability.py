"""Regression tests for Facebook comment checker reliability, retries, fallback, and decompression."""

import gzip
import unittest
from unittest.mock import MagicMock, patch
import zlib

import requests
import zstandard as zstd

from services import facebook_comment_checker as fcc


def _fake_resp(*, status_code=200, body=b"", headers=None, url="https://www.facebook.com/"):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = dict(headers or {})
    resp.url = url
    resp.content = body
    resp.text = body.decode("utf-8", errors="replace")

    def _iter_content(chunk_size=8192, decode_unicode=False):
        for idx in range(0, len(body), chunk_size):
            yield body[idx:idx + chunk_size]

    resp.iter_content = _iter_content
    return resp


class FacebookCommentCheckerReliabilityTests(unittest.TestCase):
    def test_get_facebook_cookies_uses_stream_true_and_retries_transient_timeout(self):
        calls = []

        def _fake_safe_request(method, url, **kwargs):
            calls.append((method, url, kwargs))
            if len(calls) == 1:
                raise requests.exceptions.ConnectionError("Read timed out.")
            sess = kwargs["session"]
            sess.cookies.set("datr", "test_datr")
            sess.cookies.set("sb", "test_sb")
            return _fake_resp(status_code=200, body=b"", url=url)

        with (
            patch.object(fcc, "safe_request", side_effect=_fake_safe_request),
            patch.object(fcc.time, "sleep"),
        ):
            cookie_str = fcc.get_facebook_cookies()

        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0][2].get("stream"))
        self.assertTrue(calls[1][2].get("stream"))
        self.assertIsInstance(calls[0][2].get("timeout"), tuple)
        self.assertIn("datr=test_datr", cookie_str)
        self.assertIn("sb=test_sb", cookie_str)

    def test_decode_response_bytes_handles_already_decoded_br_gzip_deflate_zstd(self):
        plain_html = b"<!DOCTYPE html><html><title>Test</title></html>"
        for enc in ("gzip", "deflate", "br", "zstd"):
            with self.subTest(encoding=enc):
                resp = _fake_resp(body=plain_html, headers={"Content-Encoding": enc})
                decoded = fcc._decode_response_bytes(plain_html, enc, resp)
                self.assertEqual(decoded, plain_html.decode("utf-8"))

        # Compressed bombs must still raise ValueError.
        bomb_plain = b"A" * (12 * 1024 * 1024)
        for enc, payload in (
            ("zstd", zstd.ZstdCompressor(level=3).compress(bomb_plain)),
            ("gzip", gzip.compress(bomb_plain)),
            ("deflate", zlib.compress(bomb_plain)),
        ):
            with self.subTest(bomb=enc):
                resp = _fake_resp(body=payload, headers={"Content-Encoding": enc})
                with self.assertRaises(ValueError):
                    fcc._decode_response_bytes(payload, enc, resp)

    def test_check_comment_falls_back_to_comment_id_on_comet_error_route(self):
        cid = "1433839388736149"
        broken_url = f"https://www.facebook.com/HoangQuanBLV/posts/pfbid0broken?comment_id={cid}"
        resolved_url = f"https://www.facebook.com/gocnhinhuenhu/posts/pfbid0real?comment_id={cid}"
        error_html = (
            '<html><title>Facebook</title>'
            '<script type="application/json">{"canonicalRouteName":"comet.fbweb.CometErrorRoute"}</script>'
            '</html>'
        )
        live_html = (
            '<html><title>Goc nhin</title>'
            f'{{"legacy_fbid":"{cid}","created_time":1795438089,"body":{{"text":"Binh luan that"}},'
            '"creation_time":1793364018,"i18n_reaction_count":"328"}}'
            '</html>'
        )
        fetched = []

        def _fake_fetch(session, url, headers, max_retries=fcc.FETCH_RETRIES):
            fetched.append(url)
            if url == broken_url:
                return _fake_resp(url=broken_url), error_html
            if url == f"https://www.facebook.com/{cid}":
                return _fake_resp(url=resolved_url + "#"), live_html
            raise AssertionError(f"Unexpected URL {url}")

        with (
            patch.object(fcc, "validate_external_url", return_value=(True, "")),
            patch.object(fcc, "get_facebook_cookies", return_value="datr=ok"),
            patch.object(fcc, "_fetch_text", side_effect=_fake_fetch),
        ):
            result = fcc.check_comment(broken_url)

        self.assertEqual(fetched, [broken_url, f"https://www.facebook.com/{cid}"])
        self.assertEqual(result["comment_id"], cid)
        self.assertEqual(result["comment_content"], "Binh luan that")
        self.assertTrue(result["comment_created_time"])
        self.assertEqual(result["like_count"], 328)
        self.assertEqual(result["href"], resolved_url)
        self.assertIsNone(result["recheck_reason"])

    def test_check_comment_retries_once_on_transient_empty_response(self):
        cid = "986095924223704"
        post_url = f"https://www.facebook.com/page/posts/pfbid0valid?comment_id={cid}"
        live_html = (
            '<html><title>Bai viet</title>'
            f'{{"legacy_fbid":"{cid}","created_time":1795438089,"body":{{"text":"OK"}},'
            '"creation_time":1793364018,"i18n_reaction_count":"50"}}'
            '</html>'
        )
        attempts = []

        def _fake_fetch(session, url, headers, max_retries=fcc.FETCH_RETRIES):
            attempts.append(url)
            if len(attempts) == 1:
                return _fake_resp(url=url), "<html><title>Facebook</title></html>"
            return _fake_resp(url=url), live_html

        with (
            patch.object(fcc, "validate_external_url", return_value=(True, "")),
            patch.object(fcc, "get_facebook_cookies", return_value="datr=ok"),
            patch.object(fcc, "_fetch_text", side_effect=_fake_fetch),
        ):
            result = fcc.check_comment(post_url)

        self.assertEqual(attempts, [post_url, post_url])
        self.assertEqual(result["comment_content"], "OK")
        self.assertTrue(result["comment_created_time"])

    def test_check_comment_does_not_retry_age_gated_route(self):
        cid = "1793028885334846"
        post_url = f"https://www.facebook.com/cudaustory/posts/pfbid0age?comment_id={cid}"
        age_html = (
            '<html><title>Facebook</title>'
            '<script type="application/json">'
            '{"canonicalRouteName":"comet.fbweb.CometAgeInappropriateLoggedOutErrorRoute"}'
            '</script></html>'
        )
        attempts = []

        def _fake_fetch(session, url, headers, max_retries=fcc.FETCH_RETRIES):
            attempts.append(url)
            return _fake_resp(url=url), age_html

        with (
            patch.object(fcc, "validate_external_url", return_value=(True, "")),
            patch.object(fcc, "get_facebook_cookies", return_value="datr=ok"),
            patch.object(fcc, "_fetch_text", side_effect=_fake_fetch),
        ):
            result = fcc.check_comment(post_url)

        self.assertEqual(attempts, [post_url])
        self.assertIsNone(result["comment_created_time"])
        self.assertEqual(result["recheck_reason"], fcc.RECHECK_REASON_AGE_GATED)

    def test_recheck_reason_for_broken_post_and_build_save_results(self):
        import routes.tools as tools_mod

        cid = "999999999999999"
        broken_url = f"https://www.facebook.com/HoangQuanBLV/posts/pfbid0broken?comment_id={cid}"
        err_html = (
            '<html><title>Error</title>'
            '<script type="application/json">{"canonicalRouteName":"comet.fbweb.CometErrorRoute"}</script>'
            '</html>'
        )
        with (
            patch.object(fcc, "validate_external_url", return_value=(True, "")),
            patch.object(fcc, "get_facebook_cookies", return_value="datr=ok"),
            patch.object(fcc, "_fetch_text", return_value=(_fake_resp(url=broken_url), err_html)),
        ):
            raw_broken = fcc.check_comment(broken_url)

        self.assertEqual(raw_broken["recheck_reason"], fcc.RECHECK_REASON_BROKEN_OR_UNAVAILABLE)
        built_broken = tools_mod._check_cmt_build_result(broken_url, raw_broken)
        self.assertEqual(built_broken["trang_thai"], "Cần check lại")
        self.assertEqual(built_broken["recheck_reason"], fcc.RECHECK_REASON_BROKEN_OR_UNAVAILABLE)
        self.assertEqual(built_broken["noi_dung"], "")

        age_item = tools_mod._check_cmt_build_result(
            "https://www.facebook.com/cudaustory/posts/pfbid0age?comment_id=1",
            {
                "comment_id": "1",
                "href": None,
                "creation_time": None,
                "comment_created_time": None,
                "comment_content": None,
                "like_count": 0,
                "share_count": 0,
                "cmt_count": 0,
                "recheck_reason": fcc.RECHECK_REASON_AGE_GATED,
            },
        )
        self.assertEqual(age_item["trang_thai"], "Cần check lại")
        self.assertEqual(age_item["recheck_reason"], fcc.RECHECK_REASON_AGE_GATED)

        added_rows = []
        fake_user = MagicMock(id=42)
        with (
            patch.object(tools_mod, "current_user", fake_user),
            patch.object(tools_mod.db.session, "add", side_effect=added_rows.append),
            patch.object(tools_mod.db.session, "commit"),
        ):
            tools_mod._check_cmt_save_results([age_item, built_broken], session_id="sess1234")

        self.assertEqual(len(added_rows), 2)
        self.assertEqual(added_rows[0].status, "Cần check lại")
        self.assertEqual(added_rows[0].result_text, f"Lý do: {fcc.RECHECK_REASON_AGE_GATED}")
        self.assertEqual(added_rows[1].status, "Cần check lại")
        self.assertEqual(added_rows[1].result_text, f"Lý do: {fcc.RECHECK_REASON_BROKEN_OR_UNAVAILABLE}")

    def test_routes_tools_decode_response_bytes_handles_already_decoded_html(self):
        import routes.tools as tools_mod

        plain_html = b"<!DOCTYPE html><html><title>Test</title></html>"
        for enc in ("gzip", "deflate", "br", "zstd"):
            with self.subTest(encoding=enc):
                resp = _fake_resp(body=plain_html, headers={"Content-Encoding": enc})
                decoded = tools_mod._check_cmt_decode_response_bytes(plain_html, enc, resp)
                self.assertEqual(decoded, plain_html.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
