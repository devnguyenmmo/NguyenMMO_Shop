import html
import os
import re
import requests


def main():
    proxy_host = (os.environ.get("CHECKV1_PROXY_HOST") or "").strip()
    proxy_port = (os.environ.get("CHECKV1_PROXY_PORT") or "").strip()
    proxy_user = (os.environ.get("CHECKV1_PROXY_USER") or "").strip()
    proxy_pass = (os.environ.get("CHECKV1_PROXY_PASS") or "").strip()
    proxies = None
    if proxy_host and proxy_port:
        if proxy_user and proxy_pass:
            proxy_url = f"http://{proxy_user}:{proxy_pass}@{proxy_host}:{proxy_port}"
        else:
            proxy_url = f"http://{proxy_host}:{proxy_port}"
        proxies = {"http": proxy_url, "https": proxy_url}

    url = (os.environ.get("CHECKV1_TEST_URL") or "").strip()
    if not url:
        raise RuntimeError("CHECKV1_TEST_URL environment variable must be set.")
    comment_id = (os.environ.get("CHECKV1_TEST_COMMENT_ID") or "").strip()

    session = requests.Session()
    session.trust_env = False

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    }

    print("Fetching URL...")
    response = session.get(url, headers=headers, timeout=30, proxies=proxies)
    text = html.unescape(response.text)

    print(f"Response length: {len(text)}")
    if comment_id:
        print(f"Comment ID found {text.count(comment_id)} times")

    patterns_to_test = [
        (r'"body"\s*:\s*\{\s*"text"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"', "body.text"),
        (r'"message"\s*:\s*\{\s*"text"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"', "message.text"),
        (r'"translatable_body"\s*:\s*\{\s*"text"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"', "translatable_body.text"),
        (r'"preferred_body"\s*:\s*\{\s*"text"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"', "preferred_body.text"),
        (r'"comment_text"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"', "comment_text"),
    ]

    idx = text.find(comment_id) if comment_id else -1
    if idx > 0:
        start = max(0, idx - 5000)
        end = min(len(text), idx + 5000)
        near_text = text[start:end]

        print("\n=== Searching patterns near comment_id ===")
        for pattern, name in patterns_to_test:
            matches = re.findall(pattern, near_text)
            if matches:
                print(f"\n{name}: {len(matches)} matches")
                for m in matches[:3]:
                    cleaned = m.replace("\\n", " ").replace("\\t", " ")[:200]
                    print(f"  - {cleaned}")

        text_matches = re.findall(r'"text"\s*:\s*"([^"\\]{10,200}(?:\\.[^"\\]*)*)"', near_text)
        print(f"\n=== Generic 'text' fields (10+ chars): {len(text_matches)} matches ===")
        for m in text_matches[:10]:
            cleaned = m.replace("\\n", " ").replace("\\t", " ")[:150]
            print(f"  - {cleaned}")


if __name__ == "__main__":
    main()
