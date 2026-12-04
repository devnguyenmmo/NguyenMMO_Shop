from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin
import html
import re
import requests
import urllib.parse
import json
import time
from flask import Flask, request, jsonify
from typing import Dict
import os
import urllib3
import warnings

# Tắt cảnh báo SSL và HTTPS
warnings.filterwarnings('ignore', message='Unverified HTTPS request')
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

class TokenStorage:
    def __init__(self):
        self.file_path = "tokens.json"
        if not os.path.exists(self.file_path):
            self._save_tokens({})

    def _load_tokens(self) -> Dict:
        try:
            with open(self.file_path, 'r', encoding='utf-8') as file:
                return json.load(file)
        except:
            return {}

    def _save_tokens(self, tokens: Dict):
        with open(self.file_path, 'w', encoding='utf-8') as file:
            json.dump(tokens, file, indent=4, ensure_ascii=False)

    def get_token(self, email: str) -> dict:
        tokens = self._load_tokens()
        return tokens.get(email)

    def save_token(self, email: str, token_data: dict):
        tokens = self._load_tokens()
        tokens[email] = token_data
        self._save_tokens(tokens)

    def delete_token(self, email: str):
        tokens = self._load_tokens()
        if email in tokens:
            del tokens[email]
            self._save_tokens(tokens)

class OutlookAuth:
    def __init__(self, proxy=None):
        self.DEFAULT_HEADERS = {
            'accept': '*/*',
            'accept-encoding': 'gzip, deflate, br',
            'accept-language': 'en-US,en;q=0.9',
            'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Thunderbird/128.2.3'
        }
        self.CLIENT_ID = "9e5f94bc-e8a4-4e73-b8be-63364c29d753"
        self.REDIRECT_URI = "https://localhost"
        self.proxy = proxy

    def get_proxy_config(self):
        if not self.proxy:
            return None
        try:
            return {
                'http': self.proxy,
                'https': self.proxy
            }
        except Exception as e:
            raise Exception(f"PROXY_ERROR: Lỗi cấu hình proxy: {str(e)}")

    def make_request(self, method, url, **kwargs):
        try:
            proxies = self.get_proxy_config()
            if proxies:
                kwargs['proxies'] = proxies
                kwargs['verify'] = False
            
            kwargs.setdefault('timeout', 25)
            response = requests.request(method, url, **kwargs)
            
            if response.status_code == 407:
                raise Exception("PROXY_ERROR: Proxy yêu cầu xác thực")
            
            return response
            
        except requests.exceptions.ProxyError as e:
            raise Exception(f"PROXY_ERROR: Lỗi kết nối proxy: {str(e)}")
        except requests.exceptions.SSLError as e:
            raise Exception(f"PROXY_ERROR: Lỗi SSL với proxy: {str(e)}")
        except requests.exceptions.RequestException as e:
            if "Failed to parse" in str(e):
                raise Exception(f"PROXY_ERROR: Sai định dạng proxy URL")
            raise Exception(f"PROXY_ERROR: Lỗi request: {str(e)}")

    def get_headers(self, additional_headers: dict = {}):
        headers = self.DEFAULT_HEADERS.copy()
        headers.update(additional_headers)
        return headers

    def extract_hidden_inputs(self, html_content: str) -> dict:
        """
        Trích xuất tất cả input hidden từ HTML content với nhiều pattern khác nhau
        """
        if not html_content:
            return {}

        inputs = {}
        
        # Pattern 1: input type="hidden" chuẩn
        pattern1 = r'<input\s+type="hidden"\s+name="([^"]+)"\s+id="[^"]*"\s+value="([^"]*)"'
        matches1 = re.finditer(pattern1, html_content)
        for match in matches1:
            inputs[match.group(1)] = match.group(2)

        # Pattern 2: input type="hidden" không có id
        pattern2 = r'<input\s+type="hidden"\s+name="([^"]+)"\s+value="([^"]*)"'
        matches2 = re.finditer(pattern2, html_content)
        for match in matches2:
            if match.group(1) not in inputs:  # Không ghi đè nếu đã có
                inputs[match.group(1)] = match.group(2)

        # Pattern 3: input type="hidden" với thứ tự thuộc tính khác
        pattern3 = r'<input[^>]+type="hidden"[^>]+name="([^"]+)"[^>]+value="([^"]*)"'
        matches3 = re.finditer(pattern3, html_content)
        for match in matches3:
            if match.group(1) not in inputs:  # Không ghi đè nếu đã có
                inputs[match.group(1)] = match.group(2)

        return inputs

    def handle_let_app(self, post_url: str, html_content: str, cookies: dict) -> str:
        post_headers = self.get_headers({'content-type': "application/x-www-form-urlencoded"})
        form_data = self.extract_hidden_inputs(html_content)
        form_data["ucaction"] = "Yes"
        encoded_data = urllib.parse.urlencode(form_data)
        resp = self.make_request('POST', post_url, data=encoded_data, 
                               headers=post_headers, cookies=cookies, 
                               allow_redirects=False)
        return resp.headers.get('Location')

    def handle_add_recovery(self, post_url: str, html_content: str, cookies: dict, recovery_email: str = None) -> str:
        """
        Xử lý form thêm email khôi phục và consent update
        """
        try:
            post_headers = self.get_headers({'content-type': "application/x-www-form-urlencoded"})
            
            # Extract form data
            form_data = self.extract_hidden_inputs(html_content)
            if not form_data:
                print("Warning: Không tìm thấy input hidden trong form")
                form_data = {
                    "action": "Skip",
                    "uaid": re.search(r'uaid=([^&]+)', post_url).group(1) if re.search(r'uaid=([^&]+)', post_url) else "",
                }

            # Xử lý theo loại form
            if "Consent/Update" in post_url:
                form_data["ucaction"] = "Yes"  # Đồng ý cho phép ứng dụng truy cập
            else:
                form_data["action"] = "Skip"  # Skip thêm email khôi phục

            # Print debug info
            print(f"Debug - Request URL: {post_url}")
            print(f"Debug - Form data: {form_data}")
            
            # Gửi request
            skip_resp = self.make_request('POST', post_url, 
                                        data=urllib.parse.urlencode(form_data),
                                        headers=post_headers, 
                                        cookies=cookies,
                                        allow_redirects=False)
            
            print(f"Debug - Response status: {skip_resp.status_code}")
            print(f"Debug - Response headers: {skip_resp.headers}")

            redirect_url = skip_resp.headers.get('Location')
            
            if not redirect_url and skip_resp.text:
                # Tìm URL redirect trong HTML response
                redirect_patterns = [
                    r'window\.location\.href\s*=\s*[\'"]([^\'"]+)[\'"]',
                    r'action=[\'"]([^\'"]+)[\'"]',
                    r'href=[\'"]([^\'"]+)[\'"]'
                ]
                
                for pattern in redirect_patterns:
                    match = re.search(pattern, skip_resp.text)
                    if match:
                        redirect_url = match.group(1)
                        break

            # Xử lý các loại redirect đặc biệt
            if redirect_url:
                if any(x in redirect_url for x in ["oauth20_authorize.srf", "cancelonint"]):
                    # Tạo URL authorize mới
                    auth_url = (f"https://login.live.com/oauth20_authorize.srf?"
                               f"response_type=code&"
                               f"client_id={self.CLIENT_ID}&"
                               f"redirect_uri={self.REDIRECT_URI}&"
                               f"scope=offline_access Mail.ReadWrite")
                    
                    auth_resp = self.make_request('GET', auth_url,
                                                headers=self.get_headers(),
                                                cookies=cookies)
                    
                    form_match = re.search("id=\"fmHF\" action=\"(.*?)\"", auth_resp.text)
                    if form_match:
                        consent_url = form_match.group(1)
                        consent_data = self.extract_hidden_inputs(auth_resp.text)
                        consent_data["ucaction"] = "Yes"
                        
                        consent_resp = self.make_request('POST', consent_url,
                                                       data=urllib.parse.urlencode(consent_data),
                                                       headers=post_headers,
                                                       cookies=cookies,
                                                       allow_redirects=False)
                        
                        redirect_url = consent_resp.headers.get('Location')
                        print(f"Debug - Final redirect URL: {redirect_url}")

                # Nếu là URL tương đối, chuyển thành URL tuyệt đối
                if redirect_url.startswith('/'):
                    redirect_url = f"https://login.live.com{redirect_url}"

            if not redirect_url:
                # Kiểm tra nếu có code trong URL hiện tại
                code_match = re.search(r'code=([^&]+)', post_url)
                if code_match:
                    return f"https://localhost?code={code_match.group(1)}"
                raise Exception("Không thể lấy URL redirect")

            return redirect_url

        except Exception as e:
            print(f"Debug - Error detail: {str(e)}")
            print(f"Debug - HTML response: {skip_resp.text if 'skip_resp' in locals() else 'Not available'}")
            raise Exception(f"Lỗi xử lý form: {str(e)}")

    def authenticate(self, email: str, password: str, recovery_email: str = None) -> dict:
        try:
            auth_url = f"https://login.live.com/oauth20_authorize.srf?response_type=code&client_id={self.CLIENT_ID}&redirect_uri={self.REDIRECT_URI}&scope=offline_access Mail.ReadWrite&login_hint={email}"
            
            resp1 = self.make_request('GET', auth_url, headers=self.get_headers())

            pattern = "https://login[.]live[.]com/ppsecure/post[.]srf[^" + chr(39) + chr(34) + r"\s]+"
            m_post = re.search(pattern, resp1.text)
            if not m_post:
                m_post = re.search(r'"urlPost"\s*:\s*"([^"]+)"', resp1.text)
            if not m_post:
                raise Exception("AUTH_ERROR: URL đăng nhập không hợp lệ")
            post_url = m_post.group(1 if m_post.lastindex else 0)

            m_ppft = re.search(r'name=\\"PPFT\\" id=\\"[^\\"]+\\" value=\\"([^\\"]+)\\"', resp1.text)
            if not m_ppft:
                m_ppft = re.search(r'name=\"PPFT\" id=\"[^\"]+\" value=\"([^\"]+)\"', resp1.text)
            if not m_ppft:
                m_ppft = re.search(r'<input[^>]+name="PPFT"[^>]+value="([^"]+)"', resp1.text)
            if not m_ppft:
                m_ppft = re.search(r'value="([^"]+)"[^>]+name="PPFT"', resp1.text)
            if not m_ppft:
                raise Exception("AUTH_ERROR: Token PPFT không hợp lệ")
            ppft_val = m_ppft.group(1)

            login_data = {
                'login': email,
                'loginfmt': email,
                'passwd': password,
                'PPFT': ppft_val
            }
            
            post_headers = self.get_headers({'content-type': "application/x-www-form-urlencoded"})
            login_resp = self.make_request('POST', post_url, 
                                         data=urllib.parse.urlencode(login_data),
                                         headers=post_headers, 
                                         cookies=resp1.cookies.get_dict(),
                                         allow_redirects=False)

            redirect_url = login_resp.headers.get('Location')
            cookies = login_resp.cookies.get_dict()

            if not redirect_url or redirect_url == "":
                form_match = re.search("id=\"fmHF\" action=\"(.*?)\"", login_resp.text)
                if not form_match:
                    if "incorrect" in login_resp.text.lower():
                        raise Exception("AUTH_ERROR: Email hoặc mật khẩu không chính xác")
                    raise Exception("AUTH_ERROR: Không thể xác thực tài khoản")
                    
                post_url = form_match.group(1)
                
                if "Abuse?mkt=" in post_url:
                    raise Exception("ACCOUNT_ERROR: Tài khoản bị khóa do vi phạm")
                if "Update?mkt=" in post_url or "Add?mkt=" in post_url:
                    try:
                        redirect_url = self.handle_add_recovery(post_url, login_resp.text, cookies)
                    except Exception as e:
                        print(f"Debug - Error in Add/Update handling: {str(e)}")
                        raise Exception(f"Lỗi xử lý form bảo mật: {str(e)}")
                elif "confirm?mkt=" in post_url:
                    raise Exception("SECURITY_ERROR: Tài khoản yêu cầu xác minh bảo mật")
                elif "accountlocked" in login_resp.text.lower():
                    raise Exception("ACCOUNT_ERROR: Tài khoản đã bị khóa")
                elif "incorrect" in login_resp.text.lower():
                    raise Exception("AUTH_ERROR: Email hoặc mật khẩu không chính xác")
            
            if not redirect_url:
                raise Exception("AUTH_ERROR: Không thể hoàn tất xác thực")
            
            code = redirect_url.split('=')[1]
            token_data = {
                'code': code,
                'client_id': self.CLIENT_ID,
                'redirect_uri': self.REDIRECT_URI,
                'grant_type': 'authorization_code'
            }
            
            token_resp = self.make_request('POST', 
                                         "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                                         data=token_data, 
                                         headers=post_headers)
            
            if token_resp.status_code != 200:
                raise Exception("AUTH_ERROR: Không thể lấy token")
                
            return token_resp.json()
            
        except Exception as e:
            if str(e).startswith(("PROXY_ERROR:", "AUTH_ERROR:", "SECURITY_ERROR:", "ACCOUNT_ERROR:")):
                raise e
            raise Exception(f"AUTH_ERROR: Lỗi xác thực: {str(e)}")

    def read_mail(self, access_token: str, filter_sender: str = None, minutes: int = None) -> dict:
        base_url = "https://graph.microsoft.com/v1.0/me/mailFolders"
        headers = {'Authorization': f'Bearer {access_token}'}
        token_expired = False
        proxy_error = None
        mail_error = None
        all_emails = []

        # Xử lý thời gian
        time_info = None
        if minutes is not None:
            try:
                minutes = int(minutes)
                current_time = datetime.utcnow()
                current_time_vn = current_time.replace(microsecond=0) + timedelta(hours=7)
                time_ago_vn = current_time_vn - timedelta(minutes=minutes)
                time_info = {'current': current_time_vn, 'ago': time_ago_vn}
                print(f"Thời gian hiện tại (VN): {current_time_vn.strftime('%Y-%m-%d %H:%M:%S')} +07")
                print(f"Thời gian {minutes} phút trước (VN): {time_ago_vn.strftime('%Y-%m-%d %H:%M:%S')} +07")
            except ValueError:
                raise Exception("PARAM_ERROR: Giá trị minutes không hợp lệ")

        for folder in ['Inbox', 'JunkEmail']:
            try:
                top_count = 10 if filter_sender or minutes else 5
                url = (f"{base_url}/{folder}/messages?"
                      "$select=id,subject,receivedDateTime,from,body,parentFolderId&"
                      f"$top={top_count}&"
                      "$orderby=receivedDateTime desc")
                
                try:
                    response = self.make_request('GET', url, headers=headers)
                except Exception as request_error:
                    if str(request_error).startswith("PROXY_ERROR:"):
                        proxy_error = str(request_error)
                    else:
                        mail_error = request_error
                    continue
                
                if response.status_code == 401:
                    token_expired = True
                    print(f"Token hết hạn khi đọc {folder}")
                    break

                if response.status_code != 200:
                    raise Exception(f"MAIL_ERROR: Microsoft Graph trả HTTP {response.status_code} khi đọc {folder}")
                payload = response.json()
                emails = payload.get('value')
                if not isinstance(emails, list):
                    raise Exception(f"MAIL_ERROR: Microsoft Graph trả dữ liệu không hợp lệ khi đọc {folder}")

                valid_emails = []
                for email in emails:
                    try:
                        sender = email.get('from', {}).get('emailAddress', {}).get('address', '')
                        received_time = email.get('receivedDateTime', '')
                        
                        if filter_sender and sender.lower() != filter_sender.lower():
                            continue
                        
                        if received_time:
                            received_utc = datetime.fromisoformat(received_time).astimezone(timezone.utc).replace(tzinfo=None)
                            received_vn = received_utc.replace(microsecond=0) + timedelta(hours=7)
                            
                            if time_info and not (time_info['ago'] <= received_vn <= time_info['current']):
                                continue
                            
                            body_content = email.get('body', {})
                            
                            formatted_email = {
                                "id": email.get('id', ''),
                                "date": received_time,
                                "subject": email.get('subject', 'Không có tiêu đề'),
                                "sender": sender,
                                "received_time": received_vn.strftime("%Y-%m-%d %H:%M:%S +07"),
                                "folder": folder,
                                "body": body_content.get('content', ''),
                                "body_type": body_content.get('contentType', '')
                            }
                            valid_emails.append(formatted_email)
                            
                            
                    except Exception as email_error:
                        print(f"Lỗi xử lý email: {str(email_error)}")
                        continue
                
                all_emails.extend(valid_emails)

            except Exception as folder_error:
                mail_error = folder_error
                print(f"Lỗi đọc folder {folder}: {str(folder_error)}")
                continue

        # Xử lý các lỗi theo thứ tự ưu tiên
        if proxy_error:
            raise Exception(proxy_error)
            
        if token_expired:
            raise Exception("TOKEN_EXPIRED")
        if mail_error:
            raise Exception("MAIL_ERROR: Không thể đọc đầy đủ Inbox và JunkEmail") from mail_error
        if all_emails:
            return sorted(all_emails, key=lambda x: x['received_time'], reverse=True)
        
        # Thông báo không tìm thấy email
        message = []
        if filter_sender:
            message.append(f"từ {filter_sender}")
        if minutes is not None:
            message.append(f"trong {minutes} phút vừa qua")
        
        error_msg = "Không tìm thấy mail nào " + " ".join(message) if message else "Không tìm thấy mail nào"
        raise Exception(f"NOT_FOUND: {error_msg}")

TRANSIENT_OAUTH_STATUS_CODES = {429, 500, 502, 503, 504}
TRANSIENT_OAUTH_ERRORS = {'temporarily_unavailable', 'server_error'}


def classify_oauth_refresh_response(status_code, payload):
    """live / die / retry. AADSTS70000 service abuse = quá tải Microsoft, không phải DIE."""
    if status_code == 200 and isinstance(payload, dict) and payload.get('access_token'):
        return 'live'
    oauth_error = payload.get('error', '') if isinstance(payload, dict) else ''
    desc = ((payload.get('error_description') or '') if isinstance(payload, dict) else '').lower()
    if (
        status_code in TRANSIENT_OAUTH_STATUS_CODES
        or oauth_error in TRANSIENT_OAUTH_ERRORS
        or 'service abuse' in desc
        or 'throttl' in desc
        or (not isinstance(payload, dict) and (status_code == 200 or status_code >= 500))
    ):
        return 'retry'
    return 'die'


def refresh_oauth_token(refresh_token, client_id, *, session=None, timeout=(5, 25)):
    """Đổi token dùng chung cho đọc thư và check Auth; không ghi credentials xuống đĩa."""
    return (session or requests).post(
        'https://login.microsoftonline.com/common/oauth2/v2.0/token',
        data={'client_id': client_id, 'refresh_token': refresh_token,
              'grant_type': 'refresh_token', 'scope': 'https://graph.microsoft.com/.default'},
        timeout=timeout,
    )


_NON_OTP_TOKEN_PATTERNS = (
    # Case-sensitive US State + 5-digit ZIP (e.g. "Redmond, WA 98052", "Menlo Park, CA 94025").
    (re.compile(r'\b(?:AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)[,\s]+\d{5}(?:-\d{4})?\b'), 0),
    (re.compile(r'https?://\S+|www\.\S+', re.IGNORECASE), 0),
    (re.compile(r'[\w.+-]+@[\w-]+\.[\w.-]+'), 0),
    (re.compile(r'#[0-9a-fA-F]{3,8}\b'), 0),
    (re.compile(r'\b(?:zip|postal|area|error|status|promo|coupon|discount|country|currency|reference|tracking|qr|source|bar)\s*code\b', re.IGNORECASE), 0),
    (re.compile(r'\b(?:p\.?\s*o\.?\s*box|ending\s+in|đuôi|order|invoice|ticket|port|ref|reference|tracking)\s*[:#-]?\s*\d{4,8}\b', re.IGNORECASE), 0),
    (re.compile(r'\b\d{1,5}\s+[A-Z][A-Za-z0-9.\s]{1,30}\b(?:Way|Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|Drive|Dr\.?|Lane|Ln\.?|Parkway|Pkwy\.?|Plaza|Square|Circle|Ct\.?|Court)\b'), 0),
    (re.compile(r'\b\d{1,4}[/-]\d{1,2}[/-]\d{1,4}\b'), 0),
    (re.compile(r'\b\d{1,2}:\d{2}(?::\d{2})?\b'), 0),
    (re.compile(r'(?:©|\bcopyright\b)\s*(?:19|20)\d{2}(?:\s*[-–]\s*(?:19|20)\d{2})?', re.IGNORECASE), 0),
    (re.compile(r'\+\d[\d\s()-]{5,}'), 0),
    (re.compile(r'(?<![\d.,])\d+(?:[.,]\d+)+\b'), 0),
    (re.compile(r'\b\d{4,8}\s*(?:px|pt|em|rem|dpi|ms|kb|mb|gb|vnd|usd)\b', re.IGNORECASE), 0),
)

_OTP_KEYWORD_PATTERN = (
    r'(?:'
    r'(?:security|verification|confirmation|confirm|login|sign[\s-]*in|access|auth(?:entication)?|'
    r'one[\s-]*time|single[\s-]*use|reset|recovery|2fa|mfa)\s+(?:code|pin|passcode|token)'
    r'|\b(?:code|otp|passcode|pin)\b'
    r'|\bmã(?:\s+(?:xác\s+nhận|xác\s+minh|bảo\s+mật|otp|đăng\s+nhập|kích\s+hoạt|truy\s+cập|một\s+lần|code))?\b'
    r')'
)
_OTP_INTENT_RE = re.compile(
    _OTP_KEYWORD_PATTERN + r'|\b(?:verification|verify|confirm|confirmation|xác\s+nhận|xác\s+minh)\b',
    re.IGNORECASE,
)
_OTP_PREFIX_DIRECT_RE = re.compile(
    _OTP_KEYWORD_PATTERN + r'\s*(?:(?:is|are|là)\s+)?[:=\-–#]?\s*(?:FB-|G-)?(\d{4,8})(?!\w)',
    re.IGNORECASE,
)
_OTP_PREFIX_PHRASE_RE = re.compile(
    _OTP_KEYWORD_PATTERN + r'[^\n.!?,;]{0,80}?(?:\bis\b|\bare\b|\blà\b|:|=)\s*(?:FB-|G-)?(\d{4,8})(?!\w)',
    re.IGNORECASE,
)
_OTP_SUFFIX_RE = re.compile(
    r'(?<!\w)(?:FB-|G-)?(\d{4,8})(?!\w)[^\n.!?,;]{0,40}?'
    r'(?:\bis\s+(?:your|the)\b|\blà\b)[^\n.!?;]{0,40}?' + _OTP_KEYWORD_PATTERN,
    re.IGNORECASE,
)
_OTP_ACTION_RE = re.compile(
    r'\b(?:enter|use|input|type|nhập|dùng)\s+(?:the\s+)?(?:FB-|G-)?(\d{4,8})\s+'
    r'(?:to|for|để)\s+(?:verify|confirm|complete|sign[\s-]*in|log[\s-]*in|authenticate|xác\s+nhận|xác\s+minh)\b',
    re.IGNORECASE,
)
_STANDALONE_OTP_RE = re.compile(r'^(?:FB-|G-)?(\d{4,8})$', re.IGNORECASE)
_YEAR_RE = re.compile(r'^(?:19|20)\d{2}$')
_FACEBOOK_OTP_SUBJECT_PATTERNS = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    r'tu\s+código\s+de\s+confirmación\s+de\s+Facebook\s+es\s+([0-9]{4,8})',
    r'([0-9]{4,8})\s*(?:'
    r'es\s+tu\s+código\s+de\s+confirmación\s+de\s+Facebook|'
    r'é\s+seu\s+código\s+de\s+confirmação\s+do\s+Facebook|'
    r'是\s*(?:你的|您的)\s*Facebook\s*(?:確認碼|确认码))',
    r'(?:회원님의\s+)?Facebook\s+인증\s+코드는\s*([0-9]{4,8})\s*입니다',
))


def _html_to_mail_text(raw_html: str) -> str:
    if not raw_html:
        return ''
    cleaned = re.sub(r'<!--[\s\S]*?-->', ' ', raw_html)
    cleaned = re.sub(r'<style[\s\S]*?</style>', ' ', cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r'<script[\s\S]*?</script>', ' ', cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(
        r'</?(?:br|p|div|tr|td|th|li|h[1-6]|section|article|header|footer|table)\b[^>]*>',
        '\n',
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r'<[^>]+>', ' ', cleaned)
    cleaned = html.unescape(cleaned)
    cleaned = re.sub(r'[\u200b\u200c\u200d\ufeff]', '', cleaned)
    cleaned = cleaned.replace('\xa0', ' ')
    lines = [re.sub(r'[ \t]+', ' ', line).strip() for line in cleaned.splitlines()]
    return '\n'.join(line for line in lines if line)


def _mask_non_otp_tokens(text: str) -> str:
    masked = text
    for pattern, _ in _NON_OTP_TOKEN_PATTERNS:
        masked = pattern.sub(' ', masked)
    return re.sub(r'[ \t]+', ' ', masked).strip()


def _match_otp_in_line(line: str) -> str:
    for regex in (_OTP_PREFIX_DIRECT_RE, _OTP_PREFIX_PHRASE_RE, _OTP_SUFFIX_RE, _OTP_ACTION_RE):
        match = regex.search(line)
        if match:
            return match.group(1)
    return ''


def _standalone_line_otp(line: str) -> str:
    match = _STANDALONE_OTP_RE.match(line.strip())
    if not match:
        return ''
    candidate = match.group(1)
    return '' if _YEAR_RE.match(candidate) else candidate


def extract_otp_code(subject: str, body_html: str) -> str:
    """Trích xuất mã OTP/xác nhận theo ngữ cảnh, tránh nhận nhầm ZIP/năm/số văn bản."""
    clean_subject = _mask_non_otp_tokens(_html_to_mail_text(str(subject or '')))
    if clean_subject:
        for pattern in _FACEBOOK_OTP_SUBJECT_PATTERNS:
            match = pattern.fullmatch(clean_subject)
            if match:
                return match.group(1)
        found = _match_otp_in_line(clean_subject)
        if found:
            return found
        bare_subject = _standalone_line_otp(clean_subject)
        if bare_subject:
            return bare_subject

    body_text = _html_to_mail_text(str(body_html or ''))
    lines = [_mask_non_otp_tokens(line) for line in body_text.splitlines()]
    lines = [line for line in lines if line]

    for line in lines:
        found = _match_otp_in_line(line)
        if found:
            return found

    for idx, line in enumerate(lines):
        if not _OTP_INTENT_RE.search(line):
            continue
        for offset in (1, 2):
            if idx + offset < len(lines):
                candidate = _standalone_line_otp(lines[idx + offset])
                if candidate:
                    return candidate

    if clean_subject and _OTP_INTENT_RE.search(clean_subject):
        for line in lines:
            candidate = _standalone_line_otp(line)
            if candidate:
                return candidate

    if len(lines) == 1:
        candidate = _standalone_line_otp(lines[0])
        if candidate:
            return candidate

    return ''


def read_oauth_mail(email, refresh_token, client_id, service_type='all'):
    """Read directly from Microsoft using supplied OAuth credentials, without disk storage."""
    response = refresh_oauth_token(refresh_token, client_id)
    payload = response.json()
    if response.status_code != 200 or not isinstance(payload, dict) or not payload.get('access_token'):
        if response.status_code >= 500:
            raise requests.HTTPError('Microsoft token service unavailable')
        return {'status': False, 'email': email,
                'content': 'Microsoft không cấp token đọc thư. Kiểm tra refresh_token, client_id và quyền Mail.Read.'}

    try:
        emails = OutlookAuth().read_mail(payload['access_token'])
    except Exception as exc:
        # The existing reader uses tagged exceptions, including an empty inbox.
        if str(exc).startswith('NOT_FOUND:'):
            emails = []
        elif str(exc) == 'TOKEN_EXPIRED':
            return {'status': False, 'email': email, 'content': 'Microsoft từ chối access token đọc thư.'}
        else:
            raise requests.RequestException('Không thể đọc thư từ Microsoft Graph.') from exc

    messages = []
    for item in emails:
        sender = str(item.get('sender') or '')
        if service_type != 'all':
            domain = sender.rsplit('@', 1)[-1].lower()
            domains = {
                'facebook': ('facebookmail.com', 'facebook.com'),
                'instagram': ('mail.instagram.com', 'instagram.com'),
                'twitter': ('twitter.com', 'x.com'),
                'telegram': ('telegram.org',),
                'shopee': ('shopee.com', 'shopee.vn', 'shopee.sg', 'shopee.co.id'),
                'lazada': ('lazada.com', 'lazada.vn', 'lazada.sg', 'lazada.co.id'),
            }.get(service_type, (f'{service_type}.com',))
            if not any(domain == allowed or domain.endswith('.' + allowed) for allowed in domains):
                continue
        code = extract_otp_code(item.get('subject'), item.get('body'))
        messages.append({
            'uid': item.get('id'), 'date': item.get('date'), 'from': sender,
            'subject': item.get('subject'), 'message': item.get('body'),
            'code': code,
        })
    latest_code = next((item for item in messages if item['code']), {})
    return {'status': True, 'email': email, 'messages': messages,
            'code': latest_code.get('code', ''), 'date': latest_code.get('date', ''), 'content': ''}


@app.route('/read_mail', methods=['POST'])
def handle_read_mail():
    try:
        data = request.get_json()
        if not data:
            return jsonify({
                'error': 'Dữ liệu không hợp lệ',
                'error_type': 'invalid_request'
            }), 400
            
        if 'email' not in data or 'password' not in data:
            return jsonify({
                'error': 'Thiếu thông tin email hoặc password',
                'error': 'Thiếu thông tin email hoặc password',
                'error_type': 'invalid_request'
            }), 400
            
        email = data['email']
        password = data['password']
        filter_sender = data.get('filter_sender')
        minutes = data.get('minutes')
        proxy = data.get('proxy')
        token_storage = TokenStorage()

        def authenticate_and_read():
            tokens = auth.authenticate(email=email, password=password)
            if 'access_token' not in tokens:
                raise Exception("AUTH_ERROR: Không thể lấy được access token")
            token_storage.save_token(email, tokens)
            return auth.read_mail(tokens['access_token'], filter_sender=filter_sender, minutes=minutes)

        # Khởi tạo OutlookAuth với proxy
        try:
            auth = OutlookAuth(proxy=proxy)
        except Exception as e:
            error_msg = str(e)
            if error_msg.startswith("PROXY_ERROR:"):
                return jsonify({
                    'error': error_msg.replace("PROXY_ERROR: ", ""),
                    'error_type': 'proxy_error'
                }), 400
            raise e

        try:
            # Thử dùng token hiện có
            stored_token = token_storage.get_token(email)
            if stored_token and 'access_token' in stored_token:
                try:
                    result = auth.read_mail(stored_token['access_token'], 
                                         filter_sender=filter_sender,
                                         minutes=minutes)
                    return jsonify({'emails': result})
                except Exception as e:
                    error_msg = str(e)
                    if error_msg == "TOKEN_EXPIRED":
                        print("Token hết hạn, đang refresh...")
                        token_storage.delete_token(email)
                        try:
                            result = authenticate_and_read()
                            return jsonify({'emails': result})
                        except Exception as refresh_error:
                            if str(refresh_error).startswith(("PROXY_ERROR:", "AUTH_ERROR:", 
                                "SECURITY_ERROR:", "ACCOUNT_ERROR:", "NOT_FOUND:", "PARAM_ERROR:")):
                                raise refresh_error
                            raise Exception(f"AUTH_ERROR: Lỗi refresh token: {str(refresh_error)}")
                    raise e

            # Không có token, đăng nhập mới
            print("Không có token, đang lấy mới...")
            result = authenticate_and_read()
            return jsonify({'emails': result})

        except Exception as e:
            error_msg = str(e)
            # Xử lý các loại lỗi cụ thể
            if error_msg.startswith("PROXY_ERROR:"):
                return jsonify({
                    'error': error_msg.replace("PROXY_ERROR: ", ""),
                    'error_type': 'proxy_error'
                }), 400
            elif error_msg.startswith("AUTH_ERROR:"):
                return jsonify({
                    'error': error_msg.replace("AUTH_ERROR: ", ""),
                    'error_type': 'auth_error'
                }), 401
            elif error_msg.startswith("SECURITY_ERROR:"):
                return jsonify({
                    'error': error_msg.replace("SECURITY_ERROR: ", ""),
                    'error_type': 'security_error'
                }), 403
            elif error_msg.startswith("ACCOUNT_ERROR:"):
                return jsonify({
                    'error': error_msg.replace("ACCOUNT_ERROR: ", ""),
                    'error_type': 'account_error'
                }), 403
            elif error_msg.startswith("NOT_FOUND:"):
                return jsonify({
                    'error': error_msg.replace("NOT_FOUND: ", ""),
                    'error_type': 'not_found'
                }), 404
            elif error_msg.startswith("PARAM_ERROR:"):
                return jsonify({
                    'error': error_msg.replace("PARAM_ERROR: ", ""),
                    'error_type': 'invalid_parameter'
                }), 400
            # Lỗi không xác định
            return jsonify({
                'error': f"Lỗi không xác định: {str(e)}",
                'error_type': 'unknown_error'
            }), 500

    except Exception as e:
        return jsonify({
            'error': f"Lỗi hệ thống: {str(e)}",
            'error_type': 'system_error'
        }), 500

if __name__ == "__main__":
    app.run(debug=True, port=5000)