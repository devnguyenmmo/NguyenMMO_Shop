import random
import string
import json
import time
import requests
import uuid
import pyotp
import base64
import io
import struct
import os
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes


class FacebookPasswordEncryptor:
    @staticmethod
    def get_public_key():
        try:
            url = 'https://b-graph.facebook.com/pwd_key_fetch'
            params = {
                'version': '2',
                'flow': 'CONTROLLER_INITIALIZATION',
                'method': 'GET',
                'fb_api_req_friendly_name': 'pwdKeyFetch',
                'fb_api_caller_class': 'com.facebook.auth.login.AuthOperations',
                'access_token': os.getenv('FB_ACCESS_TOKEN_PWD')
            }
            response = requests.post(url, params=params).json()
            return response.get('public_key'), str(response.get('key_id', '25'))
        except Exception as e:
            raise Exception(f"Không thể lấy public key: {e}")

    @staticmethod
    def encrypt(password, public_key=None, key_id="25"):
        if public_key is None:
            public_key, key_id = FacebookPasswordEncryptor.get_public_key()

        try:
            rand_key = get_random_bytes(32)
            iv = get_random_bytes(12)
            
            pubkey = RSA.import_key(public_key)
            cipher_rsa = PKCS1_v1_5.new(pubkey)
            encrypted_rand_key = cipher_rsa.encrypt(rand_key)
            
            cipher_aes = AES.new(rand_key, AES.MODE_GCM, nonce=iv)
            current_time = int(time.time())
            cipher_aes.update(str(current_time).encode("utf-8"))
            encrypted_passwd, auth_tag = cipher_aes.encrypt_and_digest(password.encode("utf-8"))
            
            buf = io.BytesIO()
            buf.write(bytes([1, int(key_id)]))
            buf.write(iv)
            buf.write(struct.pack("<h", len(encrypted_rand_key)))
            buf.write(encrypted_rand_key)
            buf.write(auth_tag)
            buf.write(encrypted_passwd)
            
            encoded = base64.b64encode(buf.getvalue()).decode("utf-8")
            return f"#PWD_FB4A:2:{current_time}:{encoded}"
        except Exception as e:
            raise Exception(f"Lỗi khi mã hóa mật khẩu: {e}")


class FacebookAppTokens:
    APPS = {
        'FB_ANDROID': {'name': 'Facebook For Android', 'app_id': '350685531728'},
        'MESSENGER_ANDROID': {'name': 'Facebook Messenger For Android', 'app_id': '256002347743983'},
        'FB_LITE': {'name': 'Facebook For Lite', 'app_id': '275254692598279'},
        'MESSENGER_LITE': {'name': 'Facebook Messenger For Lite', 'app_id': '200424423651082'},
        'ADS_MANAGER_ANDROID': {'name': 'Ads Manager App For Android', 'app_id': '438142079694454'},
        'PAGES_MANAGER_ANDROID': {'name': 'Pages Manager For Android', 'app_id': '121876164619130'}
    }
    
    @staticmethod
    def get_app_id(app_key):
        app = FacebookAppTokens.APPS.get(app_key)
        return app['app_id'] if app else None
    
    @staticmethod
    def get_all_app_keys():
        return list(FacebookAppTokens.APPS.keys())
    
    @staticmethod
    def extract_token_prefix(token):
        for i, char in enumerate(token):
            if char.islower():
                return token[:i]
        return token


class FacebookLogin:
    API_URL = "https://b-graph.facebook.com/auth/login"
    ACCESS_TOKEN = os.getenv('FB_ACCESS_TOKEN')
    API_KEY = os.getenv('FB_API_KEY')
    SIG = os.getenv('FB_SIG')
    
    BASE_HEADERS = {
        "content-type": "application/x-www-form-urlencoded",
        "x-fb-net-hni": "45201",
        "zero-rated": "0",
        "x-fb-sim-hni": "45201",
        "x-fb-connection-quality": "EXCELLENT",
        "x-fb-friendly-name": "authenticate",
        "x-fb-connection-bandwidth": "78032897",
        "x-tigon-is-retry": "False",
        "authorization": "OAuth null",
        "x-fb-connection-type": "WIFI",
        "x-fb-device-group": "3342",
        "priority": "u=3,i",
        "x-fb-http-engine": "Liger",
        "x-fb-client-ip": "True",
        "x-fb-server-cluster": "True"
    }
    
    def __init__(self, uid_phone_mail, password, twwwoo2fa="", machine_id=None, convert_token_to=None, convert_all_tokens=False):
        self.uid_phone_mail = uid_phone_mail
        self.twwwoo2fa = twwwoo2fa
        
        if password.startswith("#PWD_FB4A"):
            self.password = password
        else:
            self.password = FacebookPasswordEncryptor.encrypt(password)
        
        if convert_all_tokens:
            self.convert_token_to = FacebookAppTokens.get_all_app_keys()
        elif convert_token_to:
            self.convert_token_to = convert_token_to if isinstance(convert_token_to, list) else [convert_token_to]
        else:
            self.convert_token_to = []
        
        self.session = requests.Session()
        
        self.device_id = str(uuid.uuid4())
        self.adid = str(uuid.uuid4())
        self.secure_family_device_id = str(uuid.uuid4())
        self.machine_id = machine_id if machine_id else self._generate_machine_id()
        self.jazoest = ''.join(random.choices(string.digits, k=5))
        self.sim_serial = ''.join(random.choices(string.digits, k=20))
        
        self.headers = self._build_headers()
        self.data = self._build_data()
    
    @staticmethod
    def _generate_machine_id():
        return ''.join(random.choices(string.ascii_letters + string.digits, k=24))
    
    def _build_headers(self):
        headers = self.BASE_HEADERS.copy()
        headers.update({
            "x-fb-request-analytics-tags": '{"network_tags":{"product":"350685531728","retry_attempt":"0"},"application_tags":"unknown"}',
            "user-agent": "Dalvik/2.1.0 (Linux; U; Android 9; 23113RKC6C Build/PQ3A.190705.08211809) [FBAN/FB4A;FBAV/417.0.0.33.65;FBPN/com.facebook.katana;FBLC/vi_VN;FBBV/480086274;FBCR/MobiFone;FBMF/Redmi;FBBD/Redmi;FBDV/23113RKC6C;FBSV/9;FBCA/x86:armeabi-v7a;FBDM/{density=1.5,width=1280,height=720};FB_FW/1;FBRV/0;]"
        })
        return headers
    
    def _build_data(self):
        base_data = {
            "format": "json",
            "email": self.uid_phone_mail,
            "password": self.password,
            "credentials_type": "password",
            "generate_session_cookies": "1",
            "locale": "vi_VN",
            "client_country_code": "VN",
            "api_key": self.API_KEY,
            "access_token": self.ACCESS_TOKEN
        }
        
        base_data.update({
            "adid": self.adid,
            "device_id": self.device_id,
            "generate_analytics_claim": "1",
            "community_id": "",
            "linked_guest_account_userid": "",
            "cpl": "true",
            "try_num": "1",
            "family_device_id": self.device_id,
            "secure_family_device_id": self.secure_family_device_id,
            "sim_serials": f'["{self.sim_serial}"]',
            "openid_flow": "android_login",
            "openid_provider": "google",
            "openid_tokens": "[]",
            "account_switcher_uids": f'["{self.uid_phone_mail}"]',
            "fb4a_shared_phone_cpl_experiment": "fb4a_shared_phone_nonce_cpl_at_risk_v3",
            "fb4a_shared_phone_cpl_group": "enable_v3_at_risk",
            "enroll_misauth": "false",
            "error_detail_type": "button_with_disabled",
            "source": "login",
            "machine_id": self.machine_id,
            "jazoest": self.jazoest,
            "meta_inf_fbmeta": "V2_UNTAGGED",
            "advertiser_id": self.adid,
            "encrypted_msisdn": "",
            "currently_logged_in_userid": "0",
            "fb_api_req_friendly_name": "authenticate",
            "fb_api_caller_class": "Fb4aAuthHandler",
            "sig": self.SIG
        })
        
        return base_data
    
    def _convert_token(self, access_token, target_app):
        try:
            app_id = FacebookAppTokens.get_app_id(target_app)
            if not app_id:
                return None
            
            response = requests.post(
                'https://api.facebook.com/method/auth.getSessionforApp',
                data={
                    'access_token': access_token,
                    'format': 'json',
                    'new_app_id': app_id,
                    'generate_session_cookies': '1'
                }
            )
            
            result = response.json()
            
            if 'access_token' in result:
                token = result['access_token']
                prefix = FacebookAppTokens.extract_token_prefix(token)
                
                cookies_dict = {}
                cookies_string = ""
                
                if 'session_cookies' in result:
                    for cookie in result['session_cookies']:
                        cookies_dict[cookie['name']] = cookie['value']
                        cookies_string += f"{cookie['name']}={cookie['value']}; "
                
                return {
                    'token_prefix': prefix,
                    'access_token': token,
                    'cookies': {
                        'dict': cookies_dict,
                        'string': cookies_string.rstrip('; ')
                    }
                }
            
            return None
                
        except:
            return None
    
    def _parse_success_response(self, response_json):
        original_token = response_json.get('access_token')
        original_prefix = FacebookAppTokens.extract_token_prefix(original_token)
        
        result = {
            'success': True,
            'original_token': {
                'token_prefix': original_prefix,
                'access_token': original_token
            },
            'cookies': {}
        }
        
        if 'session_cookies' in response_json:
            cookies_dict = {}
            cookies_string = ""
            for cookie in response_json['session_cookies']:
                cookies_dict[cookie['name']] = cookie['value']
                cookies_string += f"{cookie['name']}={cookie['value']}; "
            result['cookies'] = {
                'dict': cookies_dict,
                'string': cookies_string.rstrip('; ')
            }
        
        if self.convert_token_to:
            result['converted_tokens'] = {}
            for target_app in self.convert_token_to:
                converted = self._convert_token(original_token, target_app)
                if converted:
                    result['converted_tokens'][target_app] = converted
        
        return result
    
    def _handle_2fa(self, error_data):
        if not self.twwwoo2fa:
            return {'success': False, 'error': 'Cần mã 2FA nhưng chưa được cung cấp'}
        
        try:
            twofactor_code = pyotp.TOTP(self.twwwoo2fa).now()
            
            data_2fa = {
                'locale': 'vi_VN',
                'format': 'json',
                'email': self.uid_phone_mail,
                'device_id': self.device_id,
                'access_token': self.ACCESS_TOKEN,
                'generate_session_cookies': 'true',
                'generate_machine_id': '1',
                'twofactor_code': twofactor_code,
                'credentials_type': 'two_factor',
                'error_detail_type': 'button_with_disabled',
                'first_factor': error_data['login_first_factor'],
                'password': self.password,
                'userid': error_data['uid'],
                'machine_id': error_data['login_first_factor']
            }
            
            response = self.session.post(self.API_URL, data=data_2fa, headers=self.headers)
            response_json = response.json()
            
            if 'access_token' in response_json:
                return self._parse_success_response(response_json)
            elif 'error' in response_json:
                return {
                    'success': False,
                    'error': response_json['error'].get('message', 'Unknown error')
                }
            
        except Exception as e:
            return {'success': False, 'error': f'Lỗi 2FA: {str(e)}'}
    
    def _load_unlock_module(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "unlock_dimiss",
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "unlock_dismiss.py")
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def _handle_prefix_only_token(self, result):
        raw_token = result['original_token']['access_token']
        prefix = result['original_token']['token_prefix']

        if not (prefix and raw_token and raw_token.strip() == prefix.strip()):
            return result

        cookie_str = result['cookies'].get('string', '')
        if not cookie_str:
            return result

        try:
            mod = self._load_unlock_module()
            acc_info = f"{self.uid_phone_mail}|{self.password}|{self.twwwoo2fa}"

            kq = mod.unlock(cookie_str, acc_info)

            if kq == 0:
                fb_login2 = mod.FacebookLogin(self.uid_phone_mail, self.password, self.twwwoo2fa)
                retry = fb_login2.login()
                if retry and len(retry) >= 2:
                    token_moi, cookies_moi = retry[0], retry[1]
                    new_prefix = FacebookAppTokens.extract_token_prefix(token_moi)

                    new_result = {
                        'success': True,
                        'original_token': {
                            'token_prefix': new_prefix,
                            'access_token': token_moi
                        },
                        'cookies': {
                            'dict': {},
                            'string': cookies_moi
                        },
                        'unlocked': True
                    }

                    if self.convert_token_to:
                        new_result['converted_tokens'] = {}
                        for target_app in self.convert_token_to:
                            converted = self._convert_token(token_moi, target_app)
                            if converted:
                                new_result['converted_tokens'][target_app] = converted

                    return new_result
                else:
                    result['unlock_status'] = 'unlock_ok_but_relogin_failed'
                    return result
            elif kq == 2:
                result['unlock_status'] = 'checkpoint'
                return result
            elif kq == 4:
                result['unlock_status'] = 'no_2fa'
                return result
            elif kq == 5:
                result['unlock_status'] = 'wrong_password'
                return result
            else:
                result['unlock_status'] = f'unlock_code_{kq}'
                return result
        except Exception as e:
            result['unlock_error'] = str(e)
            return result

    def login(self):
        try:
            response = self.session.post(self.API_URL, headers=self.headers, data=self.data)
            response_json = response.json()

            if 'access_token' in response_json:
                result = self._parse_success_response(response_json)
                if result['success']:
                    result = self._handle_prefix_only_token(result)
                return result

            if 'error' in response_json:
                error_data = response_json.get('error', {}).get('error_data', {})

                if 'login_first_factor' in error_data and 'uid' in error_data:
                    result = self._handle_2fa(error_data)
                    if isinstance(result, dict) and result.get('success'):
                        result = self._handle_prefix_only_token(result)
                    return result

                return {
                    'success': False,
                    'error': response_json['error'].get('message', 'Unknown error'),
                    'error_user_msg': response_json['error'].get('error_user_msg')
                }

            return {'success': False, 'error': 'Unknown response format'}

        except json.JSONDecodeError:
            return {'success': False, 'error': 'Response không phải JSON hợp lệ'}
        except Exception as e:
            return {'success': False, 'error': str(e)}


if __name__ == "__main__":
    input_str = os.environ["FB_LOGIN_INPUT"]
    
    parts = input_str.split("|")
    
    uid_phone_mail = parts[0]
    password = parts[1]
    
    if len(parts) >= 3:
        third = parts[2]
        
        if len(third) == 32:
            twwwoo2fa = third
            machine_id = parts[3] if len(parts) > 3 else ""
        else:
            twwwoo2fa = ""
            import re
            match = re.search(r'datr=([^;]+)', third)
            machine_id = match.group(1) if match else ""
    else:
        twwwoo2fa = ""
        machine_id = ""

    fb_login = FacebookLogin(
        uid_phone_mail=uid_phone_mail,
        password=password,
        twwwoo2fa=twwwoo2fa,
        machine_id=machine_id,
        convert_all_tokens=True
    )

    result = fb_login.login()

    if result['success']:
        raw_token = result['original_token']['access_token']
        prefix = result['original_token']['token_prefix']

        if result.get('unlocked'):
            print("=" * 80)
            print("UNLOCK THANH CONG - DA LOGIN LAI")
            print("=" * 80)

        print("=" * 80)
        print(f"{prefix}")
        print("=" * 80)
        print(f"{raw_token}\n")

        if 'converted_tokens' in result and result['converted_tokens']:
            print("=" * 80)
            print("CONVERTED TOKENS")
            print("=" * 80)
            for app_key, token_data in result['converted_tokens'].items():
                print(f"\n{token_data['token_prefix']}:")
                print(f"{token_data['access_token']}")

        print("\n" + "=" * 80)
        print("COOKIES")
        print("=" * 80)
        print(result['cookies']['string'])

        if result.get('unlock_status'):
            print(f"\nUnlock status: {result['unlock_status']}")
        if result.get('unlock_error'):
            print(f"\nUnlock error: {result['unlock_error']}")
    else:
        print("=" * 80)
        print("LOGIN FAILED")
        print("=" * 80)
        print(f"Error: {result.get('error')}")
