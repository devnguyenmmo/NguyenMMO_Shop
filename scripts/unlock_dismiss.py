import requests,time,random,os
import uuid
import pyotp
import string
import json
#cookie = input('cookie : ')
vang = "\033[1;33m"
red = "\033[1;31m"
luc = "\033[1;32m"


def unlockforaccout(i):
  try:
    tam = i.split('|')
    cookie = ''
    for j in tam:
      if 'datr' in j and 'c_user' in j:
        cookie = j.strip()
        break
    if cookie == '':
      pass
    vitridatr = cookie.find('datr')
    if vitridatr <= 5:
      pass
    else:
      try:
        ttdatr = cookie.split('datr')[1].strip()
        checker = ttdatr.count(';')
        if int(checker) == 1:
          ttdatr = 'datr' + ttdatr
          cookie = cookie.replace(ttdatr,'')
          cookie = ttdatr + cookie
        elif int(checker) == 0:
          ttdatr = 'datr' + ttdatr
          cookie = cookie.replace(ttdatr,'')
          cookie = ttdatr + '; ' + cookie
        else:
          ttdatr = ttdatr.split(';')[0]
          ttdatr = 'datr' + ttdatr + ';'
          cookie = cookie.replace(ttdatr,'')
          cookie = ttdatr + cookie
      except:
        luuloick(i)
  except:
    pass
  headers = {
    'User-Agent': 'Mozilla/5.0 (Linux; Android 15; RMX5020 Build/AP3A.240617.008) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.7258.143 Mobile Safari/537.36',
    #'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 9; 23113RKC6C Build/PQ3A.190705.08211809) [FBAN/FB4A;FBAV/417.0.0.33.65;FBPN/com.facebook.katana;FBLC/vi_VN;FBBV/480086274;FBCR/MobiFone;FBMF/Redmi;FBBD/Redmi;FBDV/23113RKC6C;FBSV/9;FBCA/x86:armeabi-v7a;FBDM/{density=1.5,width=1280,height=720};FB_FW/1;FBRV/0;]',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
    'Content-Type': 'application/x-www-form-urlencoded',
    'cache-control': 'max-age=0',
    'dpr': '2',
    'viewport-width': '980',
    'sec-ch-ua': '"Not;A=Brand";v="99", "Android WebView";v="139", "Chromium";v="139"',
    'sec-ch-ua-mobile': '?1',
    'sec-ch-ua-platform': '"Android"',
    'sec-ch-ua-platform-version': '""',
    'sec-ch-ua-model': '""',
    'sec-ch-prefers-color-scheme': 'dark',
    'origin': 'https://m.facebook.com',
    'upgrade-insecure-requests': '1',
    'x-requested-with': 'mark.via.gp',
    'sec-fetch-site': 'same-origin',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-user': '?1',
    'sec-fetch-dest': 'document',
    'referer': 'https://m.facebook.com/checkpoint/601051028565049/?next=https%3A%2F%2Fm.facebook.com%2Flogin%2Fsave-device%2F&wtsid=rdr_0Kkk3vhld31Rq9xPs&_rdr',
    'accept-language': 'vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7',
    'priority': 'u=0, i',
  }
  dt = requests.get('https://www.facebook.com/',headers=headers,cookies={'cookie':cookie}).text
  if 'checkpoint/1501092823525282' in dt:
    return 2
  try:
    fb_dtsg = dt.split('name="fb_dtsg" value="')[1].split('"')[0]
    jazoest = dt.split('name="jazoest" value="')[1].split('"')[0]
  except:
    return 1
  data = {
    'jazoest': jazoest,
    'fb_dtsg': fb_dtsg,
  }
  time.sleep(5)
  response = requests.post(f'https://m.facebook.com/checkpoint/601051028565049/submit/', cookies={'cookie':cookie}, headers=headers, data=data).text




class FacebookLogin:
    def __init__(self, uid_phone_mail="", password="", twwwoo2fa=""):
        self.uid_phone_mail = uid_phone_mail
        self.password = password
        self.twwwoo2fa = twwwoo2fa
        self.url = "https://b-graph.facebook.com/auth/login"
        self.headers = {
            "content-type": "application/x-www-form-urlencoded",
            "x-fb-request-analytics-tags": '{"network_tags":{"product":"350685531728","retry_attempt":"0"},"application_tags":"unknown"}',
            "x-fb-net-hni": "45201", 
            "zero-rated": "0",
            "x-fb-sim-hni": "45201",
            "x-fb-connection-quality": "EXCELLENT",
            "x-fb-friendly-name": "authenticate",
            "x-fb-connection-bandwidth": "78032897",
            "x-tigon-is-retry": "False",
            "user-agent": "Dalvik/2.1.0 (Linux; U; Android 9; 23113RKC6C Build/PQ3A.190705.08211809) [FBAN/FB4A;FBAV/417.0.0.33.65;FBPN/com.facebook.katana;FBLC/vi_VN;FBBV/480086274;FBCR/MobiFone;FBMF/Redmi;FBBD/Redmi;FBDV/23113RKC6C;FBSV/9;FBCA/x86:armeabi-v7a;FBDM/{density=1.5,width=1280,height=720};FB_FW/1;FBRV/0;]",
            "authorization": "OAuth null",
            "x-fb-connection-type": "WIFI",
            "x-fb-device-group": "3342",
            "priority": "u=3,i",
            "x-fb-http-engine": "Liger",
            "x-fb-client-ip": "True",
            "x-fb-server-cluster": "True"
        }
        self.data = {
            "adid": "a63f3e1b-4446-40dd-be8f-9a01e5207062",
            "format": "json",
            "device_id": "a22b194a-84c4-4dcf-8e8e-ecc05ae474ad", 
            "email": self.uid_phone_mail,
            "password": self.password,
            "generate_analytics_claim": "1",
            "community_id": "",
            "linked_guest_account_userid": "",
            "cpl": "true",
            "try_num": "1",
            "family_device_id": "a22b194a-84c4-4dcf-8e8e-ecc05ae474ad",
            "secure_family_device_id": "95ea3bfe-07d8-4863-a520-4dbe79704e04",
            "sim_serials": '["89014103211118510720"]',
            "credentials_type": "password",
            "openid_flow": "android_login",
            "openid_provider": "google",
            "openid_tokens": "[]",
            "account_switcher_uids": '["'+self.uid_phone_mail+'"]',
            "fb4a_shared_phone_cpl_experiment": "fb4a_shared_phone_nonce_cpl_at_risk_v3",
            "fb4a_shared_phone_cpl_group": "enable_v3_at_risk",
            "enroll_misauth": "false",
            "generate_session_cookies": "1",
            "error_detail_type": "button_with_disabled",
            "source": "login",
            "machine_id": "EvuAZ37kNVMnKcUo51EIB9uP",
            "jazoest": "22610",
            "meta_inf_fbmeta": "V2_UNTAGGED", 
            "advertiser_id": "a63f3e1b-4446-40dd-be8f-9a01e5207062",
            "encrypted_msisdn": "",
            "currently_logged_in_userid": "0",
            "locale": "vi_VN",
            "client_country_code": "VN",
            "fb_api_req_friendly_name": "authenticate",
            "fb_api_caller_class": "Fb4aAuthHandler",
            "api_key": os.getenv('FB_API_KEY'),
            "sig": os.getenv('FB_SIG'),
            "access_token": os.getenv('FB_ACCESS_TOKEN')
        }
        self.session = requests.Session()

    def login(self):
   
        response = self.session.post(self.url, headers=self.headers, data=self.data)
       # print(response.text)
        response_json = response.json()
        
        try:
            twofactor_code = pyotp.TOTP(self.twwwoo2fa).now()
            response_2 = requests.post('https://b-graph.facebook.com/auth/login', data={
                'locale': 'vi_VN',
                'format': 'json',
                'email': self.uid_phone_mail,
                'device_id': str(uuid.uuid4()),
                'access_token': os.getenv('FB_ACCESS_TOKEN'),
                'generate_session_cookies': 'true',
                'generate_machine_id': '1',
                'twofactor_code': twofactor_code,
                'credentials_type': 'two_factor',
                'error_detail_type': 'button_with_disabled',
                'first_factor': response_json['error']['error_data']['login_first_factor'],
                'password': self.password,
                'userid': response_json['error']['error_data']['uid'],
                'machine_id': response_json['error']['error_data']['login_first_factor']
            }, headers=self.headers)
        #    print(response_2.text)
            
            # Parse và in token + cookies
            try:
                response_2_json = response_2.json()
                if 'access_token' in response_2_json:
                    print("\n=== TOKEN ===")
                    print(f"access_token={response_2_json['access_token']}")
                    
                if 'session_cookies' in response_2_json:
                    print("\n=== COOKIES ===")
                    cookies_string = ""
                    for cookie in response_2_json['session_cookies']:
                        cookies_string += f"{cookie['name']}={cookie['value']}; "
                return [response_2_json['access_token'],cookies_string.rstrip('; ')]
                    
            except (json.JSONDecodeError, KeyError):
                return []

        except json.JSONDecodeError:
            print("Response không phải là JSON hợp lệ:", response_2.text)
            return []
        except requests.RequestException as e:
            print("Lỗi khi gửi request:", str(e))
            return []
        except KeyError as e:
            print("Lỗi truy cập dữ liệu JSON:", str(e))
            return []
        except Exception as e:
            print("Lỗi không xác định:", str(e))
            return []

  






def unlock(cookie,i):
  headers = {
    'User-Agent': 'Mozilla/5.0 (Linux; Android 15; RMX5020 Build/AP3A.240617.008) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/139.0.7258.143 Mobile Safari/537.36',
   # 'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 9; 23113RKC6C Build/PQ3A.190705.08211809) [FBAN/FB4A;FBAV/417.0.0.33.65;FBPN/com.facebook.katana;FBLC/vi_VN;FBBV/480086274;FBCR/MobiFone;FBMF/Redmi;FBBD/Redmi;FBDV/23113RKC6C;FBSV/9;FBCA/x86:armeabi-v7a;FBDM/{density=1.5,width=1280,height=720};FB_FW/1;FBRV/0;]',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
    'Content-Type': 'application/x-www-form-urlencoded',
    'cache-control': 'max-age=0',
    'dpr': '2',
    'viewport-width': '980',
    'sec-ch-ua': '"Not;A=Brand";v="99", "Android WebView";v="139", "Chromium";v="139"',
    'sec-ch-ua-mobile': '?1',
    'sec-ch-ua-platform': '"Android"',
    'sec-ch-ua-platform-version': '""',
    'sec-ch-ua-model': '""',
    'sec-ch-prefers-color-scheme': 'dark',
    'origin': 'https://m.facebook.com',
    'upgrade-insecure-requests': '1',
    'x-requested-with': 'mark.via.gp',
    'sec-fetch-site': 'same-origin',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-user': '?1',
    'sec-fetch-dest': 'document',
    'referer': 'https://m.facebook.com/checkpoint/601051028565049/?next=https%3A%2F%2Fm.facebook.com%2Flogin%2Fsave-device%2F&wtsid=rdr_0Kkk3vhld31Rq9xPs&_rdr',
    'accept-language': 'vi-VN,vi;q=0.9,en-US;q=0.8,en;q=0.7',
    'priority': 'u=0, i',
  }
  dt = requests.get('https://www.facebook.com/',headers=headers,cookies={'cookie':cookie}).text
  #open('data.txt','w').write(dt)
  if 'Facebook - Đăng nhập' in dt:
    print('vaof')
    try:
      tt = i.split('|')
      uid_phone_mail = tt[0].strip()
      password = tt[1].strip()
      twwwoo2fa = ''
      for k in tt:
        if len(k.strip()) == 32:
          twwwoo2fa = k.replace(" ", "")
          break
      if twwwoo2fa == '':
        return 4
      fb_login = FacebookLogin(uid_phone_mail, password, twwwoo2fa)
      status1 = fb_login.login()
      if status1:
        cuoicung = f"{uid_phone_mail}|{password}|{twwwoo2fa}|{status1[0]}|{status1[1]}"
        unlockforaccout(cuoicung)
        return 0
      else:
        return 5
    except:
      return 3
   # return 0
  if 'checkpoint/1501092823525282' in dt:
    return 2
  try:
    fb_dtsg = dt.split('name="fb_dtsg" value="')[1].split('"')[0]
    jazoest = dt.split('name="jazoest" value="')[1].split('"')[0]
  except:
    return 1
  data = {
    'jazoest': jazoest,
    'fb_dtsg': fb_dtsg,
  }
  time.sleep(5)
  print('voo unlock')
  response = requests.post(f'https://m.facebook.com/checkpoint/601051028565049/submit/', cookies={'cookie':cookie}, headers=headers, data=data)
  response_text = response.text
  # Trich xuat cookies moi tu response headers va text
  new_cookies = cookie  # mac dinh giu nguyen cookie cu
  set_cookie = response.headers.get('Set-Cookie', '')
  if set_cookie:
    import re as regex_module
    cookie_parts = []
    for match in regex_module.finditer(r'([^=]+)=([^;]+)', set_cookie):
      cookie_parts.append(f"{match.group(1)}={match.group(2)}")
    if cookie_parts:
      new_cookies = '; '.join(cookie_parts)
  # Neu response text co chua cookies moi
  c_user_match = regex_module.search(r'c_user=(\d+)', response_text)
  xs_match = regex_module.search(r'xs=([^"]+?)["\s]', response_text)
  datr_match = regex_module.search(r'datr=([A-Za-z0-9_-]+)', response_text)
  if c_user_match and xs_match:
    new_parts = []
    new_parts.append(f"c_user={c_user_match.group(1)}")
    new_parts.append(f"xs={xs_match.group(1)}")
    if datr_match:
      new_parts.append(f"datr={datr_match.group(1)}")
    new_cookies = '; '.join(new_parts)
  # Tra ve tuple: (code, new_cookies)
  print(f"[DEBUG] unlock returning: code={1}, new_cookies={new_cookies[:50] if new_cookies else 'None'}...")
  return (1, new_cookies)
  #open('data.txt','w',encoding='utf8').write(response_text)

cookie = ""
acc = [cookie]

for i in acc:
  if i.strip() == '':
    continue
  try:
    tam = i.split('|')
    cookie = ''
    for j in tam:
      if 'datr' in j and 'c_user' in j:
        cookie = j.strip()
        break
    if cookie == '':
      continue
    vitridatr = cookie.find('datr')
    if vitridatr <= 5:
      pass
    else:
      try:
        ttdatr = cookie.split('datr')[1].strip()
        checker = ttdatr.count(';')
        if int(checker) == 1:
          ttdatr = 'datr' + ttdatr
          cookie = cookie.replace(ttdatr,'')
          cookie = ttdatr + cookie
        elif int(checker) == 0:
          ttdatr = 'datr' + ttdatr
          cookie = cookie.replace(ttdatr,'')
          cookie = ttdatr + '; ' + cookie
        else:
          ttdatr = ttdatr.split(';')[0]
          ttdatr = 'datr' + ttdatr + ';'
          cookie = cookie.replace(ttdatr,'')
          cookie = ttdatr + cookie
      except:
        continue
  except:
    continue

  try:
    kiemtra = unlock(cookie,i)
    if kiemtra == 0:
      print(f'{luc}Acc out : ' + i)
    elif kiemtra == 1:
      print(f'{vang}Ok : ' + i)
    elif kiemtra == 2:
      print(f'{red}Checkpoint : ' + i)
    elif kiemtra == 3:
      print(f'{red}Loi login acc : ' + i)
    elif kiemtra == 4:
      print(f'{red}acc no2fa : ' + i)
    elif kiemtra == 5:
      print(f'{red}acc sai pass : ' + i)
  except Exception as e:
    print(f"{red}Loi khong xac dinh : " + i)
    print(e)
'''
info = infofb(cookie)
unlock(cookie)
'''