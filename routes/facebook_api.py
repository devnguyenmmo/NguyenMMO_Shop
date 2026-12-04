# ============================================================
# FacebookAPI Class - Tất cả tính năng Facebook
# ============================================================

import requests
import json
import uuid
import os
import time
from datetime import datetime


class FacebookAPI:
    def __init__(self, access_token, user_id=None):
        self.access_token = access_token
        self.user_id = user_id if user_id else self._get_user_id()
        self.base_headers = {
            'User-Agent': "[FBAN/FB4A;FBAV/522.0.0.52.96;FBBV/763259015;FBDM/{density=1.5,width=540,height=960};FBLC/vi_VN;FBRV/0;FBCR/MobiFone;FBMF/Honor;FBBD/Honor;FBPN/com.facebook.katana;FBDV/BVL-AN00;FBSV/9;FBOP/1;FBCA/x86_64:arm64-v8a;]",
            'authorization': f"OAuth {self.access_token}",
            'x-fb-http-engine': "Tigon/Liger",
        }

    def _get_user_id(self):
        """Tự động lấy user_id từ access token"""
        try:
            url = "https://graph.facebook.com/me"
            response = requests.get(
                url,
                params={'fields': 'id', 'access_token': self.access_token},
                verify=True,
                timeout=(5, 30),
            )
            data = response.json()

            if 'id' in data:
                return data['id']
            else:
                raise Exception(f"Không thể lấy user_id: {data.get('error', {}).get('message', 'Unknown error')}")
        except Exception as e:
            raise Exception(f"Error getting user_id from token: {str(e)}")

    def _generate_uuid(self):
        return str(uuid.uuid4())

    def _upload_photo(self, image_path):
        """Upload ảnh lên Facebook"""
        if not image_path or not os.path.isfile(image_path):
            return None

        try:
            session_id = self._generate_uuid()
            url = "https://graph.facebook.com/me/photos"

            payload = {
                'published': 'false',
                'audience_exp': 'true',
                'qn': session_id,
                'composer_session_id': session_id,
                'idempotence_token': f'{session_id}_-1495512223_0',
                'composer_entry_point': 'camera_roll',
                'locale': 'vi_VN',
                'client_country_code': 'VN',
                'fb_api_req_friendly_name': 'upload-photo',
                'fb_api_caller_class': 'MultiPhotoUploader'
            }

            filename = os.path.basename(image_path)
            files = [('source', (filename, open(image_path, 'rb'), 'image/jpeg'))]

            headers = self.base_headers.copy()
            headers.update({
                'x-fb-friendly-name': "upload-photo",
            })

            response = requests.post(url, data=payload, files=files, headers=headers, verify=True, timeout=(5, 30))

            if response.status_code == 200:
                result = response.json()
                if 'id' in result:
                    return result['id']
            return None

        except Exception as e:
            return None
        finally:
            try:
                files[0][1][1].close()
            except:
                pass

    def _set_profile_picture(self, photo_id):
        """Đặt ảnh làm avatar"""
        try:
            url = "https://graph.facebook.com/graphql"
            composer_session_id = self._generate_uuid()
            client_mutation_id = self._generate_uuid()

            variables_json = json.dumps({
                "input": {
                    "suppress_stories": False,
                    "set_profile_photo_shield": "TURN_OFF",
                    "scaled_crop_rect": {"y": 0, "width": 1, "x": 0, "height": 1},
                    "composer_session_id": composer_session_id,
                    "profile_pic_source": "UNKNOWN",
                    "client_mutation_id": client_mutation_id,
                    "profile_id": self.user_id,
                    "has_umg": False,
                    "existing_photo_id": photo_id,
                    "frame_entrypoint": "camera_roll",
                    "profile_pic_method": "camera_roll",
                    "photo_id_for_media_effects": None,
                    "actor_id": self.user_id,
                }
            })

            payload = {
                'method': "post",
                'variables': variables_json,
                'fb_api_req_friendly_name': "ProfilePictureSetMutation",
            }

            response = requests.post(url, data=payload, headers=self.base_headers, verify=True, timeout=(5, 30))

            if response.status_code == 200:
                result = response.json()
                if 'data' in result and result['data']:
                    return True
            return False

        except Exception as e:
            return False

    def upload_avatar(self, image_path):
        """Đổi ảnh đại diện Facebook"""
        photo_id = self._upload_photo(image_path)
        if not photo_id:
            return False

        success = self._set_profile_picture(photo_id)
        return success

    def _set_cover_photo(self, photo_id):
        """Đặt ảnh làm ảnh bìa"""
        try:
            url = "https://b-graph.facebook.com"
            qn = self._generate_uuid()

            batch_body = f"qn={qn}&photo={photo_id}&focus_x=0.5&focus_y=0.4986111&cover_photo_type=PHOTO&cover_video_type=SLIDESHOW&no_feed_story=false&locale=vi_VN&client_country_code=VN&fb_api_req_friendly_name=publish-photo"

            batch_request = [{
                "method": "POST",
                "body": batch_body,
                "name": "publish",
                "omit_response_on_success": False,
                "relative_url": f"{self.user_id}/cover"
            }]

            payload = {
                'batch': json.dumps(batch_request),
                'fb_api_caller_class': "PhotoPublisher",
                'fb_api_req_friendly_name': "single_photo_publish"
            }

            response = requests.post(url, data=payload, headers=self.base_headers, verify=True, timeout=(5, 30))

            if response.status_code == 200:
                result = response.text
                # Kiểm tra response có chứa code 200 hoặc id (đổi cover thành công)
                if '"code":200' in result or '"id"' in result or 'cover_id' in result:
                    return True
            return False

        except Exception as e:
            return False

    def upload_cover(self, image_path):
        """Đổi ảnh bìa Facebook"""
        photo_id = self._upload_photo(image_path)
        if not photo_id:
            return False

        success = self._set_cover_photo(photo_id)
        return success

    def change_name(self, first_name, last_name=""):
        """Đổi tên hiển thị Facebook"""
        try:
            url = "https://graph.facebook.com/graphql"
            client_trace_id = self._generate_uuid()
            middle_name = ""
            full_name = f"{first_name} {last_name}".strip()

            inner_input = json.dumps({
                "client_input_params": {
                    "last_name": last_name,
                    "full_name": full_name,
                    "middle_name": middle_name,
                    "first_name": first_name,
                }
            })
            payload = {
                'method': "post",
                'fb_api_req_friendly_name': "FbBloksActionRootQuery-com.bloks.www.fxim.settings.name.change.async",
                'variables': json.dumps({"params": {"params": json.dumps({"params": inner_input})}}),
                'client_trace_id': client_trace_id
            }

            response = requests.post(url, data=payload, headers=self.base_headers, verify=True, timeout=(5, 30))

            if response.status_code == 200:
                return True
            return False

        except Exception as e:
            return False

    def get_friends_list(self, quantity=5000):
        """Lấy danh sách bạn bè Facebook"""
        try:
            url = "https://graph.facebook.com/graphql"
            friends_list = []
            client_trace_id = self._generate_uuid()

            variables_dict = {
                "enable_profile_fr_unit": True,
                "nt_render_id": "0",
                "nt_context": {
                    "using_white_navbar": True,
                    "styles_id": "51609fb901550a6035225e028a3e4fc3",
                    "pixel_ratio": 1.5,
                    "is_push_on": True,
                    "debug_tooling_metadata_token": None,
                    "is_flipper_enabled": False,
                    "theme_params": [{
                        "value": ["BLUEPRINT_TEST_GUTTER", "BLUEPRINT_TEST_ROUNDED_CORNERS_NO_GUTTERS"],
                        "design_system_name": "FDS"
                    }],
                    "bloks_version": "782b2f0b7d1d2eb3b26b8789268654986f45ce0c1fe66806b0060eabab018545"
                },
                "all_friends_paginating_first": quantity,
                "should_fetch_profile_navigation_info": True,
                "order_by": ["light_weight_value_model_v1"],
                "enable_profile_snippet": True,
                "enable_presence": True,
                "profile_image_size": 90,
                "profile_id": self.user_id,
                "should_use_consolidated_button": True,
                "scale": "1.5",
                "ref": "PROFILE_FRIENDS_TAB",
                "use_native_entrypoint_for_stars_on_reels": True
            }

            payload = {
                'method': "post",
                'pretty': "false",
                'format': "json",
                'server_timestamps': "true",
                'locale': "vi_VN",
                'purpose': "fetch",
                'fb_api_req_friendly_name': "AllFriendListContentQuery",
                'fb_api_caller_class': "graphservice",
                'client_doc_id': "381107875817143390394044917366",
                'fb_api_client_context': '{"is_background":false}',
                'variables': json.dumps(variables_dict),
                'fb_api_analytics_tags': '["At_Connection","surfaces.fb.GraphServiceEmitter","GraphServices"]',
                'client_trace_id': client_trace_id
            }

            headers = self.base_headers.copy()
            headers.update({
                'x-graphql-client-library': "graphservice",
                'x-graphql-request-purpose': "fetch",
                'x-zero-f-device-id': "d0db7ed7-f05d-4ab4-a34b-27ea5eb599f1",
                'x-fb-friendly-name': "AllFriendListContentQuery",
                'priority': "u=0",
                'x-fb-request-analytics-tags': '{"network_tags":{"product":"350685531728","purpose":"fetch","request_category":"graphql","retry_attempt":"0"},"application_tags":"graphservice"}'
            })

            response = requests.post(url, data=payload, headers=headers, verify=True, timeout=(5, 30))

            if response.status_code == 200:
                result = response.json()

                if 'data' in result and result['data'] and 'viewer' in result['data']:
                    viewer_data = result['data']['viewer']

                    if 'all_friends' in viewer_data and 'edges' in viewer_data['all_friends']:
                        edges = viewer_data['all_friends']['edges']

                        for edge in edges:
                            if 'node' in edge:
                                node = edge['node']
                                friend_info = {
                                    'name': node.get('name', ''),
                                    'uid': node.get('id', ''),
                                    'short_name': node.get('short_name', ''),
                                }
                                friends_list.append(friend_info)

            return friends_list

        except Exception as e:
            return None

    def upload_post(self, image_paths=None, caption=""):
        """Đăng bài viết kèm ảnh hoặc chỉ text"""
        try:
            url = "https://graph.facebook.com/graphql"

            # Upload ảnh trước nếu có
            photo_ids = []
            if image_paths:
                if isinstance(image_paths, str):
                    image_paths = [image_paths]

                for image_path in image_paths:
                    photo_id = self._upload_photo(image_path)
                    if photo_id:
                        photo_ids.append(photo_id)

            # Tạo session ID và timestamps
            session_id = self._generate_uuid()
            composer_session_id = self._generate_uuid()
            client_trace_id = self._generate_uuid()
            action_timestamp = int(time.time())

            # Chuẩn bị attachments nếu có ảnh
            attachments = []
            if photo_ids:
                for photo_id in photo_ids:
                    attachments.append({
                        "photo": {
                            "unified_stories_media_source": "CAMERA_ROLL",
                            "story_media_audio_data": {
                                "raw_media_type": "PHOTO"
                            },
                            "media_source_info": {
                                "entry_point": "COMPOSER_MEDIA_SPROUT"
                            },
                            "id": photo_id
                        }
                    })

            # Tạo variables dictionary đầy đủ
            variables_dict = {
                "default_image_scale": "1.5",
                "image_low_height": 2048,
                "image_medium_width": 270,
                "angora_attachment_profile_image_size": 60,
                "image_high_height": 2048,
                "image_large_aspect_height": 282,
                "should_fetch_adaptive_ufi": True,
                "image_low_width": 180,
                "image_large_aspect_width": 540,
                "reading_attachment_profile_image_width": 135,
                "include_mentions_messenger_sharing_params": True,
                "media_type": "image/jpeg",
                "nt_context": {
                    "using_white_navbar": True,
                    "styles_id": "51609fb901550a6035225e028a3e4fc3",
                    "pixel_ratio": 1.5,
                    "is_push_on": True,
                    "debug_tooling_metadata_token": None,
                    "is_flipper_enabled": False,
                    "theme_params": [{
                        "value": ["BLUEPRINT_TEST_GUTTER", "BLUEPRINT_TEST_ROUNDED_CORNERS_NO_GUTTERS"],
                        "design_system_name": "FDS"
                    }],
                    "bloks_version": "782b2f0b7d1d2eb3b26b8789268654986f45ce0c1fe66806b0060eabab018545"
                },
                "poll_facepile_size": 60,
                "input": {
                    "producer_supported_features": ["LIGHTWEIGHT_REPLY"],
                    "logging": {
                        "composer_session_id": composer_session_id
                    },
                    "is_throwback_post": "NOT_THROWBACK_POST",
                    "navigation_data": {
                        "attribution_id_v2": f"ProfileFragment,profile_vnext_tab_posts,tap_bookmark,{action_timestamp}.871,244483734,{self.user_id},,,{action_timestamp}.378"
                    },
                    "reshare_original_post": "SHARE_LINK_ONLY",
                    "idempotence_token": f"FEED_{composer_session_id}",
                    "camera_post_context": {
                        "source": "COMPOSER",
                        "platform": "FACEBOOK",
                        "deduplication_id": composer_session_id
                    },
                    "connection_class": "EXCELLENT",
                    "composer_type": "status",
                    "composer_source_surface": "timeline",
                    "message": {
                        "text": caption
                    },
                    "implicit_with_tags_ids": [],
                    "composer_entry_point": "profile_inline_composer",
                    "nectar_module": "profile_timeline_composer",
                    "composer_entry_picker": "NULL",
                    "action_timestamp": action_timestamp,
                    "audiences": [{
                        "undirected": {
                            "privacy": {
                                "tag_expansion_state": "UNSPECIFIED",
                                "deny": [],
                                "base_state": "EVERYONE",
                                "allow": []
                            }
                        }
                    }],
                    "tag_expansion_metadata": {
                        "tag_expansion_ids": []
                    },
                    "place_attachment_setting": "SHOW_ATTACHMENT",
                    "ai_generated_self_disclosure_metadata": {
                        "was_self_disclosed_as_ai_generated": False
                    },
                    "composer_session_events_log": {
                        "number_of_keystrokes": len(caption),
                        "number_of_copy_pastes": 0,
                        "composition_duration": 16
                    },
                    "audiences_is_complete": True,
                    "source": "MOBILE",
                    "actor_id": self.user_id
                },
                "size_style": "contain-fit",
                "poll_voters_count": 5,
                "should_fetch_bling_bar_socket": True,
                "reading_attachment_profile_image_height": 203,
                "question_poll_count": 100,
                "image_medium_height": 2048,
                "action_location": "feed",
                "profile_image_size": 60,
                "bloks_version": "782b2f0b7d1d2eb3b26b8789268654986f45ce0c1fe66806b0060eabab018545",
                "profile_pic_media_type": "image/x-auto",
                "fetch_fbc_header": True,
                "image_high_width": 540,
                "include_image_ranges": True,
                "angora_attachment_cover_image_size": 720,
                "should_fetch_fallback_actions": True
            }

            # Thêm attachments nếu có ảnh
            if attachments:
                variables_dict["input"]["attachments"] = attachments

            payload = {
                'method': "post",
                'pretty': "false",
                'format': "json",
                'server_timestamps': "true",
                'locale': "vi_VN",
                'fb_api_req_friendly_name': "ComposerStoryCreateMutation",
                'fb_api_caller_class': "graphservice",
                'client_doc_id': "91093790613512646032808605640",
                'fb_api_client_context': '{"is_background":false}',
                'variables': json.dumps(variables_dict),
                'fb_api_analytics_tags': f'["surface_hierarchy=ProfileFragment,profile_vnext_tab_posts,null","visitation_id=null","session_id=UFS-{session_id}-fg-7","GraphServices"]',
                'client_trace_id': client_trace_id
            }

            headers = self.base_headers.copy()
            headers.update({
                'x-graphql-client-library': "graphservice",
                'x-zero-f-device-id': "d0db7ed7-f05d-4ab4-a34b-27ea5eb599f1",
                'x-fb-friendly-name': "ComposerStoryCreateMutation",
                'x-fb-request-analytics-tags': '{"network_tags":{"product":"350685531728","purpose":"none","request_category":"graphql","retry_attempt":"0"},"application_tags":"graphservice"}'
            })

            response = requests.post(url, data=payload, headers=headers, verify=True, timeout=(5, 30))

            if response.status_code == 200:
                try:
                    response_text = response.text.strip()

                    # Tách các JSON objects bằng cách tìm dấu ngắt giữa chúng
                    json_objects = []
                    brace_count = 0
                    start_pos = 0

                    for i, char in enumerate(response_text):
                        if char == '{':
                            if brace_count == 0:
                                start_pos = i
                            brace_count += 1
                        elif char == '}':
                            brace_count -= 1
                            if brace_count == 0:
                                json_str = response_text[start_pos:i+1]
                                try:
                                    json_obj = json.loads(json_str)
                                    json_objects.append(json_obj)
                                except:
                                    continue

                    # Nếu không tách được, thử parse toàn bộ
                    if not json_objects:
                        try:
                            result = json.loads(response_text)
                            json_objects = [result]
                        except:
                            return {'success': False, 'error': 'Cannot parse response'}

                    # Tìm JSON object chính chứa data.story_create
                    main_result = None
                    for json_obj in json_objects:
                        if 'data' in json_obj and json_obj['data'] and 'story_create' in json_obj['data']:
                            main_result = json_obj
                            break

                    if main_result:
                        story_data = main_result['data']['story_create']
                        if 'story' in story_data and story_data['story']:
                            story = story_data['story']
                            post_id = story.get('id') or story.get('post_id')
                            return {'success': True, 'post_id': post_id}

                    # Nếu không có lỗi thì coi như thành công
                    if not any('errors' in obj for obj in json_objects):
                        return {'success': True, 'post_id': 'posted'}

                    return {'success': False, 'error': 'No story data found'}

                except Exception as e:
                    # Nếu parse lỗi nhưng status 200 thì có thể đã thành công
                    return {'success': True, 'post_id': 'posted'}
            else:
                return {'success': False, 'error': f'HTTP {response.status_code}'}

        except Exception:
            return {'success': False, 'error': 'Không thể đăng bài viết'}

    def comment_on_post(self, post_id, comment_text, uid=""):
        """Comment vào bài viết hoặc reply comment"""
        try:
            url = "https://graph.facebook.com/graphql"

            # Tạo các ID và timestamp cần thiết
            client_trace_id = self._generate_uuid()
            idempotence_token = self._generate_uuid()
            action_timestamp = int(time.time())

            # Tạo feedback_id từ post_id (encode base64 đơn giản)
            import base64
            try:
                feedback_id = base64.b64encode(f"feedback:{post_id}".encode()).decode()
            except:
                feedback_id = f"ZmVlZGJhY2s6{post_id}"

            # Xử lý message và reply
            message_data = {"text": comment_text, "ranges": []}
            reply_comment_parent_fbid = None

            # Nếu có uid, tạo reply comment với mention
            if uid:
                # Tạo reply comment ID (format từ Facebook)
                reply_comment_parent_fbid = f"Y29tbWVudDo{post_id}_{uid}"

                # Thêm mention vào comment
                mention_text = f"@User "
                message_data = {
                    "text": mention_text + comment_text,
                    "ranges": [{
                        "offset": 0,
                        "length": len(mention_text.strip()),
                        "entity": {"id": uid}
                    }]
                }

            # Tạo tracking data
            tracking_data = {
                "qid": "-8635395548400995603",
                "mf_story_key": post_id,
                "top_level_post_id": post_id,
                "tl_objid": post_id,
                "content_owner_id_new": self.user_id,
                "throwback_story_fbid": post_id,
                "story_location": 4,
                "sty": 22,
                "profile_id": self.user_id,
                "profile_relationship_type": 6,
                "actrs": self.user_id,
                "tds_flgs": 3
            }

            # Tạo variables dictionary
            variables_dict = {
                "group_member_action_source": "GROUP_COMMENT",
                "query_for_can_be_invited_by_viewer": True,
                "image_medium_height": 2048,
                "enable_comment_identity_badge": True,
                "image_high_height": 2048,
                "image_medium_width": 270,
                "profile_pic_media_type": "image/x-auto",
                "size_style": "contain-fit",
                "profile_image_size": 60,
                "input": {
                    "tracking": [
                        json.dumps(tracking_data),
                        '{"image_loading_state":3,"radio_type":"wifi-none","client_viewstate_position":-3,"feed_unit_trace_info":"{}"}',
                        '{"conversation_guide_shown":"none"}'
                    ],
                    "privacy_type": "DEFAULT_PRIVACY",
                    "entry_point": "TAP_FOOTER_COMMENT",
                    "idempotence_token": idempotence_token,
                    "downstream_share_session_start_time": None,
                    "nectar_module": "newsfeed_ufi",
                    "attribution_id_v2": f"FeedbackFragment,story_feedback_flyout,tap_footer_comment,{action_timestamp}.796,258324961,,,,{action_timestamp}.796",
                    "downstream_share_session_origin_uri": None,
                    "feedback_source": "feedback_comments",
                    "message": message_data,
                    "feedback_referrer": "profile_vnext_tab_posts",
                    "feedback_id": feedback_id,
                    "downstream_share_navigation_events_count": [
                        {"name": "APP_BACKGROUNDED", "count": 0},
                        {"name": "APP_FOREGROUNDED", "count": 0}
                    ],
                    "vod_video_timestamp": 0,
                    "downstream_share_session_id": None,
                    "action_timestamp": action_timestamp
                },
                "nt_context": {
                    "using_white_navbar": True,
                    "styles_id": "51609fb901550a6035225e028a3e4fc3",
                    "pixel_ratio": 1.5,
                    "is_push_on": True,
                    "debug_tooling_metadata_token": None,
                    "is_flipper_enabled": False,
                    "theme_params": [{
                        "value": ["BLUEPRINT_TEST_GUTTER", "BLUEPRINT_TEST_ROUNDED_CORNERS_NO_GUTTERS"],
                        "design_system_name": "FDS"
                    }],
                    "bloks_version": "782b2f0b7d1d2eb3b26b8789268654986f45ce0c1fe66806b0060eabab018545"
                },
                "enable_participation_questionnaire": True,
                "image_low_height": 2048,
                "enable_comment_shares": True,
                "enable_user_signals_in_comments": True,
                "enable_story_ring": True,
                "feedback_source": "NONE",
                "fetch_presence_eligible": True,
                "fetch_privacy_value_for_pending_approval_comment": True,
                "image_high_width": 540,
                "enable_reactions_dock_message": True,
                "fetch_privacy_value_for_declined_comment": True,
                "media_type": "image/x-auto",
                "should_fetch_pinned_comment": True,
                "image_low_width": 180,
                "enable_add_friend_in_comments": True
            }

            # Thêm reply_comment_parent_fbid nếu là reply
            if reply_comment_parent_fbid:
                variables_dict["input"]["reply_comment_parent_fbid"] = reply_comment_parent_fbid

            payload = {
                'method': "post",
                'pretty': "false",
                'format': "json",
                'server_timestamps': "true",
                'locale': "vi_VN",
                'fb_api_req_friendly_name': "CommentCreateMutation",
                'fb_api_caller_class': "graphservice",
                'client_doc_id': "8474489813360648954339276202",
                'fb_api_client_context': '{"is_background":false}',
                'variables': json.dumps(variables_dict),
                'fb_api_analytics_tags': f'["nav_attribution_id_v2=FeedbackFragment,story_feedback_flyout,tap_footer_comment,{action_timestamp}.796,258324961,,,,{action_timestamp}.796","surface_hierarchy=FeedbackFragment,story_feedback_flyout,null","visitation_id=null","session_id=UFS-00ec5d91-4498-f429-2fd7-1853fe96bf54-fg-7","GraphServices"]',
                'client_trace_id': client_trace_id
            }

            headers = self.base_headers.copy()
            headers.update({
                'x-tigon-is-retry': "False",
                'x-fb-device-group': "3595",
                'x-fb-connection-type': "WIFI",
                'app-scope-id-header': "d0db7ed7-f05d-4ab4-a34b-27ea5eb599f1",
                'x-fb-sim-hni': "45201",
                'x-fb-net-hni': "45201",
                'x-graphql-client-library': "graphservice",
                'x-zero-f-device-id': "d0db7ed7-f05d-4ab4-a34b-27ea5eb599f1",
                'x-fb-friendly-name': "CommentCreateMutation",
                'priority': "u=3, i",
                'x-fb-rmd': "state=URL_ELIGIBLE",
                'x-fb-request-analytics-tags': '{"network_tags":{"product":"350685531728","purpose":"none","request_category":"graphql","retry_attempt":"0"},"application_tags":"graphservice"}',
                'x-fb-http-engine': "Tigon/Liger",
                'x-fb-client-ip': "True",
                'x-fb-server-cluster': "True"
            })

            response = requests.post(url, data=payload, headers=headers, verify=True, timeout=(5, 30))

            if response.status_code == 200:
                try:
                    result = response.json()

                    # Kiểm tra xem comment có được tạo thành công không
                    if 'data' in result and result['data'] and 'comment_create' in result['data']:
                        comment_data = result['data']['comment_create']
                        if 'comment' in comment_data and comment_data['comment']:
                            return True
                        else:
                            return True
                    else:
                        return False

                except json.JSONDecodeError as e:
                    return False
            else:
                return False

        except Exception as e:
            return False

    def update_birthday(self, day, month, year):
        """Thay đổi ngày tháng năm sinh Facebook"""
        try:
            if isinstance(day, str) and month is None and year is None:
                timestamp = day
            else:
                birthday_date = datetime(year, month, day)
                timestamp = str(int(birthday_date.timestamp()))

            url = "https://graph.facebook.com/graphql"

            variables_data = {
                "params": {
                    "params": json.dumps({
                        "params": json.dumps({
                            "client_input_params": {
                                "timestamp": timestamp
                            }
                        })
                    })
                }
            }

            payload = {
                'method': "post",
                'fb_api_req_friendly_name': "FbBloksActionRootQuery-com.bloks.www.fxcal.xplat.settings.edit.birthday.async",
                'variables': json.dumps(variables_data),
            }

            response = requests.post(url, data=payload, headers=self.base_headers, verify=True, timeout=(5, 30))

            if response.status_code == 200:
                result = response.text
                if '"is_mutation_successful", true' in result:
                    return True
            return False

        except Exception as e:
            return False

    def send_friend_request(self, user_id):
        """Gửi lời mời kết bạn"""
        try:
            url = "https://graph.facebook.com/graphql"

            # Generate unique identifiers
            client_trace_id = self._generate_uuid()
            session_id = f"UFS-{self._generate_uuid()}-fg-2"
            dsp_correlation_id = f"1&{self._generate_uuid()}.1477&137"
            conn_uuid = self._generate_uuid()

            # Timestamp cho attribution
            current_timestamp = int(time.time() * 1000)

            # Click proof data
            click_proof_data = {
                "validated": False,
                "components": [
                    {"class_name": "DecorView", "name": "DecorView", "is_enabled": True, "is_selected": False, "x_pos": 0, "y_pos": 0, "width": 540, "height": 960, "alpha": 1, "is_leaf": False},
                    {"class_name": "LinearLayout", "name": "LinearLayout", "is_enabled": True, "is_selected": False, "x_pos": 0, "y_pos": 0, "width": 540, "height": 960, "alpha": 1, "is_leaf": False, "parent.class_name": "DecorView"},
                    {"class_name": "FrameLayout", "name": "FrameLayout:content", "id": "content", "is_enabled": True, "is_selected": False, "x_pos": 0, "y_pos": 36, "width": 540, "height": 924, "alpha": 1, "is_leaf": False, "parent.class_name": "LinearLayout"},
                    {"class_name": "RCTextView", "name": f"RCTextView:add_friend_button_{user_id}", "id": f"add_friend_button_{user_id}", "is_enabled": True, "is_selected": False, "x_pos": 126, "y_pos": 291, "width": 213, "height": 28, "alpha": 1, "is_leaf": True, "parent.class_name": "56T"}
                ],
                "failed_steps": [
                    {
                        "step": "SIZE",
                        "failed_on": {
                            "class_name": "RCTextView",
                            "name": f"RCTextView:add_friend_button_{user_id}",
                            "id": f"add_friend_button_{user_id}",
                            "is_enabled": True,
                            "is_selected": False,
                            "x_pos": 126,
                            "y_pos": 291,
                            "width": 213,
                            "height": 28,
                            "alpha": 1,
                            "is_leaf": True,
                            "parent.class_name": "56T"
                        }
                    }
                ]
            }

            variables_data = {
                "input": {
                    "origin": "UNKNOWN",
                    "friending_channel": "SEARCH",
                    "friend_requestee_ids": [user_id],
                    "click_proof_validation_result": json.dumps(click_proof_data),
                    "extra_data": {},
                    "attribution_id_v2": f"SearchResultsFragment,graph_search_results_page_blended,tap_search_result,{current_timestamp}.495,104238573,,,,{current_timestamp}.495;SuggestionsFragment,search_typeahead,tap_search_bar,{current_timestamp - 24000}.72,267177774,391724414624676,312#10#132#230#302,,{current_timestamp - 4000}.528"
                }
            }

            payload = {
                'method': "post",
                'pretty': "false",
                'format': "json",
                'server_timestamps': "true",
                'locale': "vi_VN",
                'fb_api_req_friendly_name': "FriendRequestSendCoreMutation",
                'fb_api_caller_class': "graphservice",
                'client_doc_id': "82682510714372387825118196594",
                'fb_api_client_context': '{"is_background":false}',
                'variables': json.dumps(variables_data),
                'fb_api_analytics_tags': f'["visitation_id=null","session_id={session_id}","GraphServices"]',
                'client_trace_id': client_trace_id
            }

            headers = self.base_headers.copy()
            headers.update({
                'x-fb-friendly-name': "FriendRequestSendCoreMutation",
                'x-graphql-client-library': "graphservice",
                'x-dsp-correlation-id': dsp_correlation_id,
                'x-fb-request-analytics-tags': '{"network_tags":{"product":"350685531728","purpose":"none","request_category":"graphql","retry_attempt":"0"},"application_tags":"graphservice"}',
                'x-fb-http-engine': "Tigon/Liger",
                'x-fb-client-ip': "True",
                'x-fb-server-cluster': "True",
                'x-fb-conn-uuid-client': conn_uuid
            })

            response = requests.post(url, data=payload, headers=headers, verify=True, timeout=(5, 30))

            if response.status_code == 200:
                result = response.text

                # Kiểm tra lỗi trước
                error_indicators = [
                    '"error"',
                    'error_user_title',
                    'error_user_msg',
                    'FriendRequestFailureException',
                    'DUPLICATE_REQUEST',
                    'BLOCKED_BY_USER',
                    'USER_NOT_FOUND',
                    'FRIEND_REQUEST_FAILED',
                    'FRIEND_REQUEST_BLOCKED'
                ]

                if any(indicator in result for indicator in error_indicators):
                    return False

                # Kiểm tra thành công
                success_indicators = [
                    '"friend_request_send"',
                    '"friendship_status": "OUTGOING_REQUEST"',
                    '"friend_requestees"',
                    '"outgoing_friend_requests"',
                    '"count"'
                ]

                if any(indicator in result for indicator in success_indicators):
                    return True
                else:
                    # Nếu không có lỗi rõ ràng và có data response
                    if '"data"' in result and '"error"' not in result:
                        return True
                    else:
                        return False
            return False

        except Exception as e:
            return False

    def update_post_privacy(self, post_id, privacy_option):
        """Cập nhật quyền riêng tư bài viết"""
        try:
            url = "https://graph.facebook.com/graphql"

            privacy_options = {
                "EVERYONE": "300645083384735",
                "FRIENDS": "291667064279714",
                "ONLY_ME": "286958161406148",
            }

            privacy_param = privacy_options.get(privacy_option, privacy_option)

            variables_data = {
                "params": {
                    "params": json.dumps({
                        "params": json.dumps({
                            "client_input_params": {
                                "privacy_post_param": privacy_param
                            },
                            "server_params": {
                                "privacy_write_id": json.dumps({"id": post_id})
                            }
                        })
                    })
                }
            }

            payload = {
                'method': "post",
                'fb_api_req_friendly_name': "FbBloksActionRootQuery-com.bloks.www.fb.privacy.audiences.basic_write",
                'variables': json.dumps(variables_data),
            }

            response = requests.post(url, data=payload, headers=self.base_headers, verify=True, timeout=(5, 30))

            if response.status_code == 200:
                return True
            return False

        except Exception as e:
            return False
