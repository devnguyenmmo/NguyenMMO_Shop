import json
import unittest

from services.facebook_comment_checker import detect_comment_image


TARGET_ID = "777001"
PHOTO_ID = "122127308799174130"


def comment_node(comment_id=TARGET_ID, text="Target comment", attachments=None, author_extra=None):
    node = {
        "id": comment_id,
        "legacy_fbid": comment_id,
        "body": {"text": text},
        "author": {"name": "Tester", **(author_extra or {})},
    }
    if attachments is not None:
        node["attachments"] = attachments
    return node


def photo_attachment(photo_id=PHOTO_ID):
    return {
        "style_list": ["photo", "fallback"],
        "style_type_renderer": {
            "__typename": "StoryAttachmentPhotoStyleRenderer",
            "attachment": {
                "url": f"https://www.facebook.com/photo.php?fbid={photo_id}&set=p.{photo_id}&type=3",
                "target": {"__typename": "Photo", "id": photo_id},
                "media": {
                    "__typename": "Photo",
                    "id": photo_id,
                    "image": {"uri": "https://scontent.example/photo.jpg", "width": 225, "height": 225},
                    "blurred_image": {"uri": "https://scontent.example/photo-blur.jpg"},
                    "massive_image": {"width": 960, "height": 960},
                    "accessibility_caption": "Attached photo",
                },
            },
        },
    }


class DetectCommentImageTests(unittest.TestCase):
    def detect(self, target, nodes):
        raw_nodes = [json.dumps(node, ensure_ascii=True) for node in nodes]
        response = "\n".join(raw_nodes)
        return detect_comment_image(response, target, comment_objects=raw_nodes)

    def test_story_attachment_photo_is_detected(self):
        result = self.detect(TARGET_ID, [comment_node(attachments=[photo_attachment()])])
        self.assertTrue(result["hasImage"])
        self.assertEqual(result["confidence"], "high")

    def test_emoji_is_not_detected_as_photo(self):
        node = comment_node(attachments=[{"emoji": {"uri": "https://static.xx.fbcdn.net/images/emoji.php/x.png"}}])
        result = self.detect(TARGET_ID, [node])
        self.assertTrue(result["foundComment"])
        self.assertFalse(result["hasImage"])

    def test_avatar_is_not_detected_as_photo(self):
        avatar = {"profile_picture": {"uri": "https://scontent.example/t1.30497-1/avatar.jpg", "width": 40, "height": 40}}
        result = self.detect(TARGET_ID, [comment_node(author_extra=avatar)])
        self.assertFalse(result["hasImage"])

    def test_photo_id_without_url_or_image_uri_is_not_an_attachment(self):
        unresolved = {
            "style_list": ["photo"],
            "style_type_renderer": {
                "__typename": "StoryAttachmentPhotoStyleRenderer",
                "attachment": {
                    "target": {"__typename": "Photo", "id": "1009659988336071"}
                },
            },
        }
        result = self.detect(TARGET_ID, [comment_node(attachments=[unresolved])])
        self.assertTrue(result["foundComment"])
        self.assertFalse(result["hasImage"])
        self.assertEqual(result["images"], [])

    def test_unresolved_photo_id_is_removed_from_mixed_attachments(self):
        unresolved = {
            "style_list": ["photo"],
            "style_type_renderer": {
                "__typename": "StoryAttachmentPhotoStyleRenderer",
                "attachment": {"target": {"__typename": "Photo", "id": "1009659988336071"}},
            },
        }
        node = comment_node(attachments=[photo_attachment(), unresolved])
        result = self.detect(TARGET_ID, [node])
        self.assertTrue(result["hasImage"])
        self.assertEqual(len(result["images"]), 1)
        self.assertEqual(result["images"][0]["photoId"], PHOTO_ID)

    def test_photo_from_another_comment_is_not_used(self):
        other = comment_node("888002", "Other comment", [photo_attachment("999003")])
        result = self.detect(TARGET_ID, [comment_node(), other])
        self.assertTrue(result["foundComment"])
        self.assertFalse(result["hasImage"])

    def test_large_json_blob_does_not_leak_photo_between_comments(self):
        payload = {
            "comments": [
                comment_node(),
                comment_node("888002", "Other comment", [photo_attachment("999003")]),
            ]
        }
        raw = json.dumps(payload)
        result = detect_comment_image(raw, TARGET_ID, comment_objects=[raw])
        self.assertTrue(result["foundComment"])
        self.assertFalse(result["hasImage"])
        self.assertEqual(result["confidence"], "high")

    def test_expected_photo_id_is_returned(self):
        text = "Tổng lực lên bài phát lộc, cơ hội hiếm có cho anh em hệ đầu tư\u200d"
        result = self.detect("Tổng lực lên bài phát lộc", [comment_node(text=text, attachments=[photo_attachment()])])
        self.assertTrue(result["hasImage"])
        self.assertEqual(result["images"][0]["photoId"], PHOTO_ID)
        self.assertEqual(result["images"][0]["width"], 960)

    def test_html_article_photo_has_medium_confidence(self):
        raw = f'''
        <div role="article" aria-label="Bình luận dưới tên Tester">
          <span>Target HTML comment</span>
          <a href="https://www.facebook.com/photo.php?fbid={PHOTO_ID}&amp;set=p.{PHOTO_ID}">
            <img data-visualcompletion="media-vc-image" src="https://scontent.example/comment-photo.jpg">
          </a>
        </div>
        '''
        result = detect_comment_image(raw, "Target HTML comment")
        self.assertTrue(result["hasImage"])
        self.assertEqual(result["confidence"], "medium")
        self.assertEqual(result["images"][0]["photoId"], PHOTO_ID)


if __name__ == "__main__":
    unittest.main()
