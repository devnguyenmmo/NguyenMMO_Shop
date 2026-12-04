# ============================================================
# ROUTE: TÀI LIỆU API
# ============================================================
# Trang web hiển thị tài liệu API của hệ thống.
# Xác thực API sử dụng header: Authorization: Bearer <token>
# ============================================================

from flask import Blueprint, render_template

api_docs_bp = Blueprint('api_docs', __name__, url_prefix='/api-docs')


@api_docs_bp.route('/')
def api_docs():
    """Trang tài liệu API (xác thực qua Authorization: Bearer <token>, không lộ key_value)."""
    return render_template(
        'api_docs.html',
        user_token=None,
        auth_header_example='Authorization: Bearer <YOUR_API_TOKEN>',
    )
