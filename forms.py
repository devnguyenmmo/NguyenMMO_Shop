# ============================================================
# FORM VALIDATION
# ============================================================
# File này chứa định nghĩa các form dùng WTForms
# Dùng để validate dữ liệu đầu vào từ người dùng
# ============================================================

from math import isfinite
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, TextAreaField, FloatField, IntegerField, SelectField, BooleanField
from wtforms.validators import DataRequired, Length, NumberRange, Optional, EqualTo, ValidationError, Regexp
from flask_babel import lazy_gettext as _l, gettext as _
from models import User
from utils.order_limits import MAX_ORDER_QUANTITY


# ==================== AUTH FORMS ====================

class RegisterForm(FlaskForm):
    """Form đăng ký tài khoản mới"""
    username = StringField(_l('Username'), validators=[
        DataRequired(message=_l('Please enter a username')),
        Length(min=3, max=80, message=_l('Username must be between 3 and 80 characters'))
    ])
    email = StringField(_l('Email'), validators=[
        DataRequired(message=_l('Please enter your email')),
        Length(max=120, message=_l('Email must be at most 120 characters')),
        Regexp(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', message=_l('Invalid email address'))
    ])
    password = PasswordField(_l('Password'), validators=[
        DataRequired(message=_l('Please enter your password')),
        Length(min=8, max=128, message=_l('Password must be between 8 and 128 characters'))
    ])
    confirm_password = PasswordField(_l('Confirm password'), validators=[
        DataRequired(message=_l('Please confirm your password')),
        EqualTo('password', message=_l('Password confirmation does not match'))
    ])

    def validate_username(self, field):
        """Kiểm tra username đã tồn tại chưa"""
        if User.query.filter_by(username=field.data).first():
            raise ValidationError(_('Username or email is already in use'))

    def validate_email(self, field):
        """Kiểm tra email đã tồn tại chưa"""
        if User.query.filter_by(email=field.data).first():
            raise ValidationError(_('Username or email is already in use'))


class LoginForm(FlaskForm):
    """Form đăng nhập"""
    username = StringField(_l('Username or email'), validators=[
        DataRequired(message=_l('Please enter your username or email'))
    ])
    password = PasswordField(_l('Password'), validators=[
        DataRequired(message=_l('Please enter your password'))
    ])


class ChangePasswordForm(FlaskForm):
    """Form đổi mật khẩu"""
    current_password = PasswordField(_l('Current password'), validators=[
        DataRequired(message=_l('Please enter your current password'))
    ])
    new_password = PasswordField(_l('New password'), validators=[
        DataRequired(message=_l('Please enter a new password')),
        Length(min=8, max=128, message=_l('New password must be between 8 and 128 characters'))
    ])
    confirm_new_password = PasswordField(_l('Confirm new password'), validators=[
        DataRequired(message=_l('Please confirm the new password')),
        EqualTo('new_password', message=_l('Password confirmation does not match'))
    ])


class ApiKeyForm(FlaskForm):
    """Form tạo API key"""
    name = StringField(_l('API key name'), validators=[
        DataRequired(message=_l('Please enter an API key name')),
        Length(max=100, message=_l('API key name must be at most 100 characters'))
    ])


# ==================== USER MANAGEMENT FORMS ====================

class UserForm(FlaskForm):
    """Form thêm/sửa user (admin)"""
    username = StringField('Tên đăng nhập', validators=[
        DataRequired(message='Vui lòng nhập tên đăng nhập'),
        Length(min=3, max=80, message='Tên đăng nhập phải từ 3-80 ký tự')
    ])
    email = StringField('Email', validators=[
        DataRequired(message='Vui lòng nhập email'),
        Length(max=120, message='Email tối đa 120 ký tự'),
        Regexp(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', message='Email không hợp lệ')
    ])
    password = PasswordField('Mật khẩu', validators=[
        Optional(),
        Length(min=8, max=128, message='Mật khẩu phải từ 8 đến 128 ký tự')
    ])  # Optional khi edit
    role = SelectField('Vai trò', choices=[('user', 'Người dùng'), ('admin', 'Quản trị')],
                       validators=[DataRequired(message='Vui lòng chọn vai trò')])
    comment_token_concurrency_limit = IntegerField('Số luồng bình luận tối đa', validators=[
        DataRequired(message='Vui lòng nhập số luồng tối đa'),
        NumberRange(min=1, max=200, message='Số luồng tối đa phải từ 1 đến 200')
    ], default=5)
    is_active = BooleanField('Tài khoản hoạt động')


# ==================== CATEGORY FORMS ====================

class CategoryForm(FlaskForm):
    """Form thêm/sửa danh mục (admin)"""
    name = StringField('Tên danh mục', validators=[
        DataRequired(message='Vui lòng nhập tên danh mục'),
        Length(max=100, message='Tên danh mục không quá 100 ký tự')
    ])
    icon = StringField('URL Icon/Ảnh', validators=[Optional()])
    description = TextAreaField('Mô tả', validators=[Optional()])


# ==================== PRODUCT FORMS ====================

class ProductForm(FlaskForm):
    """Form thêm/sửa sản phẩm (admin)"""
    name = StringField('Tên sản phẩm', validators=[
        DataRequired(message='Vui lòng nhập tên sản phẩm'),
        Length(max=200, message='Tên sản phẩm không quá 200 ký tự')
    ])
    description = TextAreaField('Mô tả', validators=[Optional()])
    price = FloatField('Giá (VND)', validators=[
        DataRequired(message='Vui lòng nhập giá'),
        NumberRange(min=0, message='Giá phải lớn hơn hoặc bằng 0')
    ])
    original_price = FloatField('Giá gốc (VND)', validators=[Optional(), NumberRange(min=0)])
    sale_duration_hours = IntegerField('Thời lượng giảm giá (giờ)', validators=[Optional(), NumberRange(min=1, max=8760)])
    sale_repeat = BooleanField('Lặp đếm ngược không giới hạn')
    sale_restart = BooleanField('Bắt đầu lại đếm ngược khi lưu')

    def validate_price(self, field):
        if not isfinite(field.data):
            raise ValidationError('Giá phải là số hữu hạn.')

    def validate_original_price(self, field):
        if not isfinite(field.data) or self.price.data is None or field.data <= self.price.data:
            raise ValidationError('Giá gốc phải lớn hơn giá bán.')
        if not self.sale_duration_hours.data:
            raise ValidationError('Vui lòng nhập thời lượng giảm giá.')

    def validate_sale_duration_hours(self, field):
        if not self.original_price.data:
            raise ValidationError('Vui lòng nhập giá gốc.')

    def validate_sale_restart(self, field):
        if field.data and self.sale_repeat.data:
            raise ValidationError('Chỉ được chọn 1 trong 2: Lặp đếm ngược không giới hạn hoặc Bắt đầu lại đếm ngược khi lưu.')

    def apply_sale(self, product):
        from models import _utc_now
        original = self.original_price.data
        hours = self.sale_duration_hours.data if original else None
        repeat = bool(self.sale_repeat.data) if original else False
        changed = (product.original_price, product.sale_duration_hours, product.sale_repeat) != (original, hours, repeat)
        product.original_price = original
        product.sale_duration_hours = hours
        product.sale_repeat = repeat
        if not original:
            product.sale_started_at = None
        elif changed or self.sale_restart.data or not product.sale_started_at:
            product.sale_started_at = _utc_now()

    stock = IntegerField('Số lượng tồn kho', validators=[Optional()], default=0)
    category_id = SelectField('Danh mục', coerce=int, validators=[
        DataRequired(message='Vui lòng chọn danh mục')
    ])
    image = StringField('URL Ảnh', validators=[Optional()])


class BuyProductForm(FlaskForm):
    """Form mua sản phẩm"""
    quantity = IntegerField(_l('Quantity'), validators=[
        DataRequired(message=_l('Please enter a quantity')),
        NumberRange(min=1, max=MAX_ORDER_QUANTITY, message=_l('Số lượng phải từ 1 đến 50.000'))
    ])


# ==================== ORDER FORMS ====================

class OrderStatusForm(FlaskForm):
    """Form cập nhật trạng thái đơn hàng (admin)"""
    status = SelectField('Trạng thái',
                          choices=[
                              ('pending', 'Chờ xác nhận'),
                              ('confirmed', 'Đã xác nhận'),
                              ('shipped', 'Đang giao'),
                              ('delivered', 'Đã giao'),
                              ('cancelled', 'Đã hủy')
                          ],
                          validators=[DataRequired(message='Vui lòng chọn trạng thái')])


# ==================== WALLET FORMS ====================

class DepositForm(FlaskForm):
    """Form nạp tiền vào ví"""
    amount = FloatField('Số tiền nạp (VND)', validators=[
        DataRequired(message='Vui lòng nhập số tiền'),
        NumberRange(min=10000, message='Số tiền tối thiểu là 10,000 VND')
    ])
