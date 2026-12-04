# ============================================================
# ROUTE: XÁC THỰC (AUTH)
# ============================================================
# Chứa các route: đăng ký, đăng nhập, đăng xuất, xác thực OTP
# ============================================================

import math
import re
import time
from flask import Blueprint, render_template, redirect, url_for, flash, request, session, jsonify, make_response
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash
from models import db, User, LoginHistory, EmailVerification
from forms import RegisterForm, LoginForm
from datetime import datetime, timedelta
from app.utils.datetime_utils import utc_now
from utils.email_helper import generate_otp, send_verification_email
from utils.ip_helper import get_real_ip
from utils.audit import write_audit_log
from utils.rate_limit import hit as _rl_hit, is_rate_limit_enabled, limiter as _rl_limiter
from utils.url_safety import safe_redirect_target

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')

_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
_RESET_TOKEN_TTL_SEC = 600


# Backward-compatible wrappers delegating to utils.rate_limit.limiter (used by tests & M3).
class _CompatRateBuckets(dict):
    def clear(self):
        super().clear()
        _rl_limiter.reset()


_RATE_BUCKETS = _CompatRateBuckets()


def _rate_hit(key, max_attempts, window_sec):
    """True nếu vượt giới hạn (đã ghi nhận attempt hiện tại)."""
    allowed, _ = _rl_hit(key, max_attempts, window_sec)
    return not allowed


def _rate_remaining(key, max_attempts, window_sec):
    if not is_rate_limit_enabled():
        return max_attempts
    return _rl_limiter.remaining(key, max_attempts, window_sec)


def _issue_reset_session(verification):
    reset_token = verification.issue_reset_token()
    db.session.commit()
    session.pop('reset_otp_pending', None)
    session['reset_password_data'] = {
        'email': verification.email,
        'verification_id': verification.id,
        'reset_token': reset_token,
        'expires_at': time.time() + _RESET_TOKEN_TTL_SEC,
    }


def _validate_reset_session():
    reset_data = session.get('reset_password_data')
    if not isinstance(reset_data, dict):
        return None, None
    raw_email = reset_data.get('email')
    email = raw_email.strip() if isinstance(raw_email, str) else ''
    verification_id = reset_data.get('verification_id')
    reset_token = reset_data.get('reset_token')
    expires_at = reset_data.get('expires_at')
    if (
        not email
        or type(verification_id) is not int
        or verification_id <= 0
        or not isinstance(reset_token, str)
        or not reset_token
        or not isinstance(expires_at, (int, float))
        or isinstance(expires_at, bool)
        or not math.isfinite(expires_at)
        or expires_at <= time.time()
    ):
        session.pop('reset_password_data', None)
        return None, None
    verification = EmailVerification.query.filter_by(
        id=verification_id,
        purpose='reset_password',
        is_verified=True,
    ).first()
    if (
        verification is None
        or verification.email.lower() != email.lower()
        or verification.is_expired()
        or not verification.verify_reset_token(reset_token)
    ):
        session.pop('reset_password_data', None)
        return None, None
    return reset_data, verification


@auth_bp.route('/')
def auth_unified():
    """Trang xác thực tích hợp (đăng nhập/đăng ký/quên mật khẩu)"""
    return render_template('auth/auth_unified.html')


@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    """Đăng ký tài khoản mới"""
    if current_user.is_authenticated:
        return redirect(url_for('main.home'))

    form = RegisterForm()

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        if not username or len(username) < 3 or len(username) > 80:
            flash('Tên đăng nhập phải từ 3 đến 80 ký tự.', 'warning')
            return redirect(url_for('auth.login'))
        if not email or len(email) > 120 or not _EMAIL_RE.match(email):
            flash('Email không hợp lệ.', 'warning')
            return redirect(url_for('auth.login'))
        if not password or len(password) < 8 or len(password) > 128:
            flash('Mật khẩu phải từ 8 đến 128 ký tự.', 'warning')
            return redirect(url_for('auth.login'))
        if password != confirm_password:
            flash('Mật khẩu xác nhận không khớp.', 'warning')
            return redirect(url_for('auth.login'))

        existing_user = User.query.filter(
            (db.func.lower(User.username) == username.lower())
            | (db.func.lower(User.email) == email.lower())
        ).first()
        if existing_user:
            # Equalize password-hashing work on duplicate registration attempts.
            generate_password_hash(password)
            flash('Không thể đăng ký với thông tin này. Vui lòng kiểm tra lại hoặc đăng nhập.', 'danger')
            return redirect(url_for('auth.login'))

        user = User(
            username=username,
            email=email,
            role='user',
            is_active=True
        )
        user.set_password(password)

        try:
            db.session.add(user)
            db.session.commit()
            flash('Đăng ký thành công! Vui lòng đăng nhập.', 'success')
            write_audit_log(
                action='auth.register',
                action_label='Đăng ký tài khoản',
                target_type='user',
                target_id=user.id,
                target_label=user.username,
                status='success',
                actor=user,
                metadata={'username': user.username, 'email': user.email, 'role': user.role},
            )
            return redirect(url_for('auth.login'))
        except Exception as e:
            db.session.rollback()
            write_audit_log(
                action='auth.register',
                action_label='Đăng ký tài khoản thất bại',
                target_type='user',
                target_label=username,
                status='failed',
                message=str(e)[:200],
            )
            flash('Đã xảy ra lỗi. Vui lòng thử lại.', 'danger')
            return redirect(url_for('auth.login'))

    return render_template('auth/login.html', form=form, initial_form='register')


@auth_bp.route('/verify-register', methods=['GET', 'POST'])
def verify_register():
    """Đăng ký tài khoản mới - Bước 2: Xác thực OTP"""
    if current_user.is_authenticated:
        return redirect(url_for('main.home'))

    # Kiểm tra có dữ liệu đăng ký trong session không
    register_data = session.get('register_data')
    if not register_data:
        flash('Phiên đăng ký đã hết hạn. Vui lòng đăng ký lại.', 'warning')
        return redirect(url_for('auth.register'))

    if request.method == 'POST':
        otp_input = request.form.get('otp_code', '').strip()
        ip = get_real_ip()
        email_key = register_data['email'].strip().lower()

        ok_ip, retry_ip = _rl_hit(f"otp_register:{ip}", 10, 300)
        ok_email, retry_email = _rl_hit(f"otp_register_email:{email_key}", 10, 300)
        if not ok_ip or not ok_email:
            flash('Nhập sai OTP quá nhiều lần. Vui lòng thử lại sau 5 phút.', 'danger')
            resp = make_response(
                render_template('auth/verify_otp.html', email=register_data['email'], purpose='register'),
                429,
            )
            resp.headers['Retry-After'] = str(max(retry_ip, retry_email, 1))
            return resp

        if not otp_input:
            flash('Vui lòng nhập mã xác thực.', 'warning')
            return render_template('auth/verify_otp.html', email=register_data['email'], purpose='register')

        # Tìm mã OTP mới nhất chưa được xác thực
        verification = EmailVerification.query.filter_by(
            email=register_data['email'],
            purpose='register',
            is_verified=False
        ).order_by(EmailVerification.created_at.desc()).first()

        if not verification:
            flash('Không tìm thấy mã xác thực. Vui lòng đăng ký lại.', 'danger')
            session.pop('register_data', None)
            return redirect(url_for('auth.register'))

        # Xác thực OTP
        success, message = verification.verify(otp_input)
        db.session.commit()

        if success:
            reg_pw = register_data.get('password', '')
            if len(reg_pw) < 8 or len(reg_pw) > 128:
                session.pop('register_data', None)
                flash('Mật khẩu phải từ 8 đến 128 ký tự.', 'danger')
                return redirect(url_for('auth.register'))

            existing_user = User.query.filter(
                (db.func.lower(User.username) == register_data['username'].lower())
                | (db.func.lower(User.email) == register_data['email'].lower())
            ).first()
            if existing_user:
                flash('Không thể đăng ký với thông tin này. Vui lòng kiểm tra lại.', 'danger')
                session.pop('register_data', None)
                return redirect(url_for('auth.register'))

            # Tạo user mới
            user = User(
                username=register_data['username'],
                email=register_data['email'],
                role='user',
                is_active=True
            )
            user.set_password(reg_pw)

            try:
                db.session.add(user)
                db.session.commit()

                # Xóa dữ liệu session
                session.pop('register_data', None)

                flash('Đăng ký thành công! Vui lòng đăng nhập.', 'success')
                return redirect(url_for('auth.login'))
            except Exception as e:
                db.session.rollback()
                flash('Đã xảy ra lỗi khi tạo tài khoản. Vui lòng thử lại.', 'danger')
        else:
            flash(message, 'danger')

    return render_template('auth/verify_otp.html', email=register_data['email'], purpose='register')


@auth_bp.route('/resend-otp/<purpose>', methods=['POST'])
def resend_otp(purpose):
    """Gửi lại mã OTP (POST + CSRF)"""
    ip = get_real_ip()
    ok_ip, retry_ip = _rl_hit(f"otp_resend:{ip}", 5, 300)
    if not ok_ip:
        flash('Gửi OTP quá nhiều lần. Vui lòng thử lại sau 5 phút.', 'danger')
        resp = make_response(redirect(url_for('auth.login')), 429)
        resp.headers['Retry-After'] = str(max(retry_ip, 1))
        return resp
    if purpose == 'register':
        register_data = session.get('register_data')
        if not isinstance(register_data, dict) or not register_data.get('email'):
            flash('Phiên đã hết hạn.', 'warning')
            return redirect(url_for('auth.register'))
        email = register_data['email']
    elif purpose == 'reset_password':
        pending = session.get('reset_otp_pending')
        if not isinstance(pending, dict) or not pending.get('email'):
            flash('Phiên đã hết hạn.', 'warning')
            return redirect(url_for('auth.forgot_password'))
        email = pending['email']
    else:
        flash('Yêu cầu không hợp lệ.', 'danger')
        return redirect(url_for('main.home'))

    ok_email, retry_email = _rl_hit(f"otp_resend_email:{email.strip().lower()}", 3, 300)
    if not ok_email:
        flash('Gửi OTP quá nhiều lần. Vui lòng thử lại sau ít phút.', 'danger')
        resp = make_response(render_template('auth/verify_otp.html', email=email, purpose=purpose), 429)
        resp.headers['Retry-After'] = str(max(retry_email, 1))
        return resp

    otp_code = str(generate_otp())
    EmailVerification.query.filter(
        db.func.lower(EmailVerification.email) == email.strip().lower(),
        EmailVerification.purpose == purpose,
        EmailVerification.is_verified.is_(False),
    ).delete(synchronize_session=False)

    should_send = True
    target_email = email
    if purpose == 'reset_password':
        user = User.query.filter(db.func.lower(User.email) == email.strip().lower()).first()
        should_send = user is not None
        if user is not None:
            target_email = user.email

    if should_send:
        verification = EmailVerification(
            email=target_email,
            otp_code='******',
            purpose=purpose,
            expires_at=utc_now() + timedelta(minutes=5),
        )
        verification.set_otp(otp_code)
        db.session.add(verification)
        db.session.commit()
        send_verification_email(target_email, otp_code, purpose=purpose)
    else:
        db.session.commit()
        EmailVerification.hash_value(otp_code)

    flash('Nếu thông tin hợp lệ, mã xác thực mới đã được gửi đến email của bạn.', 'info')

    if purpose == 'register':
        return redirect(url_for('auth.verify_register'))
    else:
        return redirect(url_for('auth.verify_reset_password'))


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    """Đăng nhập bằng username hoặc email"""
    if current_user.is_authenticated:
        return redirect(url_for('main.home'))

    form = LoginForm()

    if form.validate_on_submit():
        ip = get_real_ip()
        login_name = (form.username.data or '').strip().lower()
        ip_rem = _rate_remaining(f'login_fail_ip:{ip}', 10, 300)
        user_rem = _rate_remaining(f'login_fail_user:{login_name}', 20, 900)
        if ip_rem <= 0 or user_rem <= 0:
            flash('Đăng nhập sai quá nhiều lần. Vui lòng thử lại sau ít phút.', 'danger')
            resp = make_response(render_template('auth/login.html', form=form), 429)
            resp.headers['Retry-After'] = '300' if ip_rem <= 0 else '900'
            return resp
        # Tìm user bằng username hoặc email
        user = User.query.filter(
            (User.username == form.username.data) | (User.email == form.username.data)
        ).first()

        if user and user.check_password(form.password.data):
            if not user.is_active:
                flash('Tài khoản của bạn đã bị khóa. Liên hệ admin.', 'warning')
                write_audit_log(
                    action='auth.login',
                    action_label='Đăng nhập thất bại (tài khoản bị khóa)',
                    target_type='user',
                    target_id=user.id,
                    target_label=user.username,
                    status='warning',
                    metadata={'reason': 'account_locked'},
                )
                return render_template('auth/login.html', form=form)

            session.pop('register_data', None)
            session.pop('reset_otp_pending', None)
            session.pop('reset_password_data', None)
            login_user(user, remember=True)
            session.permanent = True

            login_history = LoginHistory(
                user_id=user.id,
                ip_address=get_real_ip(),
                user_agent=request.headers.get('User-Agent')
            )
            db.session.add(login_history)
            db.session.commit()

            flash(f'Chào mừng {user.username}!', 'success')

            write_audit_log(
                action='auth.login',
                action_label='Đăng nhập',
                target_type='user',
                target_id=user.id,
                target_label=user.username,
                status='success',
                actor=user,
            )

            # Chuyển hướng về trang trước đó hoặc trang chủ (chỉ URL nội bộ an toàn)
            next_page = request.args.get('next') or request.form.get('next')
            return redirect(safe_redirect_target(next_page, fallback=url_for('main.home'), same_host=request.host))
        else:
            ok_ip, retry_ip = _rl_hit(f'login_fail_ip:{ip}', 10, 300)
            ok_user, retry_user = _rl_hit(f'login_fail_user:{login_name}', 20, 900)
            flash('Tên đăng nhập hoặc mật khẩu không đúng.', 'danger')
            # Log failed - không biết user nào, ghi lại identifier dạng partial
            attempted = (form.username.data or '')[:30]
            write_audit_log(
                action='auth.login',
                action_label='Đăng nhập thất bại',
                target_type='user',
                target_label=attempted,
                status='failed',
                metadata={'reason': 'invalid_credentials'},
            )
            if not ok_ip or not ok_user:
                resp = make_response(render_template('auth/login.html', form=form), 429)
                resp.headers['Retry-After'] = str(max(retry_ip if not ok_ip else 0, retry_user if not ok_user else 0, 1))
                return resp

    return render_template('auth/login.html', form=form)


@auth_bp.route('/logout', methods=['POST'])
@login_required
def logout():
    """Đăng xuất (POST + CSRF + rotate session)"""
    user_snapshot = {'id': current_user.id, 'username': current_user.username, 'email': current_user.email, 'role': current_user.role}
    current_user.rotate_session()
    db.session.commit()
    logout_user()
    session.clear()
    flash('Bạn đã đăng xuất thành công.', 'info')
    write_audit_log(
        action='auth.logout',
        action_label='Đăng xuất',
        target_type='user',
        target_id=user_snapshot['id'],
        target_label=user_snapshot['username'],
        status='success',
        metadata=user_snapshot,
    )
    return redirect(url_for('auth.login'))


@auth_bp.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """Quên mật khẩu"""
    if current_user.is_authenticated:
        return redirect(url_for('main.home'))

    if request.method == 'POST':
        send_otp_only = request.form.get('send_otp_only') == 'true'
        has_otp_field = 'otp_code' in request.form

        # Nhánh 1: Gửi OTP (JSON API hoặc standard form submit email)
        if send_otp_only or not has_otp_field:
            email = request.form.get('email', '').strip()
            if not email:
                if send_otp_only:
                    return jsonify({'success': False, 'message': 'Vui lòng nhập email'}), 400
                flash('Vui lòng nhập email.', 'warning')
                return render_template('auth/forgot_password.html')

            ip = get_real_ip()
            normalized_email = email.lower()
            ok_ip, retry_ip = _rl_hit(f"otp_forgot_send_ip:{ip}", 5, 300)
            if not ok_ip:
                if send_otp_only:
                    resp = jsonify({'success': False, 'message': 'Bạn thao tác quá nhanh. Vui lòng thử lại sau ít phút.', 'retry_after': retry_ip})
                    resp.status_code = 429
                    resp.headers['Retry-After'] = str(max(retry_ip, 1))
                    return resp
                flash('Bạn thao tác quá nhanh. Vui lòng thử lại sau ít phút.', 'danger')
                resp = make_response(render_template('auth/forgot_password.html'), 429)
                resp.headers['Retry-After'] = str(max(retry_ip, 1))
                return resp

            ok_email, _ = _rl_hit(f"otp_forgot_send_email:{normalized_email}", 3, 900)

            # Không bao giờ cấp reset_password_data trước khi xác thực OTP!
            session.pop('reset_password_data', None)
            session['reset_otp_pending'] = {
                'email': email,
                'initiated_at': time.time(),
            }

            if ok_email:
                user = User.query.filter(db.func.lower(User.email) == normalized_email).first()
                otp_code = str(generate_otp())
                if user is not None:
                    EmailVerification.query.filter(
                        db.func.lower(EmailVerification.email) == user.email.lower(),
                        EmailVerification.purpose == 'reset_password',
                        EmailVerification.is_verified.is_(False),
                    ).delete(synchronize_session=False)
                    verification = EmailVerification(
                        email=user.email,
                        otp_code='******',
                        purpose='reset_password',
                        expires_at=utc_now() + timedelta(minutes=5),
                    )
                    verification.set_otp(otp_code)
                    db.session.add(verification)
                    db.session.commit()
                    send_verification_email(user.email, otp_code, purpose="reset_password")
                else:
                    EmailVerification.hash_value(otp_code)

            if send_otp_only:
                return jsonify({'success': True, 'message': 'Nếu email tồn tại, mã xác thực đã được gửi'}), 200
            flash('Nếu email tồn tại, mã xác thực đã được gửi đến email của bạn.', 'info')
            return redirect(url_for('auth.verify_reset_password'))

        # Nhánh 2: Submit form kèm OTP từ trang auth
        otp_code = request.form.get('otp_code', '').strip()
        pending = session.get('reset_otp_pending')
        ip = get_real_ip()

        ok_ip, retry_ip = _rl_hit(f"otp_forgot:{ip}", 10, 300)
        if not ok_ip:
            flash('Nhập sai OTP quá nhiều lần. Vui lòng thử lại sau 5 phút.', 'danger')
            resp = make_response(redirect(url_for('auth.login')), 429)
            resp.headers['Retry-After'] = str(max(retry_ip, 1))
            return resp

        if not isinstance(pending, dict) or not pending.get('email'):
            flash('Phiên đã hết hạn. Vui lòng thử lại.', 'warning')
            return redirect(url_for('auth.forgot_password'))

        if not otp_code:
            flash('Vui lòng nhập mã xác thực.', 'warning')
            return redirect(url_for('auth.verify_reset_password'))

        email_norm = pending['email'].strip().lower()
        ok_email, retry_email = _rl_hit(f"otp_reset_email:{email_norm}", 10, 300)
        if not ok_email:
            flash('Nhập sai OTP quá nhiều lần. Vui lòng thử lại sau 5 phút.', 'danger')
            resp = make_response(render_template('auth/verify_otp.html', email=pending['email'], purpose='reset_password'), 429)
            resp.headers['Retry-After'] = str(max(retry_email, 1))
            return resp

        verification = EmailVerification.query.filter(
            db.func.lower(EmailVerification.email) == email_norm,
            EmailVerification.purpose == 'reset_password',
            EmailVerification.is_verified.is_(False),
        ).order_by(EmailVerification.created_at.desc()).first()

        if not verification:
            flash('Không tìm thấy mã xác thực.', 'danger')
            return redirect(url_for('auth.forgot_password'))

        success, message = verification.verify(otp_code)
        db.session.commit()

        if success:
            _issue_reset_session(verification)
            flash('Xác thực thành công! Vui lòng nhập mật khẩu mới.', 'success')
            return redirect(url_for('auth.reset_password'))
        flash(message, 'danger')
        return redirect(url_for('auth.verify_reset_password'))

    return render_template('auth/forgot_password.html')


@auth_bp.route('/verify-reset-password', methods=['GET', 'POST'])
def verify_reset_password():
    """Quên mật khẩu - Bước 2: Xác thực OTP"""
    if current_user.is_authenticated:
        return redirect(url_for('main.home'))

    pending = session.get('reset_otp_pending')
    if not isinstance(pending, dict) or not pending.get('email'):
        flash('Phiên đã hết hạn. Vui lòng thử lại.', 'warning')
        return redirect(url_for('auth.forgot_password'))

    email_display = pending['email']
    email_norm = email_display.strip().lower()

    if request.method == 'POST':
        otp_input = request.form.get('otp_code', '').strip()
        ip = get_real_ip()

        ok_ip, retry_ip = _rl_hit(f"otp_reset:{ip}", 10, 300)
        ok_email, retry_email = _rl_hit(f"otp_reset_email:{email_norm}", 10, 300)
        if not ok_ip or not ok_email:
            flash('Nhập sai OTP quá nhiều lần. Vui lòng thử lại sau 5 phút.', 'danger')
            resp = make_response(
                render_template('auth/verify_otp.html', email=email_display, purpose='reset_password'),
                429,
            )
            resp.headers['Retry-After'] = str(max(retry_ip, retry_email, 1))
            return resp

        if not otp_input:
            flash('Vui lòng nhập mã xác thực.', 'warning')
            return render_template('auth/verify_otp.html', email=email_display, purpose='reset_password')

        verification = EmailVerification.query.filter(
            db.func.lower(EmailVerification.email) == email_norm,
            EmailVerification.purpose == 'reset_password',
            EmailVerification.is_verified.is_(False),
        ).order_by(EmailVerification.created_at.desc()).first()

        if not verification:
            flash('Không tìm thấy mã xác thực. Vui lòng thử lại.', 'danger')
            return redirect(url_for('auth.forgot_password'))

        success, message = verification.verify(otp_input)
        db.session.commit()

        if success:
            _issue_reset_session(verification)
            flash('Xác thực thành công! Vui lòng nhập mật khẩu mới.', 'success')
            return redirect(url_for('auth.reset_password'))
        flash(message, 'danger')

    return render_template('auth/verify_otp.html', email=email_display, purpose='reset_password')


@auth_bp.route('/reset-password', methods=['GET', 'POST'])
def reset_password():
    """Quên mật khẩu - Bước 3: Đặt mật khẩu mới"""
    if current_user.is_authenticated:
        return redirect(url_for('main.home'))

    reset_data, verification = _validate_reset_session()
    if not reset_data or not verification:
        flash('Phiên đặt lại mật khẩu không hợp lệ hoặc đã hết hạn. Vui lòng thử lại.', 'warning')
        return redirect(url_for('auth.forgot_password'))

    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')

        if not password or not confirm_password:
            flash('Vui lòng nhập đầy đủ thông tin.', 'warning')
            return render_template('auth/reset_password.html')

        if password != confirm_password:
            flash('Mật khẩu xác nhận không khớp.', 'danger')
            return render_template('auth/reset_password.html')

        if len(password) < 8 or len(password) > 128:
            flash('Mật khẩu phải từ 8 đến 128 ký tự.', 'danger')
            return render_template('auth/reset_password.html')

        # Tiêu thụ toàn bộ OTP reset_password nguyên tử trong transaction
        deleted = EmailVerification.query.filter(
            db.func.lower(EmailVerification.email) == verification.email.lower(),
            EmailVerification.purpose == 'reset_password',
        ).delete(synchronize_session=False)
        if deleted < 1:
            db.session.rollback()
            session.pop('reset_password_data', None)
            flash('Mã xác thực đã được sử dụng hoặc hết hạn. Vui lòng thử lại.', 'warning')
            return redirect(url_for('auth.forgot_password'))

        user = User.query.filter(
            db.func.lower(User.email) == verification.email.lower()
        ).first()
        if user:
            user.set_password(password)
            user.rotate_session()
            db.session.commit()

            session.pop('reset_password_data', None)

            flash('Đặt lại mật khẩu thành công! Vui lòng đăng nhập.', 'success')
            write_audit_log(
                action='auth.reset_password',
                action_label='Đặt lại mật khẩu',
                target_type='user',
                target_id=user.id,
                target_label=user.username,
                status='success',
                metadata={'username': user.username},
            )
            return redirect(url_for('auth.login'))
        else:
            db.session.commit()
            session.pop('reset_password_data', None)
            flash('Không tìm thấy tài khoản.', 'danger')
            return redirect(url_for('auth.forgot_password'))

    return render_template('auth/reset_password.html')
