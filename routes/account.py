from flask import Blueprint, render_template, redirect, url_for, flash, request, session
from flask_login import login_required, login_user, current_user
from models import db, ApiKey, LoginHistory
from forms import ChangePasswordForm, ApiKeyForm
from utils.audit import write_audit_log
from utils.ip_helper import parse_user_agent

account_bp = Blueprint('account', __name__, url_prefix='/account')


@account_bp.route('/')
@login_required
def index():
    """Trang tài khoản người dùng"""
    api_keys = ApiKey.query.filter_by(
        user_id=current_user.id,
        is_active=True
    ).order_by(ApiKey.created_at.desc()).all()

    login_histories = LoginHistory.query.filter_by(
        user_id=current_user.id
    ).order_by(LoginHistory.login_at.desc()).limit(5).all()

    # Parse User-Agent for each login history
    for login in login_histories:
        login.parsed_browser = parse_user_agent(login.user_agent)

    newly_created_key = session.pop('newly_created_api_key', None)

    return render_template('account/index.html',
                           user=current_user,
                           api_keys=api_keys,
                           login_histories=login_histories,
                           newly_created_key=newly_created_key)


@account_bp.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    """Đổi mật khẩu"""
    form = ChangePasswordForm()

    if form.validate_on_submit():
        user_obj = current_user._get_current_object()
        if not user_obj.check_password(form.current_password.data):
            flash('Mật khẩu hiện tại không đúng.', 'danger')
            return render_template('account/change_password.html', form=form, user=user_obj)

        new_pw = form.new_password.data or ''
        if len(new_pw) < 8 or len(new_pw) > 128:
            flash('Mật khẩu mới phải từ 8 đến 128 ký tự.', 'danger')
            return render_template('account/change_password.html', form=form, user=user_obj)

        user_obj.set_password(new_pw)
        user_obj.rotate_session()
        db.session.commit()
        login_user(user_obj, remember=False)
        write_audit_log(
            action='account.change_password',
            action_label='Đổi mật khẩu',
            target_type='user',
            target_id=user_obj.id,
            target_label=user_obj.username,
            status='success',
            actor=user_obj,
        )
        flash('Đổi mật khẩu thành công.', 'success')
        return redirect(url_for('account.index'))

    return render_template('account/change_password.html', form=form, user=current_user)


@account_bp.route('/api-keys/create', methods=['POST'])
@login_required
def create_api_key():
    """Tạo API key mới (tối đa 3 token)"""
    # Kiểm tra số lượng token hiện có
    active_keys_count = ApiKey.query.filter_by(
        user_id=current_user.id,
        is_active=True
    ).count()

    if active_keys_count >= 3:
        flash('Bạn chỉ có thể tạo tối đa 3 token. Vui lòng xóa token cũ trước khi tạo mới.', 'warning')
        return redirect(url_for('account.index'))

    # Tạo tên token tự động
    token_number = active_keys_count + 1
    token_name = f"Token {token_number}"

    raw_key = ApiKey.generate_key()
    api_key = ApiKey(
        user_id=current_user.id,
        key_hash=ApiKey.hash_key(raw_key),
        key_prefix=raw_key[:16],
        key_value=None,
        name=token_name,
        is_active=True
    )
    db.session.add(api_key)
    db.session.commit()

    session['newly_created_api_key'] = {
        'id': api_key.id,
        'name': token_name,
        'raw_key': raw_key,
    }
    flash(f'Token "{token_name}" đã được tạo thành công! Hãy sao chép ngay vì token sẽ không hiển thị lại.', 'success')
    return redirect(url_for('account.index'))


@account_bp.route('/api-keys/<int:key_id>/revoke', methods=['POST'])
@login_required
def revoke_api_key(key_id):
    """Thu hồi API key"""
    api_key = ApiKey.query.filter_by(
        id=key_id,
        user_id=current_user.id,
        is_active=True
    ).first_or_404()

    api_key.is_active = False
    db.session.commit()
    flash('Đã thu hồi API key.', 'info')
    return redirect(url_for('account.index'))


@account_bp.route('/api-keys/<int:key_id>/delete', methods=['POST'])
@login_required
def delete_api_key(key_id):
    """Xóa API key"""
    api_key = ApiKey.query.filter_by(
        id=key_id,
        user_id=current_user.id
    ).first_or_404()

    db.session.delete(api_key)
    db.session.commit()
    flash('Đã xóa API key.', 'success')
    return redirect(url_for('account.index'))
