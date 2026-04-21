from datetime import datetime, timedelta

from flask import Blueprint, current_app, jsonify, make_response, request
from flask_jwt_extended import (
    create_access_token,
    create_refresh_token,
    decode_token,
    get_jwt,
    get_jwt_identity,
    jwt_required,
    set_access_cookies,
    set_refresh_cookies,
    unset_jwt_cookies,
)
from sqlalchemy import or_

from extensions import bcrypt, db, limiter
from models.db import AuditLog, PasswordReset, Session, User
from utils.rbac import roles_required
from utils.security import generate_secure_token, sha256_hash
from utils.validators import (
    clean_text,
    role_from_signup,
    validate_email,
    validate_password_strength,
    validate_username,
)


auth_bp = Blueprint("auth", __name__)


def _client_ip() -> str:
    xff = request.headers.get("X-Forwarded-For", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "0.0.0.0"


def _device_info() -> str:
    return clean_text(request.headers.get("User-Agent", "unknown-device"), max_len=255)


def _log_action(user_id: int | None, action: str) -> None:
    db.session.add(AuditLog(user_id=user_id, action=action, ip_address=_client_ip()))


def _public_csrf_valid() -> bool:
    cookie_token = request.cookies.get("public_csrf")
    header_token = request.headers.get("X-CSRF-TOKEN")
    if not cookie_token or not header_token:
        return False
    return cookie_token == header_token


def _public_csrf_error_response():
    token = generate_secure_token(24)
    response = make_response(
        jsonify(
            {
                "message": "CSRF token missing or invalid. Please retry.",
                "csrf_required": True,
            }
        ),
        400,
    )
    response.set_cookie(
        "public_csrf",
        token,
        max_age=60 * 60,
        secure=current_app.config["JWT_COOKIE_SECURE"],
        httponly=False,
        samesite=current_app.config["JWT_COOKIE_SAMESITE"],
    )
    return response


@auth_bp.get("/csrf")
@limiter.exempt
def issue_public_csrf():
    token = generate_secure_token(24)
    response = make_response(jsonify({"csrf": "issued"}), 200)
    response.set_cookie(
        "public_csrf",
        token,
        max_age=60 * 60,
        secure=current_app.config["JWT_COOKIE_SECURE"],
        httponly=False,
        samesite=current_app.config["JWT_COOKIE_SAMESITE"],
    )
    return response


@auth_bp.post("/signup")
@limiter.limit("8 per hour")
def signup():
    if not _public_csrf_valid():
        return _public_csrf_error_response()

    payload = request.get_json(silent=True) or {}
    full_name = clean_text(payload.get("full_name"), max_len=150)
    email = clean_text(payload.get("email"), max_len=190).lower()
    username = clean_text(payload.get("username"), max_len=80)
    password = payload.get("password") or ""
    confirm_password = payload.get("confirm_password") or ""
    role = role_from_signup(clean_text(payload.get("user_type"), max_len=50))

    if not full_name:
        return jsonify({"message": "Full name is required"}), 400
    if not validate_email(email):
        return jsonify({"message": "Invalid email"}), 400
    if not validate_username(username):
        return jsonify({"message": "Invalid username"}), 400
    if not validate_password_strength(password):
        return jsonify(
            {
                "message": "Password must be at least 8 chars and include uppercase, lowercase, number, symbol"
            }
        ), 400
    if password != confirm_password:
        return jsonify({"message": "Passwords do not match"}), 400
    if role not in {"client_user", "technical_user"}:
        return jsonify({"message": "Invalid user type"}), 400

    existing_user = User.query.filter(or_(User.email == email, User.username == username)).first()
    if existing_user:
        return jsonify({"message": "Email or username already in use"}), 409

    password_hash = bcrypt.generate_password_hash(password).decode("utf-8")
    user = User(
        full_name=full_name,
        email=email,
        username=username,
        password_hash=password_hash,
        role=role,
        is_verified=False,
    )
    db.session.add(user)
    db.session.flush()

    verification_token = generate_secure_token(28)
    _log_action(user.id, f"SIGNUP_SUCCESS_VERIFICATION_TOKEN_CREATED:{sha256_hash(verification_token)[:12]}")
    db.session.commit()

    return jsonify({"message": "Account created. Please log in."}), 201


@auth_bp.post("/login")
@limiter.limit("20 per hour")
def login():
    if not _public_csrf_valid():
        return _public_csrf_error_response()

    payload = request.get_json(silent=True) or {}
    identity = clean_text(payload.get("identity"), max_len=190)
    password = payload.get("password") or ""
    remember_me = bool(payload.get("remember_me", False))
    captcha_answer = clean_text(payload.get("captcha_answer"), max_len=100)

    if not identity or not password:
        return jsonify({"message": "Identity and password are required"}), 400

    user = User.query.filter(or_(User.email == identity.lower(), User.username == identity)).first()
    if not user:
        return jsonify({"message": "Invalid credentials"}), 401

    now = datetime.utcnow()
    if user.locked_until and user.locked_until > now:
        return jsonify({"message": "Account temporarily locked. Try again later."}), 423

    if user.failed_attempts >= current_app.config["CAPTCHA_AFTER_ATTEMPTS"]:
        if captcha_answer != "vulscano-human":
            return jsonify({"message": "CAPTCHA required", "captcha_required": True}), 400

    if not user.is_active:
        _log_action(user.id, "LOGIN_BLOCKED_INACTIVE")
        db.session.commit()
        return jsonify({"message": "Account disabled"}), 403

    if not bcrypt.check_password_hash(user.password_hash, password):
        user.failed_attempts += 1
        if user.failed_attempts >= current_app.config["MAX_FAILED_ATTEMPTS"]:
            user.locked_until = now + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
            _log_action(user.id, "ACCOUNT_LOCKED_AFTER_FAILED_LOGINS")
        _log_action(user.id, "LOGIN_FAILED")
        db.session.commit()
        return jsonify({"message": "Invalid credentials"}), 401

    user.failed_attempts = 0
    user.locked_until = None
    user.last_login = now

    additional_claims = {"role": user.role, "must_change_password": user.force_password_change}
    refresh_expires = timedelta(days=30 if remember_me else current_app.config["JWT_REFRESH_TOKEN_EXPIRES"].days)
    access_token = create_access_token(identity=str(user.id), additional_claims=additional_claims)
    refresh_token = create_refresh_token(
        identity=str(user.id),
        additional_claims=additional_claims,
        expires_delta=refresh_expires,
    )

    refresh_payload = decode_token(refresh_token)
    db.session.add(
        Session(
            user_id=user.id,
            jwt_id=refresh_payload["jti"],
            device_info=_device_info(),
            ip_address=_client_ip(),
            expires_at=datetime.fromtimestamp(refresh_payload["exp"]),
        )
    )
    _log_action(user.id, "LOGIN_SUCCESS")
    db.session.commit()

    response = make_response(
        jsonify(
            {
                "message": "Login successful",
                "role": user.role,
                "redirect_to": {
                    "client_user": "/dashboard/app",
                    "technical_user": "/dashboard/app",
                    "admin": "/dashboard/admin",
                }[user.role],
                "force_password_change": user.force_password_change,
            }
        ),
        200,
    )
    set_access_cookies(response, access_token)
    set_refresh_cookies(response, refresh_token)
    return response


@auth_bp.post("/refresh")
@jwt_required(refresh=True)
def refresh():
    identity = int(get_jwt_identity())
    old_jti = get_jwt().get("jti")
    user = User.query.get(identity)
    if not user:
        return jsonify({"message": "User not found"}), 404

    existing = Session.query.filter_by(jwt_id=old_jti, user_id=identity, is_revoked=False).first()
    if not existing:
        return jsonify({"message": "Session revoked"}), 401

    existing.is_revoked = True

    claims = {"role": user.role, "must_change_password": user.force_password_change}
    access_token = create_access_token(identity=str(identity), additional_claims=claims)
    refresh_token = create_refresh_token(identity=str(identity), additional_claims=claims)

    refresh_payload = decode_token(refresh_token)
    db.session.add(
        Session(
            user_id=identity,
            jwt_id=refresh_payload["jti"],
            device_info=_device_info(),
            ip_address=_client_ip(),
            expires_at=datetime.fromtimestamp(refresh_payload["exp"]),
        )
    )
    _log_action(identity, "TOKEN_REFRESH_ROTATED")
    db.session.commit()

    response = make_response(jsonify({"message": "Token refreshed"}), 200)
    set_access_cookies(response, access_token)
    set_refresh_cookies(response, refresh_token)
    return response


@auth_bp.post("/logout")
@jwt_required(optional=True)
def logout():
    claims = get_jwt()
    identity = claims.get("sub")

    if identity:
        Session.query.filter_by(user_id=int(identity), is_revoked=False).update({"is_revoked": True})
        _log_action(int(identity), "LOGOUT_ALL_SESSIONS")
        db.session.commit()

    response = make_response(jsonify({"message": "Logged out"}), 200)
    unset_jwt_cookies(response)
    response.delete_cookie("public_csrf")
    return response


@auth_bp.post("/forgot-password")
@limiter.limit("6 per hour")
def forgot_password():
    if not _public_csrf_valid():
        return _public_csrf_error_response()

    payload = request.get_json(silent=True) or {}
    email = clean_text(payload.get("email"), max_len=190).lower()

    generic_message = {"message": "If the account exists, a reset link has been sent"}
    if not validate_email(email):
        return jsonify(generic_message), 200

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify(generic_message), 200

    raw_token = generate_secure_token(32)
    token_hash = sha256_hash(raw_token)
    expires_at = datetime.utcnow() + timedelta(minutes=current_app.config["PASSWORD_RESET_MINUTES"])

    db.session.add(
        PasswordReset(
            user_id=user.id,
            token_hash=token_hash,
            expires_at=expires_at,
            used=False,
        )
    )
    _log_action(user.id, f"PASSWORD_RESET_REQUESTED:{token_hash[:12]}")
    db.session.commit()

    return jsonify({**generic_message, "reset_token_placeholder": raw_token}), 200


@auth_bp.post("/reset-password")
@limiter.limit("10 per hour")
def reset_password():
    if not _public_csrf_valid():
        return _public_csrf_error_response()

    payload = request.get_json(silent=True) or {}
    raw_token = clean_text(payload.get("token"), max_len=255)
    password = payload.get("password") or ""
    confirm_password = payload.get("confirm_password") or ""

    if not raw_token:
        return jsonify({"message": "Missing reset token"}), 400
    if not validate_password_strength(password):
        return jsonify({"message": "Password does not meet complexity requirements"}), 400
    if password != confirm_password:
        return jsonify({"message": "Passwords do not match"}), 400

    token_hash = sha256_hash(raw_token)
    reset_record = PasswordReset.query.filter_by(token_hash=token_hash, used=False).first()
    if not reset_record or reset_record.expires_at < datetime.utcnow():
        return jsonify({"message": "Reset token invalid or expired"}), 400

    user = User.query.get(reset_record.user_id)
    if not user:
        return jsonify({"message": "User not found"}), 404

    user.password_hash = bcrypt.generate_password_hash(password).decode("utf-8")
    user.force_password_change = False
    reset_record.used = True
    Session.query.filter_by(user_id=user.id, is_revoked=False).update({"is_revoked": True})
    _log_action(user.id, "PASSWORD_RESET_SUCCESS_FORCE_LOGOUT")
    db.session.commit()

    response = make_response(jsonify({"message": "Password reset successful"}), 200)
    unset_jwt_cookies(response)
    return response


@auth_bp.post("/change-password")
@jwt_required()
def change_password():
    payload = request.get_json(silent=True) or {}
    current_password = payload.get("current_password") or ""
    new_password = payload.get("new_password") or ""
    confirm_password = payload.get("confirm_password") or ""

    if not current_password or not new_password:
        return jsonify({"message": "Current and new passwords are required"}), 400
    if not validate_password_strength(new_password):
        return jsonify({"message": "New password does not meet complexity requirements"}), 400
    if new_password != confirm_password:
        return jsonify({"message": "Passwords do not match"}), 400

    user = User.query.get(int(get_jwt_identity()))
    if not user:
        return jsonify({"message": "User not found"}), 404
    if not bcrypt.check_password_hash(user.password_hash, current_password):
        return jsonify({"message": "Current password is incorrect"}), 401

    user.password_hash = bcrypt.generate_password_hash(new_password).decode("utf-8")
    user.force_password_change = False
    Session.query.filter_by(user_id=user.id, is_revoked=False).update({"is_revoked": True})
    _log_action(user.id, "PASSWORD_CHANGED_FORCE_LOGOUT")
    db.session.commit()

    response = make_response(
        jsonify({"message": "Password changed. Please login again."}),
        200,
    )
    unset_jwt_cookies(response)
    return response


@auth_bp.get("/me")
@jwt_required()
def me():
    user = User.query.get(int(get_jwt_identity()))
    if not user:
        return jsonify({"message": "User not found"}), 404

    return (
        jsonify(
            {
                "id": user.id,
                "full_name": user.full_name,
                "email": user.email,
                "username": user.username,
                "role": user.role,
                "is_verified": user.is_verified,
                "last_login": user.last_login.isoformat() if user.last_login else None,
                "force_password_change": user.force_password_change,
            }
        ),
        200,
    )


@auth_bp.get("/session-info")
@jwt_required()
def session_info():
    user_id = int(get_jwt_identity())
    sessions = Session.query.filter_by(user_id=user_id).order_by(Session.created_at.desc()).all()
    return (
        jsonify(
            [
                {
                    "id": s.id,
                    "device_info": s.device_info,
                    "ip_address": s.ip_address,
                    "created_at": s.created_at.isoformat(),
                    "expires_at": s.expires_at.isoformat(),
                    "is_revoked": s.is_revoked,
                }
                for s in sessions
            ]
        ),
        200,
    )


@auth_bp.get("/role-check")
@roles_required("client_user", "technical_user", "admin")
def role_check():
    return jsonify({"ok": True}), 200
