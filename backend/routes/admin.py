from flask import Blueprint, jsonify, request

from extensions import db
from models.db import AuditLog, User
from utils.rbac import current_user_id, roles_required
from utils.validators import clean_text


admin_bp = Blueprint("admin", __name__)


def _log_admin_action(actor_id: int, action: str) -> None:
    db.session.add(AuditLog(user_id=actor_id, action=action, ip_address=request.remote_addr))


@admin_bp.get("/users")
@roles_required("admin")
def list_users():
    users = User.query.order_by(User.created_at.desc()).all()
    return (
        jsonify(
            [
                {
                    "id": user.id,
                    "full_name": user.full_name,
                    "email": user.email,
                    "username": user.username,
                    "role": user.role,
                    "is_verified": user.is_verified,
                    "is_active": user.is_active,
                    "created_at": user.created_at.isoformat(),
                    "last_login": user.last_login.isoformat() if user.last_login else None,
                }
                for user in users
            ]
        ),
        200,
    )


@admin_bp.patch("/users/<int:user_id>/role")
@roles_required("admin")
def update_user_role(user_id: int):
    actor_id = current_user_id()
    payload = request.get_json(silent=True) or {}
    new_role = clean_text(payload.get("role"), max_len=32)

    if new_role not in {"client_user", "technical_user", "admin"}:
        return jsonify({"message": "Invalid role"}), 400

    target = User.query.get(user_id)
    if not target:
        return jsonify({"message": "User not found"}), 404

    if target.id == actor_id and target.role == "admin" and new_role != "admin":
        return jsonify({"message": "Admin cannot remove own admin role"}), 400

    target.role = new_role
    _log_admin_action(actor_id, f"ADMIN_CHANGED_ROLE:{target.id}:{new_role}")
    db.session.commit()

    return jsonify({"message": "Role updated"}), 200


@admin_bp.delete("/users/<int:user_id>")
@roles_required("admin")
def delete_user(user_id: int):
    actor_id = current_user_id()
    target = User.query.get(user_id)
    if not target:
        return jsonify({"message": "User not found"}), 404

    if target.role == "admin":
        admin_count = User.query.filter_by(role="admin", is_active=True).count()
        if admin_count <= 1:
            return jsonify({"message": "Cannot delete the only active admin"}), 400

    db.session.delete(target)
    _log_admin_action(actor_id, f"ADMIN_DELETED_USER:{user_id}")
    db.session.commit()
    return jsonify({"message": "User deleted"}), 200
