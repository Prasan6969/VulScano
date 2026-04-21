from flask import Blueprint, jsonify
from flask_jwt_extended import get_jwt_identity, jwt_required

from models.db import AuditLog, User


dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.get("/overview")
@jwt_required()
def overview():
    user = User.query.get(int(get_jwt_identity()))
    if not user:
        return jsonify({"message": "User not found"}), 404

    recent_logs = (
        AuditLog.query.filter_by(user_id=user.id)
        .order_by(AuditLog.created_at.desc())
        .limit(6)
        .all()
    )

    activity = [
        {
            "action": log.action.replace("_", " ").title(),
            "created_at": log.created_at.isoformat(),
        }
        for log in recent_logs
    ]

    # Placeholder summary until scan/report tables are integrated.
    summary = {
        "total_scans": 12,
        "running_scans": 2,
        "completed_scans": 10,
        "critical_vulnerabilities": 4,
        "reports_generated": 8,
    }

    severity = {
        "critical": 4,
        "high": 9,
        "medium": 14,
        "low": 21,
    }

    return jsonify({"summary": summary, "recent_activity": activity, "severity": severity}), 200
