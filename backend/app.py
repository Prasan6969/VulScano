from flask import Flask, jsonify
from flask_cors import CORS
import re

from config import Config
from extensions import bcrypt, db, jwt, limiter, migrate
from models.db import AuditLog, User
from routes.admin import admin_bp
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config["JSON_SORT_KEYS"] = False

    CORS(
        app,
        resources={
            r"/api/*": {
                "origins": app.config["FRONTEND_ORIGINS"]
                + [
                    re.compile(r"^http://127\.0\.0\.\d+:\d+$"),
                    re.compile(r"^http://localhost:\d+$"),
                ]
            }
        },
        supports_credentials=True,
    )

    db.init_app(app)
    migrate.init_app(app, db)
    bcrypt.init_app(app)
    jwt.init_app(app)
    limiter.init_app(app)

    app.register_blueprint(auth_bp, url_prefix="/api/auth")
    app.register_blueprint(admin_bp, url_prefix="/api/admin")
    app.register_blueprint(dashboard_bp, url_prefix="/api/dashboard")

    @app.get("/health")
    def health() -> tuple:
        return jsonify({"status": "ok", "service": "vulscano-auth"}), 200

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        return response

    @jwt.token_in_blocklist_loader
    def token_in_blocklist(jwt_header, jwt_payload):
        if jwt_payload.get("type") == "access":
            # Access tokens are short-lived and not persisted in sessions table.
            return False

        jti = jwt_payload.get("jti")
        from models.db import Session

        session = Session.query.filter_by(jwt_id=jti).first()
        if not session:
            return True
        return session.is_revoked

    @jwt.invalid_token_loader
    def invalid_token_callback(error):
        return jsonify({"message": "Invalid token", "error": error}), 401

    @jwt.expired_token_loader
    def expired_token_callback(jwt_header, jwt_payload):
        return jsonify({"message": "Token expired"}), 401

    @jwt.unauthorized_loader
    def missing_token_callback(error):
        return jsonify({"message": "Missing token", "error": error}), 401

    with app.app_context():
        db.create_all()
        seed_admin_user()

    return app


def seed_admin_user() -> None:
    default_admin_email = "admin@scanner.com"
    existing = User.query.filter_by(email=default_admin_email).first()
    if existing:
        return

    password_hash = bcrypt.generate_password_hash("ChangeImmediately123!").decode("utf-8")
    admin = User(
        full_name="System Administrator",
        email=default_admin_email,
        username="admin",
        password_hash=password_hash,
        role="admin",
        is_verified=True,
        force_password_change=True,
    )
    db.session.add(admin)
    db.session.flush()

    db.session.add(
        AuditLog(
            user_id=admin.id,
            action="DEFAULT_ADMIN_SEEDED",
            ip_address="127.0.0.1",
        )
    )
    db.session.commit()


app = create_app()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
