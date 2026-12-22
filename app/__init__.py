import os

from flask import Flask, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import Config, load_secret_key
from .middlewares.rate_limiter import RateLimiter
from .models import database, user_model
from .routes.auth_routes import create_auth_blueprint
from .routes.page_routes import page_bp

DEMO_EMAIL = "demo@example.com"
DEMO_PASSWORD = "Demo@12345"


def create_app(overrides: dict | None = None) -> Flask:
    on_vercel = bool(os.getenv("VERCEL"))
    # Vercel's filesystem is read-only apart from /tmp
    instance_path = "/tmp/instance" if on_vercel else None
    app = Flask(__name__, instance_path=instance_path, instance_relative_config=True)
    if on_vercel:
        # Vercel overwrites X-Forwarded-For with the visitor's IP, so it can be trusted there
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
    os.makedirs(app.instance_path, exist_ok=True)

    app.config.from_object(Config)
    app.config["DATABASE"] = os.path.join(app.instance_path, "app.db")
    app.config.update(overrides or {})
    app.config.setdefault("SECRET_KEY", None)
    if not app.config["SECRET_KEY"]:
        app.config["SECRET_KEY"] = load_secret_key(app.instance_path)

    database.init_app(app)
    with app.app_context():
        if app.config["SEED_DEMO_USER"] and not user_model.find_by_email(DEMO_EMAIL):
            user_model.create(DEMO_EMAIL, DEMO_PASSWORD)

    def limiter():
        return RateLimiter(app.config["RATE_LIMIT_MAX"], app.config["RATE_LIMIT_WINDOW"])

    app.register_blueprint(create_auth_blueprint(limiter(), limiter(), limiter()))
    app.register_blueprint(page_bp)

    @app.errorhandler(413)
    def too_large(_error):
        return jsonify(error="Request body too large"), 413

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Cache-Control"] = "no-store"
        return response

    return app
