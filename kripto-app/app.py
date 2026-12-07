import os

from flask import (
    Flask,
    render_template,
    redirect,
    url_for,
    request,
    jsonify,
    session
)

from flask_login import (
    LoginManager,
    current_user,
    logout_user
)

from flask_wtf.csrf import CSRFProtect

from config import Config
from models import db, User


login_manager = LoginManager()
csrf = CSRFProtect()


def create_app():

    app = Flask(__name__)

    app.config.from_object(Config)

    # =========================================
    # MEMBUAT FOLDER APLIKASI
    # =========================================

    for folder in [
        Config.UPLOAD_FOLDER,
        Config.ENCRYPTED_FOLDER,
        Config.STEGO_FOLDER,
        Config.FACES_FOLDER
    ]:
        os.makedirs(folder, exist_ok=True)

    # =========================================
    # INISIALISASI DATABASE DAN EXTENSION
    # =========================================

    db.init_app(app)

    csrf.init_app(app)

    login_manager.init_app(app)

    login_manager.login_view = "auth.login"

    login_manager.login_message = (
        "Silakan login terlebih dahulu."
    )

    login_manager.login_message_category = "warning"

    # =========================================
    # USER SESSION
    # =========================================

    @login_manager.user_loader
    def load_user(user_id):

        try:
            return db.session.get(User, int(user_id))
        except (ValueError, TypeError):
            return None

    # =========================================
    # REGISTER BLUEPRINTS
    # =========================================

    from routes.auth import auth_bp
    from routes.messages import messages_bp
    from routes.files import files_bp
    from routes.stego import stego_bp
    from routes.blockchain import blockchain_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(messages_bp)
    app.register_blueprint(files_bp)
    app.register_blueprint(stego_bp)
    app.register_blueprint(blockchain_bp)

    # =========================================
    # API STATUS DONGLE
    # =========================================

    @app.route("/dongle-status", methods=["GET"])
    def dongle_status_api():

        from crypto_utils import get_dongle_status

        status = get_dongle_status()

        if not status["active"]:

            if current_user.is_authenticated:
                logout_user()

            session.clear()

        response = jsonify({
            "active": status["active"],
            "message": status["message"]
        })

        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, max-age=0"
        )

        return response

    # =========================================
    # GLOBAL USB DONGLE PROTECTION
    # =========================================

    @app.before_request
    def enforce_usb_dongle():

        # File static tetap boleh dimuat
        if request.endpoint == "static":
            return None

        from crypto_utils import get_dongle_status

        status = get_dongle_status()

        # USB tidak ditemukan
        if not status["active"]:

            # Logout otomatis
            if current_user.is_authenticated:
                logout_user()

            # Hapus session
            session.clear()

            # Halaman berikut tetap bisa dibuka
            allowed_endpoints = {
                "auth.dongle_required",
                "dongle_status_api"
            }

            if request.endpoint in allowed_endpoints:
                return None

            # Semua halaman lainnya diblokir
            return redirect(
                url_for("auth.dongle_required")
            )

        return None

    # =========================================
    # DASHBOARD
    # =========================================

    @app.route("/")
    def index():

        from crypto_utils import get_dongle_status

        return render_template(
            "dashboard.html",
            dongle_status=get_dongle_status()
        )

    # =========================================
    # ERROR HANDLERS
    # =========================================

    @app.errorhandler(404)
    def not_found(e):

        return render_template(
            "base.html",
            error_code=404,
            error_message="Halaman tidak ditemukan"
        ), 404

    @app.errorhandler(500)
    def server_error(e):

        return render_template(
            "base.html",
            error_code=500,
            error_message="Kesalahan server internal"
        ), 500

    # =========================================
    # DATABASE
    # =========================================

    with app.app_context():
        db.create_all()

    return app


# =============================================
# MENJALANKAN APLIKASI
# =============================================

if __name__ == "__main__":

    app = create_app()

    app.run(
        debug=True,
        host="0.0.0.0",
        port=5000
    )
