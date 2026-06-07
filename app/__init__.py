from flask import Flask
from models.database import db
from config import Config


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Ma'lumotlar bazasini ishga tushirish
    db.init_app(app)

    # Blueprint'larni ro'yxatdan o'tkazish
    from app.routes.vulnerable import vulnerable_bp
    from app.routes.secure import secure_bp
    from app.routes.dashboard import dashboard_bp
    from app.routes.scanner import scanner_bp

    app.register_blueprint(vulnerable_bp, url_prefix='/vulnerable')
    app.register_blueprint(secure_bp, url_prefix='/secure')
    app.register_blueprint(dashboard_bp, url_prefix='/dashboard')
    app.register_blueprint(scanner_bp, url_prefix='/scanner')

    # Ma'lumotlar bazasini yaratish
    with app.app_context():
        db.create_all()

    return app
