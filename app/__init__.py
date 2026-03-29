import os
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager

db = SQLAlchemy()
login_manager = LoginManager()


def create_app():
    app = Flask(__name__)

    app.config["SECRET_KEY"]                     = os.environ.get("SECRET_KEY", "dev-secret-key")
    app.config["SQLALCHEMY_DATABASE_URI"]        = os.environ.get("DATABASE_URL", "sqlite:////app/data/app.db")
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    # FLAG 3 — injected into every template via context processor
    app.config["ADMIN_FLAG"]                     = os.environ.get("FLAG_3", "ENPM634{broken_access_control_admin}")

    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"

    # Inject ADMIN_FLAG into every template automatically
    @app.context_processor
    def inject_admin_flag():
        return {"ADMIN_FLAG": app.config["ADMIN_FLAG"]}

    from .routes import main, auth
    app.register_blueprint(main)
    app.register_blueprint(auth)

    with app.app_context():
        db.create_all()

        from .models import User, Paste

        # Seed admin user
        if not User.query.filter_by(username='admin').first():
            admin = User(username='admin', is_admin=True)
            admin.set_password('admin123')
            db.session.add(admin)
            db.session.flush()

            # FLAG 2 — IDOR: only findable by enumerating /pastes/1
            # Does not appear on any regular user's home page
            secret = Paste(
                title="Admin Private Notes",
                body=(
                    "Server maintenance scheduled for next week.\n\n"
                    "Credentials backup location: /app/data/backup.txt\n\n"
                    "Flag: " + os.environ.get("FLAG_2", "ENPM634{idor_private_note_exposed}")
                ),
                language="text",
                user_id=admin.id
            )
            db.session.add(secret)

        db.session.commit()

    return app