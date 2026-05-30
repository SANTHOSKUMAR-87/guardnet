import os

from flask import Flask

from blueprints.admin import admin_bp
from blueprints.api import api_bp
from blueprints.auth import auth_bp
from blueprints.main import main_bp
from database.models import db, seed_demo_data


def create_app():
    """Create and configure the GuardNet Flask application."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("GUARDNET_SECRET_KEY", "guardnet-dev-secret")
    database_path = os.environ.get(
        "GUARDNET_DATABASE_PATH",
        os.path.join(app.root_path, "database", "guardnet.db"),
    )
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + database_path
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["REPORT_FOLDER"] = os.environ.get(
        "GUARDNET_REPORT_FOLDER",
        os.path.join(app.root_path, "reports"),
    )

    os.makedirs(app.config["REPORT_FOLDER"], exist_ok=True)
    os.makedirs(os.path.dirname(database_path), exist_ok=True)

    db.init_app(app)
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(api_bp, url_prefix="/api")
    app.register_blueprint(admin_bp, url_prefix="/admin")

    with app.app_context():
        db.create_all()
        seed_demo_data()

    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", host="0.0.0.0", port=port)
