from datetime import datetime
import json

from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash


db = SQLAlchemy()


class User(db.Model):
    """Application user account."""
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(180), nullable=False, unique=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(40), default="analyst")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    scans = db.relationship("Scan", backref="user", lazy=True)


class Scan(db.Model):
    """A completed website security assessment."""
    id = db.Column(db.Integer, primary_key=True)
    target_url = db.Column(db.String(500), nullable=False)
    score = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(40), nullable=False)
    result_json = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    report = db.relationship("Report", backref="scan", lazy=True, uselist=False)

    @property
    def results(self):
        return json.loads(self.result_json)


class Report(db.Model):
    """Generated PDF report metadata."""
    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    scan_id = db.Column(db.Integer, db.ForeignKey("scan.id"), nullable=False)


def seed_demo_data():
    """Create an admin account for first-run convenience."""
    if User.query.filter_by(email="admin@guardnet.local").first():
        return
    admin = User(
        name="GuardNet Admin",
        email="admin@guardnet.local",
        password_hash=generate_password_hash("admin123"),
        role="admin",
    )
    db.session.add(admin)
    db.session.commit()
