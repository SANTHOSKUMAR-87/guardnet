from flask import Blueprint, render_template

from database.models import Report, Scan, User

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/")
def panel():
    users = User.query.order_by(User.created_at.desc()).all()
    scans = Scan.query.order_by(Scan.created_at.desc()).all()
    reports = Report.query.order_by(Report.created_at.desc()).all()
    average = round(sum(scan.score for scan in scans) / len(scans)) if scans else 0
    return render_template("admin.html", users=users, scans=scans, reports=reports, average=average)
