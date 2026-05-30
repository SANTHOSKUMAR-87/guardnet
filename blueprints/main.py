import json

from flask import Blueprint, current_app, flash, redirect, render_template, request, send_from_directory, session, url_for

from ai.advisor import SecurityAdvisor
from database.models import Report, Scan, db
from scanners.security_scanner import SecurityScanner
from utils.report_generator import generate_pdf_report

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def home():
    return render_template("home.html")


@main_bp.route("/scanner", methods=["GET", "POST"])
def scanner():
    if request.method == "POST":
        target_url = request.form.get("target_url", "").strip()
        if not target_url:
            flash("Enter a website URL to start scanning.", "warning")
            return redirect(url_for("main.scanner"))

        results = SecurityScanner().scan(target_url)
        scan = Scan(
            target_url=results["target_url"],
            score=results["score"],
            status=results["status"],
            result_json=json.dumps(results),
            user_id=session.get("user_id"),
        )
        db.session.add(scan)
        db.session.commit()
        return redirect(url_for("main.results", scan_id=scan.id))
    return render_template("scanner.html")


@main_bp.route("/results/<int:scan_id>")
def results(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    advisor = SecurityAdvisor()
    return render_template("results.html", scan=scan, results=scan.results, advice=advisor.recommendations(scan.results))


@main_bp.route("/dashboard")
def dashboard():
    scans = Scan.query.order_by(Scan.created_at.desc()).limit(8).all()
    all_scans = Scan.query.all()
    severity = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for scan in all_scans:
        for key, value in scan.results.get("severity_counts", {}).items():
            severity[key] = severity.get(key, 0) + value
    average = round(sum(s.score for s in all_scans) / len(all_scans)) if all_scans else 0
    return render_template("dashboard.html", scans=scans, total=len(all_scans), average=average, severity=severity)


@main_bp.route("/reports")
def reports():
    reports_list = Report.query.order_by(Report.created_at.desc()).all()
    scans = Scan.query.order_by(Scan.created_at.desc()).all()
    return render_template("reports.html", reports=reports_list, scans=scans)


@main_bp.route("/reports/generate/<int:scan_id>")
def generate_report(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    filename = generate_pdf_report(scan, current_app.config["REPORT_FOLDER"])
    report = Report(filename=filename, scan_id=scan.id)
    db.session.add(report)
    db.session.commit()
    flash("PDF report generated.", "success")
    return redirect(url_for("main.reports"))


@main_bp.route("/reports/download/<path:filename>")
def download_report(filename):
    return send_from_directory(current_app.config["REPORT_FOLDER"], filename, as_attachment=True)


@main_bp.route("/assistant")
def assistant():
    latest = Scan.query.order_by(Scan.created_at.desc()).first()
    return render_template("ai_assistant.html", latest=latest, latest_results=latest.results if latest else {})
