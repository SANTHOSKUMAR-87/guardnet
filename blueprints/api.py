from flask import Blueprint, jsonify, request

from ai.advisor import SecurityAdvisor
from database.models import Scan
from scanners.security_scanner import SecurityScanner

api_bp = Blueprint("api", __name__)


@api_bp.route("/scan/<int:scan_id>")
def scan_data(scan_id):
    scan = Scan.query.get_or_404(scan_id)
    return jsonify(scan.results)


@api_bp.route("/chat", methods=["POST"])
def chat():
    data = request.get_json(silent=True) or {}
    scan = Scan.query.order_by(Scan.created_at.desc()).first()
    answer = SecurityAdvisor().answer(data.get("message", ""), scan.results if scan else {})
    return jsonify({"answer": answer})


@api_bp.route("/simulate-attack", methods=["POST"])
def simulate_attack():
    data = request.get_json(silent=True) or {}
    target_url = (data.get("target_url") or "").strip()
    attack_type = (data.get("attack_type") or "").strip()
    if not target_url:
        return jsonify({"error": "Enter a target URL for the focused simulation."}), 400
    try:
        result = SecurityScanner().focused_attack(target_url, attack_type)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result)
