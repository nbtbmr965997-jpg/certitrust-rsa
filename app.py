# app.py - CertiTrust RSA
# Features: RSA-2048 Signing & Verification + Tamper Localization + Revocation Registry + Real-Time Audit Log
import os
import io
import base64
from datetime import datetime
from functools import wraps
from flask import Flask, request, jsonify, render_template, session, redirect, url_for
from flask_cors import CORS
import qrcode

from keys import ensure_keys_exist, load_private_key, PUBLIC_KEY_PATH
from signing import create_hash, sign_certificate
from verification import calculate_hash, load_public_key_from_file, verify_certificate
from database import (
    init_db, generate_next_cert_id, save_certificate,
    get_all_certificates, get_certificate_by_id,
    get_active_certificate_by_reg,
    revoke_certificate, restore_certificate,
    log_verification, get_audit_logs
)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "certitrust-rsa-v5-secret-key-2026")
CORS(app)

ADMIN_USERNAME = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASS", "admin123")

ensure_keys_exist()
init_db()

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("admin_logged_in"):
            if request.path.startswith("/api/") or request.path == "/sign":
                return jsonify({"success": False, "message": "Unauthorized. Please log in as Admin."}), 401
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return decorated

def normalize_cgpa(value):
    num = float(str(value).strip())
    if num < 0 or num > 10:
        raise ValueError("CGPA must be between 0.00 and 10.00.")
    return f"{num:.2f}"

def build_cert_string(cert_id, issue_date, name, reg, dept, cgpa):
    return f"{cert_id}|{issue_date}|{name}|{reg}|{dept}|{cgpa}"

def generate_qr_base64(data_text):
    qr = qrcode.QRCode(version=1, box_size=6, border=2)
    qr.add_data(data_text)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    encoded = base64.b64encode(buf.getvalue()).decode("utf-8")
    return f"data:image/png;base64,{encoded}"

@app.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "POST":
        if request.is_json:
            payload = request.get_json(silent=True) or {}
            username = str(payload.get("username", "")).strip()
            password = str(payload.get("password", "")).strip()
            if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
                session["admin_logged_in"] = True
                session["admin_user"] = username
                return jsonify({"success": True, "redirect": url_for("home")}), 200
            return jsonify({"success": False, "message": "Invalid username or password."}), 401
        else:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "").strip()
            if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
                session["admin_logged_in"] = True
                session["admin_user"] = username
                return redirect(url_for("home"))
            return render_template("login.html", error="Invalid username or password.")
    if session.get("admin_logged_in"):
        return redirect(url_for("home"))
    return render_template("login.html")

@app.route("/logout", methods=["GET"])
def logout():
    session.clear()
    return redirect(url_for("login_page"))

@app.route("/", methods=["GET"])
@login_required
def home():
    default_date = datetime.now().strftime("%Y-%m-%d")
    next_cert_id = generate_next_cert_id()
    return render_template(
        "issue.html",
        admin_user=session.get("admin_user", "admin"),
        default_date=default_date,
        next_cert_id=next_cert_id
    )

@app.route("/issue", methods=["GET"])
@login_required
def issue_page():
    return redirect(url_for("home"))

@app.route("/verify-page", methods=["GET"])
def verify_page():
    return render_template("verifier.html", is_admin=bool(session.get("admin_logged_in")))

@app.route("/admin", methods=["GET"])
@login_required
def admin_dashboard():
    certs = get_all_certificates()
    logs = get_audit_logs(50)
    return render_template(
        "admin.html",
        admin_user=session.get("admin_user", "admin"),
        certificates=certs,
        logs=logs
    )

@app.route("/api/next-cert-id", methods=["GET"])
@login_required
def api_next_cert_id():
    return jsonify({"cert_id": generate_next_cert_id()}), 200

@app.route("/api/health", methods=["GET"])
def health_check():
    return jsonify({"service": "CertiTrust RSA", "status": "running"}), 200

@app.route("/sign", methods=["POST"])
@login_required
def sign_endpoint():
    payload = request.get_json(silent=True) or {}
    cert_id = str(payload.get("cert_id", "")).strip() or generate_next_cert_id()
    issue_date = str(payload.get("issue_date", "")).strip() or datetime.now().strftime("%Y-%m-%d")
    name = str(payload.get("name", "")).strip()
    reg = str(payload.get("reg", "")).strip()
    dept = str(payload.get("dept", "")).strip()
    raw_cgpa = payload.get("cgpa", "")

    if not all([cert_id, issue_date, name, reg, dept, str(raw_cgpa).strip()]):
        return jsonify({
            "success": False,
            "message": "All fields (Name, Reg No, Department, CGPA) are required."
        }), 400

    existing = get_active_certificate_by_reg(reg, dept)
    if existing:
        return jsonify({
            "success": False,
            "message": f"Duplicate blocked! An ACTIVE certificate ({existing['cert_id']}) already exists for Register No {reg} in {dept} ({existing['name']}). Revoke the old one first to re-issue."
        }), 409

    try:
        cgpa = normalize_cgpa(raw_cgpa)
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400

    cert_string = build_cert_string(cert_id, issue_date, name, reg, dept, cgpa)
    cert_hash = create_hash(cert_string)
    private_key = load_private_key()
    signature_b64 = sign_certificate(cert_string, private_key)

    save_certificate(cert_id, issue_date, name, reg, dept, cgpa, cert_hash, signature_b64)

    verify_url = f"{request.host_url.rstrip('/')}/verify-page?cert_id={cert_id}"
    qr_data_uri = generate_qr_base64(verify_url)

    return jsonify({
        "success": True,
        "message": "Certificate Signed with RSA-2048 & Saved Successfully!",
        "next_cert_id": generate_next_cert_id(),
        "certificate": {
            "cert_id": cert_id,
            "issue_date": issue_date,
            "name": name,
            "registerNo": reg,
            "reg": reg,
            "department": dept,
            "dept": dept,
            "cgpa": cgpa,
            "sha256_hash": cert_hash,
            "signature": signature_b64,
            "verify_url": verify_url,
            "qr_code": qr_data_uri,
            "status": "ACTIVE"
        }
    }), 200

@app.route("/verify", methods=["POST"])
def verify_endpoint():
    payload = request.get_json(silent=True)
    if not payload:
        return jsonify({"valid": False, "status": "error", "message": "Invalid JSON body"}), 400

    cert_id = str(payload.get("cert_id", "")).strip()
    issue_date = str(payload.get("issue_date", "")).strip()
    name = str(payload.get("name", "")).strip()
    reg = str(payload.get("reg", payload.get("registerNo", ""))).strip()
    dept = str(payload.get("dept", payload.get("department", ""))).strip()
    raw_cgpa = payload.get("cgpa", "")
    signature_b64 = str(payload.get("signature", "")).strip()

    if not all([cert_id, issue_date, name, reg, dept, str(raw_cgpa).strip(), signature_b64]):
        return jsonify({
            "valid": False,
            "status": "error",
            "message": "All fields (Certificate ID, Issue Date, Name, Reg, Dept, CGPA, Signature) are required."
        }), 400

    try:
        cgpa = normalize_cgpa(raw_cgpa)
    except ValueError as e:
        return jsonify({"valid": False, "status": "error", "message": str(e)}), 400

    cert_string = build_cert_string(cert_id, issue_date, name, reg, dept, cgpa)
    cert_hash = calculate_hash(cert_string)

    try:
        public_key = load_public_key_from_file(PUBLIC_KEY_PATH)
    except FileNotFoundError:
        return jsonify({
            "valid": False,
            "status": "error",
            "message": "public_key.pem not found on server."
        }), 500

    # 1. Core RSA-2048 Signature Verification
    rsa_valid = verify_certificate(cert_string, signature_b64, public_key)

    # 2. Check Revocation Registry & Exact Field Tamper Localization
    db_cert = get_certificate_by_id(cert_id)
    revoked = False
    revoked_reason = ""
    tampered_fields = []

    if db_cert:
        if db_cert.get("status") == "REVOKED":
            revoked = True
            revoked_reason = db_cert.get("revoked_reason") or "Revoked by College Admin"

        if not rsa_valid:
            field_map = [
                ("Issue Date", "issue_date", issue_date),
                ("Student Name", "name", name),
                ("Register Number", "reg", reg),
                ("Department", "dept", dept),
                ("CGPA", "cgpa", cgpa),
            ]
            for label, key, submitted_val in field_map:
                orig_val = str(db_cert.get(key, "")).strip()
                if orig_val != str(submitted_val).strip():
                    tampered_fields.append({
                        "field": label,
                        "original": orig_val,
                        "submitted": str(submitted_val).strip()
                    })
            if str(db_cert.get("signature", "")).strip() != signature_b64:
                tampered_fields.append({
                    "field": "RSA Signature",
                    "original": "Valid College RSA-2048 Signature",
                    "submitted": "Modified / Fake Signature"
                })

    # 3. Determine Final Verdict & Save Audit Log
    if rsa_valid and not revoked:
        verdict = "VALID"
        log_verification(cert_id, "VALID", "")
        message = "RSA-2048 signature verified against College Public Key. Certificate is genuine and ACTIVE."
    elif rsa_valid and revoked:
        verdict = "REVOKED"
        log_verification(cert_id, "REVOKED", revoked_reason)
        message = f"RSA signature matches, BUT this certificate was REVOKED by the college! Reason: {revoked_reason}"
    else:
        verdict = "TAMPERED"
        tamper_summary = ", ".join([t["field"] for t in tampered_fields]) if tampered_fields else "Unknown / Unregistered ID"
        log_verification(cert_id, "TAMPERED", tamper_summary)
        if tampered_fields:
            message = "RSA verification FAILED! Exact altered fields detected below."
        else:
            message = "RSA verification FAILED! Signature mismatch or Certificate ID not found in college records."

    return jsonify({
        "valid": (rsa_valid and not revoked),
        "rsa_valid": rsa_valid,
        "revoked": revoked,
        "revoked_reason": revoked_reason,
        "verdict": verdict,
        "status": (
            "VALID (Original Certificate)" if verdict == "VALID"
            else "REVOKED (Cancelled by College)" if verdict == "REVOKED"
            else "INVALID (Fake / Tampered)"
        ),
        "message": message,
        "tampered_fields": tampered_fields,
        "data_checked": cert_string,
        "cgpa_checked": cgpa,
        "sha256_hash": cert_hash
    }), 200

@app.route("/api/certificates", methods=["GET"])
@login_required
def list_certificates():
    return jsonify({"certificates": get_all_certificates()}), 200

@app.route("/api/certificates/<cert_id>", methods=["GET"])
def fetch_certificate_public(cert_id):
    cert = get_certificate_by_id(cert_id.strip())
    if not cert:
        return jsonify({"found": False, "message": "Certificate ID not found in college records."}), 404
    return jsonify({"found": True, "certificate": cert}), 200

@app.route("/api/certificates/<cert_id>/revoke", methods=["POST"])
@login_required
def api_revoke_certificate(cert_id):
    payload = request.get_json(silent=True) or {}
    reason = str(payload.get("reason", "Revoked by College Admin")).strip() or "Revoked by College Admin"
    ok = revoke_certificate(cert_id.strip(), reason)
    if not ok:
        return jsonify({"success": False, "message": "Certificate not found."}), 404
    return jsonify({"success": True, "message": f"Certificate {cert_id} has been REVOKED."}), 200

@app.route("/api/certificates/<cert_id>/restore", methods=["POST"])
@login_required
def api_restore_certificate(cert_id):
    ok = restore_certificate(cert_id.strip())
    if not ok:
        return jsonify({"success": False, "message": "Certificate not found."}), 404
    return jsonify({"success": True, "message": f"Certificate {cert_id} is now ACTIVE again."}), 200

@app.route("/api/audit-logs", methods=["GET"])
@login_required
def api_audit_logs():
    return jsonify({"logs": get_audit_logs(50)}), 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
