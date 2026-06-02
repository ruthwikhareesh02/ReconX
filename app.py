from flask import Flask, render_template, request, redirect, session
import socket
import requests
from database import init_db, insert_scan, get_scans

app = Flask(__name__)
app.secret_key = "secret123"

USERNAME = "admin"
PASSWORD = "admin123"

def check_sql_injection_simulation(url):
    suspicious_patterns = ["'", '"', " OR ", "--", "#"]

    for pattern in suspicious_patterns:
        if pattern in url:
            return "Potential SQL Injection Pattern Detected"

    return "No SQL Injection Pattern Found"

def scan_ports(target):
    ports = [21, 22, 80, 443, 3306]
    results = {}

    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        socket.setdefaulttimeout(1)

        result = sock.connect_ex((target, port))

        if result == 0:
            results[port] = "Open"
        else:
            results[port] = "Closed"

        sock.close()

    return results

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        if request.form["username"] == USERNAME and request.form["password"] == PASSWORD:
            session["user"] = USERNAME
            return redirect("/")
        else:
            error = "Invalid Credentials"

    return render_template("login.html", error=error)

@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect("/login")

@app.route("/", methods=["GET", "POST"])
def home():
    if "user" not in session:
        return redirect("/login")

    ip = None
    headers_result = {}
    risk_level = None
    port_results = {}
    sqli_result = None
    target_name = None

    security_score = 0
    open_ports_count = 0
    headers_present = 0

    if request.method == "POST":
        target = request.form["target"]
        target = target.replace("http://", "").replace("https://", "")
        target = target.split("/")[0]

        target_name = target
        sqli_result = check_sql_injection_simulation(target)

        try:
            ip = socket.gethostbyname(target)

            port_results = scan_ports(target)

            open_ports_count = sum(
                1 for status in port_results.values()
                if "Open" in status
            )

            try:
                response = requests.get(
                    "https://" + target,
                    timeout=5,
                    allow_redirects=True,
                    headers={"User-Agent": "Mozilla/5.0"}
                )
            except:
                response = requests.get(
                    "http://" + target,
                    timeout=5,
                    headers={"User-Agent": "Mozilla/5.0"}
                )

            security_headers = [
                "X-Frame-Options",
                "Content-Security-Policy",
                "Strict-Transport-Security",
                "X-Content-Type-Options"
            ]

            for header in security_headers:
                if header in response.headers:
                    headers_result[header] = "Present"
                else:
                    headers_result[header] = "Missing"

            headers_present = sum(
                1 for status in headers_result.values()
                if status == "Present"
            )

            missing_count = sum(
                1 for status in headers_result.values()
                if status == "Missing"
            )

            if missing_count == 0:
                risk_level = "Low"
            elif missing_count <= 2:
                risk_level = "Medium"
            else:
                risk_level = "High"

            security_score = 100 - (missing_count * 15)

            if open_ports_count > 2:
                security_score -= 10

            if security_score < 0:
                security_score = 0

            insert_scan(target, ip, risk_level)

        except Exception:
            ip = "Invalid Website"

    return render_template(
        "index.html",
        ip=ip,
        headers=headers_result,
        risk_level=risk_level,
        ports=port_results,
        sqli=sqli_result,
        security_score=security_score,
        open_ports_count=open_ports_count,
        headers_present=headers_present,
        target_name=target_name,
        title="ReconX Dashboard"
    )

@app.route("/history")
def history():
    if "user" not in session:
        return redirect("/login")

    scans = get_scans()
    return render_template("history.html", scans=scans)

init_db()

if __name__ == "__main__":
    app.run(debug=True)
