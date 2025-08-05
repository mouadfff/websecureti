import requests
import json
from urllib.parse import urlparse, parse_qs
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from datetime import datetime

# 🛠 قائمة الثغرات مع البايلود الخاصة بكل ثغرة
payloads = {
    "XSS": {
        "payload": "<script>alert('XSS')</script>",
        "severity": "Medium 🟠"
    },
    "SQL Injection": {
        "payload": "' OR '1'='1 --",
        "severity": "High 🔴"
    },
    "LFI": {
        "payload": "../../../../etc/passwd",
        "severity": "High 🔴"
    },
    "Command Injection": {
        "payload": ";& whoami",
        "severity": "High 🔴"
    }
}

# دالة الفحص
def scan(url):
    parsed = urlparse(url)
    query = parse_qs(parsed.query)
    findings = []

    for param in query:
        for vuln, data in payloads.items():
            test_params = query.copy()
            test_params[param] = data["payload"]
            # إعادة بناء الرابط مع البايلود الجديد
            new_query = "&".join(f"{k}={v}" for k, v in test_params.items())
            full_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"

            try:
                res = requests.get(full_url, timeout=5)
                body = res.text.lower()
                status = res.status_code
                content_len = len(res.text)
                response_time = res.elapsed.total_seconds()

                # شروط الكشف حسب نوع الثغرة
                if vuln == "XSS" and data["payload"].lower() in body:
                    findings.append(report(vuln, param, data["severity"], full_url, status, response_time, content_len))

                elif vuln == "SQL Injection" and any(err in body for err in ["sql", "mysql", "syntax", "query", "warning"]):
                    findings.append(report(vuln, param, data["severity"], full_url, status, response_time, content_len))

                elif vuln == "LFI" and "root:x:" in body:
                    findings.append(report(vuln, param, data["severity"], full_url, status, response_time, content_len))

                elif vuln == "Command Injection" and ("root" in body or "uid=" in body):
                    findings.append(report(vuln, param, data["severity"], full_url, status, response_time, content_len))

            except requests.exceptions.RequestException:
                continue

    return findings

# تنسيق تقرير عن ثغرة مكتشفة
def report(vtype, param, severity, url, status, time, length):
    return {
        "type": vtype,
        "parameter": param,
        "severity": severity,
        "url": url,
        "status": status,
        "response_time": time,
        "content_length": length
    }

# إنشاء تقرير PDF
def generate_pdf(url, results):
    doc = SimpleDocTemplate("Mega_Report.pdf")
    styles = getSampleStyleSheet()
    flow = []

    flow.append(Paragraph("🛡️ Mega Vulnerability Scanner Report", styles['Title']))
    flow.append(Spacer(1, 12))
    flow.append(Paragraph(f"🔗 Scanned URL: {url}", styles['Normal']))
    flow.append(Paragraph(f"🕒 Date: {datetime.now()}", styles['Normal']))
    flow.append(Spacer(1, 12))

    if not results:
        flow.append(Paragraph("✅ No vulnerabilities found.", styles['Heading2']))
    else:
        flow.append(Paragraph("❗ Vulnerabilities Found:", styles['Heading2']))
        for r in results:
            flow.append(Spacer(1, 10))
            flow.append(Paragraph(f"• Type: {r['type']}", styles['Normal']))
            flow.append(Paragraph(f"• Parameter: {r['parameter']}", styles['Normal']))
            flow.append(Paragraph(f"• Severity: {r['severity']}", styles['Normal']))
            flow.append(Paragraph(f"• URL: {r['url']}", styles['Normal']))
            flow.append(Paragraph(f"• Status Code: {r['status']}", styles['Normal']))
            flow.append(Paragraph(f"• Response Time: {r['response_time']}s", styles['Normal']))
            flow.append(Paragraph(f"• Content Length: {r['content_length']} bytes", styles['Normal']))
            flow.append(Spacer(1, 8))

    doc.build(flow)
    print("📄 PDF report generated: Mega_Report.pdf")

# حفظ تقرير JSON
def save_json(results):
    with open("Mega_Report.json", "w") as f:
        json.dump(results, f, indent=4)
    print("🗂️ JSON report saved: Mega_Report.json")

# حفظ تقرير نصي
def save_txt(url, results):
    with open("Mega_Report.txt", "w") as f:
        f.write(f"Scan for: {url}\nDate: {datetime.now()}\n\n")
        if not results:
            f.write("No vulnerabilities found.\n")
        else:
            for r in results:
                f.write(f"Type: {r['type']}\nParameter: {r['parameter']}\nSeverity: {r['severity']}\n")
                f.write(f"URL: {r['url']}\nStatus Code: {r['status']}\nResponse Time: {r['response_time']}s\nContent Length: {r['content_length']} bytes\n\n")
    print("📝 TXT report saved: Mega_Report.txt")

# الواجهة الرئيسية
if __name__ == "__main__":
    print("🔍 Mega Vuln Scanner by Mouad Eddamnaty\n")
    target = input("🌐 Enter target URL (with parameters): ").strip()
    if "?" not in target or "=" not in target:
        print("❌ Invalid URL. Please enter a URL with parameters, e.g. ?id=1")
    else:
        results = scan(target)
        generate_pdf(target, results)
        save_json(results)
        save_txt(target, results)
        print("✅ Scan complete.")
