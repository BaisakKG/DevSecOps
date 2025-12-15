import json
import os
from collections import Counter

def load_json(path):
    if not os.path.exists(path):
        print(f"⚠️  Файл {path} не найден — пропускаем.")
        return None
    with open(path, "r") as f:
        return json.load(f)

def format_table(vulns, title, levels_order, file_label):
    if not vulns:
        return f"### {file_label}\n✅ Уязвимости не обнаружены.\n"

    counts = Counter(v["severity"] for v in vulns)
    present = [lvl for lvl in levels_order if counts.get(lvl)]
    order = {lvl: i for i, lvl in enumerate(levels_order)}
    vulns.sort(key=lambda v: order.get(v.get("severity", ""), 99))

    md = [f"## {file_label}", ""]
    md.append("| Уровень | Количество |")
    md.append("|----------|-------------|")
    for lvl in present:
        icon = "🔴" if lvl.lower() == "critical" else "🟠" if lvl.lower() == "high" else "🟡" if lvl.lower() == "medium" else "🟢"
        md.append(f"| {icon} {lvl} | {counts[lvl]} |")
    md.append("")

    md.append("| № | Уровень | Название | Файл / CVE | Описание |")
    md.append("|---|----------|-----------|-------------|-----------|")

    for i, v in enumerate(vulns, 1):
        severity = v.get("severity", "-")
        name = v.get("name", "-")
        cve = v.get("cve") or ", ".join([i.get("value") for i in v.get("identifiers", []) if i.get("type") == "cve"]) or "-"
        desc = (v.get("description", "-") or "-").replace("\n", " ").strip()
        file = v.get("location", {}).get("file", "")
        md.append(f"| {i} | **{severity}** | {name} | {file or cve} | {desc} |")

    md.append("")
    return "\n".join(md)


# ======== Обработка 5 отчётов ========

parts = []

# 1️⃣ Container Scan
container_data = load_json("gl-container-scanning-report.json")
if container_data:
    vulns = container_data.get("vulnerabilities", [])
    parts.append(format_table(vulns, "Container Scan", ["Critical", "High", "Medium"], "🧩 Container Scan"))

# 2️⃣ SAST
sast_data = load_json("gl-sast-report.json")
if sast_data:
    vulns = sast_data.get("vulnerabilities", [])
    parts.append(format_table(vulns, "SAST", ["Critical", "High", "Medium"], "🧠 SAST (Semgrep)"))

# 3️⃣ Secret Detection
secret_data = load_json("gl-secret-detection-report.json")
if secret_data:
    vulns = secret_data.get("vulnerabilities", [])
    parts.append(format_table(vulns, "Secret Detection", ["Critical", "High", "Medium"], "🔑 Secret Detection"))

# 4️⃣ IaC SAST (KICS)
iac_data = load_json("iac-sast-report.json")
if sast_data:
    vulns = iac_data.get("vulnerabilities", [])
    parts.append(format_table(vulns, "IaC SAST", ["Critical", "High", "Medium"], "🧠 IaC SAST"))

# 5️⃣ Dependency Check
dependency_data = load_json("dependency-check-gitlab.json")
if dependency_data:
    vulns = dependency_data.get("vulnerabilities", [])
    parts.append(format_table(vulns, "Dependency Check", ["Critical", "High", "Medium"], "📦 Dependency Check"))


# ======== Сохраняем ========
output_file = "security_report.md"
with open(output_file, "w") as f:
    f.write("# 🛡️ Общий отчёт по безопасности\n\n")
    if parts:
        f.write("\n---\n".join(parts))
    else:
        f.write("✅ Уязвимостей не обнаружено ни в одном сканере.\n")

print(f"✅ Отчёт сохранён: {output_file}")
