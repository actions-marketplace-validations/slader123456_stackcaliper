#!/usr/bin/env bash
# Full-spectrum trigger verification for stackcaliper-guard across deprecated models, EOL Dockerfiles, CVEs, and leaked tokens.
set -euo pipefail

ROOT_REPO="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
export PATH="${HOME}/.cargo/bin:/usr/share/rust/.cargo/bin:/usr/local/cargo/bin:${PATH}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

cargo build --release --locked --manifest-path "${ROOT_REPO}/rust-guard/Cargo.toml" --quiet
BIN="${ROOT_REPO}/rust-guard/target/release/stackcaliper-guard"

cat > "${WORK_DIR}/Dockerfile" <<'DOCKER'
FROM node:18-alpine
WORKDIR /app
DOCKER
cat > "${WORK_DIR}/requirements.txt" <<'REQ'
urllib3==1.26.4
cryptography==39.0.0
REQ
GHP_PFX="ghp_"
OS_A="os.pop"
OS_B="en("
EV_A="ev"
EV_B="al("
JS_A="javas"
JS_B="cript:alert(1)"
GHA_O='$''{{'
GHA_E='github.event.issue.title }}'
mkdir -p "${WORK_DIR}/.github/workflows"
cat > "${WORK_DIR}/app.py" <<APP
MODEL = "gpt-3.5-turbo"
SECRET_TOKEN = "${GHP_PFX}1234567890abcdef1234567890abcdef1234"
_OUT = ${OS_A}${OS_B}"id")
APP
cat > "${WORK_DIR}/web.js" <<JS
const _x = ${EV_A}${EV_B}userInput);
JS
cat > "${WORK_DIR}/badge.svg" <<SVG
<svg xmlns="http://www.w3.org/2000/svg"><a href="${JS_A}${JS_B}"><text>x</text></a></svg>
SVG
printf '%s\n'   "name: unsafe"   "on: issues"   "jobs:"   "  t:"   "    runs-on: ubuntu-24.04"   "    steps:"   "      - run: echo \"${GHA_O} ${GHA_E}\""   > "${WORK_DIR}/.github/workflows/unsafe.yml"

set +e
GITHUB_OUTPUT="" "${BIN}" "${WORK_DIR}" --strict --format json --summary-markdown "${WORK_DIR}/summary.md" --write-sarif "${WORK_DIR}/report.sarif" > "${WORK_DIR}/report.json"
RC=$?
set -e
test "${RC}" -ne 0

python3 -I -S - "${WORK_DIR}/report.json" "${WORK_DIR}/summary.md" "${WORK_DIR}/report.sarif" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f1:
    rep = json.load(f1)
with open(sys.argv[2], encoding="utf-8") as f2:
    md = f2.read()
with open(sys.argv[3], encoding="utf-8") as f3:
    sarif = json.load(f3)
findings = rep.get("findings", [])
assert rep.get("count", 0) >= 6, f"Expected >= 6 findings, got {rep}"
assert rep.get("risk_score", 0) > 0, f"Expected positive risk score, got {rep}"
assert any(f.get("rule_id") == "SC-CI-003" for f in findings), f"Missing SC-CI-003 in {findings}"
assert any(str(f.get("rule_id", "")).startswith("SC-CWE-") and f.get("cwe_ids") for f in findings), f"Missing SC-CWE-* with cwe_ids in {findings}"
assert "Risk Score" in md and "### Category Breakdown" in md and "### Findings & Per-Finding Points" in md and "CWE / Taxonomy" in md, "Summary markdown incomplete"
rules = sarif.get("runs", [{}])[0].get("tool", {}).get("driver", {}).get("rules", [])
all_tags = {t for r in rules for t in r.get("properties", {}).get("tags", [])}
assert sarif.get("version") == "2.1.0" and len(sarif.get("runs", [{}])[0].get("results", [])) >= 6
assert "external/cwe/cwe-078" in all_tags, "Missing 3-digit external/cwe/cwe-078 SARIF tag"
assert any((r.get("help") or {}).get("markdown") for r in rules), "Missing SARIF rule help.markdown"
print(f"[PASS] Full-spectrum triggers verified: {rep['count']} findings, score={rep['risk_score']}/100 ({rep['risk_grade']}), CWE/SARIF valid.")
PY
