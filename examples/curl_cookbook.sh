#!/usr/bin/env bash
# StackCaliper REST & MCP curl cookbook (all examples default to CAD unless overridden)
set -euo pipefail

BASE_URL="${STACKCALIPER_BASE_URL:-${STACKCALIPER_URL:-https://stackcaliper.ca}}"
BASE_URL="${BASE_URL%/}"
case "${BASE_URL}" in
  https://*|http://127.0.0.1*|http://localhost*|http://\[::1\]*) ;;
  *) echo "STACKCALIPER_BASE_URL must use https:// (or http:// on loopback)." >&2; exit 2 ;;
esac
echo "1) Health check (public availability)"
curl -fsS --proto '=https,http' "${BASE_URL}/api/v1/health" | python3 -I -m json.tool

: "${STACKCALIPER_API_KEY:?Export STACKCALIPER_API_KEY=sc_live_... from https://stackcaliper.ca/account/}"
AUTH_CFG=$(printf 'header = "Authorization: Bearer %s"\n' "${STACKCALIPER_API_KEY}")

echo "2) Coding model recommender in CAD comparing against gpt-4o"
printf '%s\n' "${AUTH_CFG}" | curl -fsS --config - "${BASE_URL}/api/v1/benchmarks/recommend?task=coding&input_millions=25&output_millions=5&currency=CAD&lang=en&current_sku=gpt-4o" | python3 -I -m json.tool

echo "3) Filter actively exploited NetScaler advisories in French"
printf '%s\n' "${AUTH_CFG}" | curl -fsS --config - "${BASE_URL}/api/v1/advisories?q=netscaler&only_kev=true&severity=critical&lang=fr" | python3 -I -m json.tool

echo "4) MCP tools/list & /.well-known/mcp.json discovery check"
curl -fsS "${BASE_URL}/.well-known/mcp.json" | python3 -I -m json.tool
printf '%s\n' "${AUTH_CFG}" | curl -fsS --config - -X POST "${BASE_URL}/mcp" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | python3 -I -m json.tool

echo "5) [Pro+] Download authenticated light + dark A3 SVG plate and live JSON workflow payload"
printf '%s\n' "${AUTH_CFG}" | curl -fsS --config - "${BASE_URL}/api/v1/foundry/render?preset=ai-coding-pareto-frontier&theme=instrument&currency=CAD" > pareto.svg
echo "Saved pareto.svg ($(wc -c < pareto.svg) bytes)"
printf '%s\n' "${AUTH_CFG}" | curl -fsS --config - "${BASE_URL}/api/v1/foundry/render?preset=ai-coding-pareto-frontier&format=json&currency=CAD" | python3 -I -m json.tool

echo "6) [Enterprise+] Enterprise Cloud Tenant Auditor (read-only Azure/AWS/GCP/OCI SKU manifest; rejects secrets)"
printf '%s\n' "${AUTH_CFG}" | curl -fsS --config - -X POST "${BASE_URL}/api/v1/tenant/audit" \
  -H "Content-Type: application/json" \
  -d '{"provider":"azure","currency":"CAD","resources":[{"sku":"Azure Cobalt 100 ARM64 D4ps v6","monthly_spend_usd":280}]}' | python3 -I -m json.tool
