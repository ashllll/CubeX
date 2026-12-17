#!/bin/sh
# 本地 CI 验证脚本：依次跑确定性门禁，生成证据报告，最后交本地小模型复核。
set -eu

# 从脚本位置解析仓库根目录
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
cd "$ROOT_DIR"

REPORT="dist/ci-local-report.json"
mkdir -p dist

echo "==> [1/5] go vet ./..."
go vet ./...

echo "==> [2/5] go test -count=1 ./..."
go test -count=1 ./...

echo "==> [3/5] python3 scripts/build_installers.py --check"
python3 scripts/build_installers.py --check

echo "==> [4/5] python3 -m unittest discover -s scripts/tests"
python3 -m unittest discover -s scripts/tests

echo "==> [5/5] python3 scripts/audit_codebase_health.py"
python3 scripts/audit_codebase_health.py

VERSION=$(python3 -c "import json;print(json.load(open('meta.json'))['version'])")
COMMIT=$(git rev-parse HEAD 2>/dev/null || echo unknown)

python3 - "$VERSION" "$COMMIT" <<'EOF'
import json
import sys

version, commit = sys.argv[1], sys.argv[2]
checks = ["go_vet", "go_test", "installer_parity", "python_tests", "health_audit"]
report = {
    "scope": "ci_local",
    "release_assets_required": False,
    "version": version,
    "commit": commit,
    "checks": {name: {"status": "passed", "exit_code": 0} for name in checks},
}
with open("dist/ci-local-report.json", "w", encoding="utf-8") as f:
    json.dump(report, f, ensure_ascii=False, indent=2)
print(f"报告已生成: dist/ci-local-report.json (version={version}, commit={commit})")
EOF

echo "==> 本地小模型复核 (local_model_verify.py --require)"
python3 scripts/local_model_verify.py --report dist/ci-local-report.json --require --out dist/local-model-verdict.json

echo "==> 全部完成"
