#!/usr/bin/env bash
# ════════════════════════════════════════════════════════════════════
# 🌌 CubeX Monorepo 全架构自动构建脚本 (Linux / macOS)
# ════════════════════════════════════════════════════════════════════
set -e

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "🌌 [1/3] 构建 Twilight Crystal Web 前端..."
cd "$ROOT_DIR/web"
npm run build

cd "$ROOT_DIR"
echo "[2/3] Precompressing embedded web assets..."
python3 scripts/precompress_dist.py
echo "[3/3] Building Linux amd64, arm64 and armv7 with checksums..."
python3 scripts/compile_linux.py
