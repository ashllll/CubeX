#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CubeX Pure Multi-Arch Linux Cross-Compiler
Reads version from meta.json and compiles linux/{amd64,arm64,armv7} cubexd & cubex
with -trimpath -ldflags="-s -w -buildid= -X main.version=<ver>".
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path


_GO_VER_RE = re.compile(r"\bgo(\d+)\.(\d+)(?:\.(\d+))?\b")


def parse_go_version(version_output: str):
    """Parse 'go version go1.27.0 ...' into (major, minor), or None if unrecognized."""
    m = _GO_VER_RE.search(version_output or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)))


def should_disable_jsonv2(version_output: str) -> bool:
    """Only inject GOEXPERIMENT=nojsonv2 on Go >= 1.27 (Go 1.26 has no jsonv2 enabled by default)."""
    parsed = parse_go_version(version_output)
    return parsed is not None and parsed >= (1, 27)


def apply_go_experiments(env: dict, version_output: str) -> dict:
    """Return a copy of env with nojsonv2 enabled when building under Go >= 1.27."""
    out = dict(env)
    if should_disable_jsonv2(version_output):
        cur = out.get("GOEXPERIMENT", "").strip()
        parts = [p for p in cur.split(",") if p] if cur else []
        if "nojsonv2" not in parts and "jsonv2" not in parts:
            parts.append("nojsonv2")
            out["GOEXPERIMENT"] = ",".join(parts)
    return out


def detect_go_version_output() -> str:
    res = subprocess.run(["go", "version"], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"failed to detect Go toolchain version: {res.stderr.strip()}")
    return res.stdout.strip()

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def read_meta_version() -> str:
    with open(os.path.join(ROOT, "meta.json"), "r", encoding="utf-8") as f:
        ver = str(json.load(f).get("version", "")).strip()
    if not ver:
        raise RuntimeError("meta.json missing 'version'")
    return ver if ver.startswith("v") else f"v{ver}"


def main() -> int:
    ver = read_meta_version()
    os.makedirs(os.path.join(ROOT, "dist"), exist_ok=True)
    env_base = os.environ.copy()
    env_base["CGO_ENABLED"] = "0"
    go_ver_out = detect_go_version_output()
    env_base = apply_go_experiments(env_base, go_ver_out)
    if "nojsonv2" in env_base.get("GOEXPERIMENT", ""):
        print(f"  ℹ️ Detected {go_ver_out} -> GOEXPERIMENT={env_base['GOEXPERIMENT']}")
    else:
        print(f"  ℹ️ Detected {go_ver_out} -> default GOEXPERIMENT")

    ldflags = f"-s -w -buildid= -X main.version={ver}"
    gcflags = ["-gcflags=all=-l"]
    targets = [
        ("amd64", "", "./cmd/cubexd", "dist/cubexd-linux-amd64"),
        ("amd64", "", "./cmd/cubex", "dist/cubex-linux-amd64"),
        ("arm64", "", "./cmd/cubexd", "dist/cubexd-linux-arm64"),
        ("arm64", "", "./cmd/cubex", "dist/cubex-linux-arm64"),
        ("arm", "7", "./cmd/cubexd", "dist/cubexd-linux-armv7"),
        ("arm", "7", "./cmd/cubex", "dist/cubex-linux-armv7"),
    ]

    print(f"🔨 Compiling CubeX {ver} Linux amd64/arm64/armv7 binaries (pure static, no AST bloat)...")
    dist = Path(ROOT) / "dist"
    with tempfile.TemporaryDirectory(dir=dist, prefix=".build-") as tmp:
        stage = Path(tmp)
        hashes = {}
        for arch, goarm, pkg, out in targets:
            name = Path(out).name
            out = str(stage / name)
            env = env_base.copy()
            env["GOOS"] = "linux"
            env["GOARCH"] = arch
            if goarm:
                env["GOARM"] = goarm
            else:
                env.pop("GOARM", None)
            cmd = ["go", "build", "-trimpath", *gcflags, f"-ldflags={ldflags}", "-o", out, pkg]
            label = f"{arch}v{goarm}" if goarm else arch
            print(f"  -> {out} ({label})")
            res = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True)
            if res.returncode != 0:
                print(f"  ❌ Failed compiling {out}: {res.stderr}", file=sys.stderr)
                return 1
            size_mb = os.path.getsize(out) / (1024 * 1024)
            print(f"     ✅ {size_mb:.2f} MB")

            hashes[name] = hashlib.sha256(Path(out).read_bytes()).hexdigest()

        # Leave the previous batch untouched if any target failed. Publish the manifests last.
        for name in hashes:
            (stage / name).replace(dist / name)
        for base, prefix in ((dist, ""), (Path(ROOT), "dist/")):
            manifest = stage / "SHA256SUMS"
            manifest.write_bytes("".join(
                f"{hashes[name]}  {prefix}{name}\n" for name in sorted(hashes)
            ).encode("ascii"))
            manifest.replace(base / "SHA256SUMS")

    print("🎉 All Linux multi-arch binaries compiled cleanly!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
