#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Local small-model CI/CD verifier (OpenAI-compatible endpoint).

Collects a CI/release evidence JSON report, asks the configured local model for a
structured PASS/FAIL verdict, and fails closed on negative or invalid verdicts.
Endpoint/key can be supplied via LOCAL_MODEL_BASE_URL / LOCAL_MODEL_API_KEY /
LOCAL_MODEL_NAME, or discovered from the local OpenCode provider config.
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path


def _find_local_model_config():
    cfg_path = Path.home() / ".config" / "opencode" / "opencode.json"
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception:
        return "", "", ""
    prov = (cfg.get("providers") or {}).get("local") or {}
    base = str(((prov.get("settings") or {}).get("baseURL")) or "").strip()
    headers = prov.get("headers") or {}
    auth = str(headers.get("Authorization") or headers.get("authorization") or "").strip()
    key = auth[7:].strip() if auth.lower().startswith("bearer ") else auth
    models = prov.get("models") or {}
    model = next(iter(models.keys()), "") if isinstance(models, dict) else ""
    return base, key, model


def resolve_endpoint(args):
    base = (args.base_url or os.environ.get("LOCAL_MODEL_BASE_URL") or "").strip()
    key = (args.api_key or os.environ.get("LOCAL_MODEL_API_KEY") or "").strip()
    model = (args.model or os.environ.get("LOCAL_MODEL_NAME") or "").strip()
    if not base or not key or not model:
        c_base, c_key, c_model = _find_local_model_config()
        base = base or c_base
        key = key or c_key
        model = model or c_model or "Qwen4-35B-A3B"
    return base.rstrip("/"), key, model


def extract_json_object(text):
    if not isinstance(text, str):
        return None
    raw = text.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*", "", raw, flags=re.IGNORECASE)
        raw = re.sub(r"\s*```$", "", raw)
    candidates = [raw]
    first, last = raw.find("{"), raw.rfind("}")
    if first >= 0 and last > first:
        candidates.append(raw[first:last + 1])
    for cand in candidates:
        try:
            obj = json.loads(cand)
            if isinstance(obj, dict):
                return obj
        except Exception:
            continue
    return None


def main():
    parser = argparse.ArgumentParser(description="Verify CI/CD evidence with local small model")
    parser.add_argument("--report", default="", help="Path to JSON/text evidence report (or - for stdin)")
    parser.add_argument("--context", default="", help="Extra context text appended to the prompt")
    parser.add_argument("--base-url", default="")
    parser.add_argument("--api-key", default="")
    parser.add_argument("--model", default="")
    parser.add_argument("--timeout", type=float, default=90.0)
    parser.add_argument("--out", default="", help="Write verdict JSON to this path")
    parser.add_argument("--require", action="store_true", help="Fail if local model endpoint is unavailable")
    parser.add_argument("--allow-unavailable", action="store_true", help="Skip only when endpoint is unreachable")
    args = parser.parse_args()

    if args.report == "-":
        report_text = sys.stdin.read()
    elif args.report:
        report_text = Path(args.report).read_text(encoding="utf-8", errors="replace")
    else:
        report_text = "{}"
    if len(report_text) > 16000:
        report_text = report_text[:16000] + "\n...[truncated]"

    base, key, model = resolve_endpoint(args)
    if not base or not key:
        msg = "SKIPPED: local model endpoint/key not configured (set LOCAL_MODEL_BASE_URL / LOCAL_MODEL_API_KEY or configure OpenCode local provider)"
        print(msg, file=sys.stderr)
        if args.require:
            return 2
        return 0

    system_prompt = (
        "你是 CubeX 项目的本地小模型 CI/CD 复核员。只做机械核验，不猜测未给出的结果。"
        "输入是自动测试/构建/发布审计的证据 JSON。判定规则："
        "1) 所有列出的必需检查必须为 passed/ok/true 且 exit_code 为 0；"
        "2) 版本号必须一致；若证据范围是发布/打包（release_assets_required 非 false），发布资产与摘要不得缺失；"
        "若 release_assets_required 明确为 false，则只核验所列 CI 检查，不要求发布资产；"
        "3) 不能包含失败、竞态、敏感信息或未授权文件；"
        "4) 任何失败、冲突或缺失都必须 passed=false 并在 issues 中逐条列出，证据完整且检查全过时 passed=true。"
        "只输出一个 JSON 对象，不要 Markdown 代码块或额外文字："
        '{"passed": true|false, "summary": "一句话中文结论", "issues": ["..."]}'
    )
    user_prompt = "以下是需要复核的 CI/CD 证据：\n" + report_text
    if args.context:
        user_prompt += "\n\n补充上下文：\n" + args.context[:4000]
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0,
        "max_tokens": 1024,
        "stream": False,
    }
    req = urllib.request.Request(
        base + "/chat/completions",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + key},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=args.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        print(f"ERROR: local model request failed: {exc}", file=sys.stderr)
        return 0 if args.allow_unavailable else 1

    try:
        content = data["choices"][0]["message"]["content"]
    except Exception:
        content = ""
    if not isinstance(content, str) or not content.strip():
        content = str((data.get("choices") or [{}])[0].get("message", {}).get("reasoning_content") or "")
    verdict = extract_json_object(content)
    if not isinstance(verdict, dict) or not isinstance(verdict.get("passed"), bool):
        print("ERROR: local model returned invalid verdict: " + content[:500], file=sys.stderr)
        return 1
    issues = verdict.get("issues")
    if not isinstance(issues, list):
        issues = [str(issues)] if issues else []
    verdict["issues"] = issues
    verdict["model"] = model
    out_path = args.out or ""
    if out_path:
        Path(out_path).write_text(json.dumps(verdict, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(verdict, ensure_ascii=False))
    if not verdict["passed"]:
        print("FAILED: local model rejected CI evidence: " + "; ".join(str(x) for x in issues), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
