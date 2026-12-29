#!/usr/bin/env python3
"""
CubeX 安全热更新门禁脚本 (Pre-Reload Sandbox Gate + 10s Auto-Rollback)

强制执行防复发铁律：
1. 静态红线校验：
   - AI 组 (AI 专线 / Gemini & Antigravity) 严禁空组、严禁 DIRECT/REJECT、
     严禁含 HK/CN/MO/RU/EEA/UK/CH 及已知动态漂移/坏死节点、强制 fallback + gstatic_204、清理脏 now 字段；
   - GLaDOS 隔离红线：GLaDOS 节点严禁进入通用/下载/流媒体分组；
   - 悬空引用校验：所有规则与策略组引用必须存在。
2. 真机隔离沙盒预检 (--preflight / --apply)：
   - 在目标树莓派 /tmp/cubex-safe-reload-<ts> 起独立临时 Mihomo 进程（不碰 TUN/redir/tproxy/DNS）；
   - 逐节点实测真实出口国家代码 (排除 HK/CN/MO/RU/EEA/GB/CH)、ChatGPT/Claude 同区不漂移、
     Antigravity (daily-cloudcode-pa) / OpenAI / Anthropic / Telegram 真实 API；
   - 任一 AI 节点落入禁区或失败则直接中止，绝不写入线上配置。
3. 原子备份 + 热更新 + 10 秒自动复检 + 失败秒回滚 (--apply)：
   - 严守不重启树莓派红线，仅通过 PUT /api/v1/config/ir + POST /api/v1/system/reload-config 生效；
   - 热更新后 10 秒内通过线上 mixed-port 实测真实业务接口与出口国家，任一失败自动还原备份并 reload。
4. 沙盒三级故障切换演练 (--test-failover)：
   - 在隔离沙盒内验证 T1(GLaDOS) -> T2(ByWave家宽) -> T3(JMS) 逐级断流自动切换与真实出口合规。
"""

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Set, Tuple

EEA_REGIONS = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR",
    "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK",
    "SI", "ES", "SE", "IS", "LI", "NO",
}
# Antigravity Mobile explicitly excludes EEA, UK (GB), and Switzerland (CH);
# HK/CN/MO/RU/sanctioned regions trigger User location is not supported.
BLOCKED_AI_REGIONS = EEA_REGIONS | {
    "HK", "CN", "MO", "RU", "BY", "IR", "KP", "CU", "SY", "GB", "UK", "CH",
}

AI_ROOT_GROUPS = ("AI 专线", "Gemini & Antigravity")
NO_GLADOS_GROUPS = (
    "🌐 国外流量",
    "🐟 漏网之鱼",
    "Download",
    "Streaming",
    "YouTube",
    "Netflix & 流媒体",
    "Steam 游戏",
    "Microsoft",
    "GitHub & Docker",
    "Spotify",
    "⚡ 延迟优选",
    "⚖️ 三机场均衡",
    "Google",
)

FORBIDDEN_AI_NODE_PATTERNS = [
    r"香港|HK|Hong\s*Kong",
    r"德国|DE丨|巴黎|FR丨|英国|UK丨|瑞士|CH丨|荷兰|NL丨|c2s5\b",
    r"\[bywave\].*(JP丨日本|KR丨韩国|SG丨新加坡02|CN丨台湾01)",
    r"Balancer|Fast-B1|Fast-B2|TLS-T1|Download-|TW-Fixed-01\b",
    r"负载均衡",
]

BUILTIN_TARGETS = {"DIRECT", "REJECT", "PASS", "COMPATIBLE"}
REQUIRED_HEALTH_URL = "https://www.gstatic.com/generate_204"


def expand_group_leaves(
    ir: dict, group_name: str, _visited: Set[str] = None
) -> List[str]:
    """Recursively expand a strategy group into ordered unique leaf proxy names."""
    if _visited is None:
        _visited = set()
    if group_name in _visited:
        return []
    _visited.add(group_name)
    groups_by_name = {g["name"]: g for g in ir.get("groups", [])}
    g = groups_by_name.get(group_name)
    if not g:
        return [group_name]
    leaves: List[str] = []
    seen: Set[str] = set()
    for p in g.get("proxies", []):
        if p in groups_by_name:
            for leaf in expand_group_leaves(ir, p, set(_visited)):
                if leaf not in seen:
                    seen.add(leaf)
                    leaves.append(leaf)
        else:
            if p not in seen:
                seen.add(p)
                leaves.append(p)
    return leaves


def validate_ir_static(ir: dict) -> List[str]:
    """Pure static policy guardrail validation. Returns list of violation messages."""
    errors: List[str] = []
    proxies_set = {p["name"] for p in ir.get("proxies", []) if p.get("name")}
    groups_by_name = {g["name"]: g for g in ir.get("groups", []) if g.get("name")}
    valid_targets = proxies_set | set(groups_by_name.keys()) | BUILTIN_TARGETS

    # 1. Dangling reference check in groups & rules
    for g in ir.get("groups", []):
        gname = g.get("name", "")
        members = g.get("proxies", [])
        if not members:
            errors.append(f"Empty strategy group: {gname}")
        for m in members:
            if m not in valid_targets:
                errors.append(f"Group '{gname}' references missing target '{m}'")
        now_val = g.get("now", "")
        if now_val and now_val not in members:
            errors.append(f"Group '{gname}' has stale now='{now_val}' not in proxies")

    for idx, r in enumerate(ir.get("rules", [])):
        t = r.get("target", "")
        if t not in valid_targets:
            errors.append(f"Rule[{idx}] references missing target '{t}'")

    # 2. AI group strict checks
    ai_checked_groups: Set[str] = set()

    def collect_ai_groups(name: str):
        if name in ai_checked_groups or name not in groups_by_name:
            return
        ai_checked_groups.add(name)
        for p in groups_by_name[name].get("proxies", []):
            if p in groups_by_name:
                collect_ai_groups(p)

    for root in AI_ROOT_GROUPS:
        if root not in groups_by_name:
            errors.append(f"Missing required AI root group: '{root}'")
            continue
        collect_ai_groups(root)

    for gname in sorted(ai_checked_groups):
        g = groups_by_name[gname]
        if g.get("type") != "fallback":
            errors.append(f"AI group '{gname}' must use type='fallback', got '{g.get('type')}'")
        if g.get("url") != REQUIRED_HEALTH_URL:
            errors.append(
                f"AI group '{gname}' healthcheck url must be '{REQUIRED_HEALTH_URL}', got '{g.get('url')}'"
            )
        if g.get("filter_keywords") or g.get("filter_regex"):
            errors.append(
                f"AI fixed group '{gname}' must not set filter_keywords/filter_regex (SyncAllStrategyGroups would overwrite explicit priority order)"
            )

    for root in AI_ROOT_GROUPS:
        if root not in groups_by_name:
            continue
        leaves = expand_group_leaves(ir, root)
        if not leaves:
            errors.append(f"AI group '{root}' expands to 0 leaf nodes")
        for leaf in leaves:
            if leaf in BUILTIN_TARGETS:
                errors.append(f"AI group '{root}' must not contain builtin target '{leaf}'")
            for pat in FORBIDDEN_AI_NODE_PATTERNS:
                if re.search(pat, leaf, re.IGNORECASE):
                    errors.append(
                        f"AI group '{root}' contains forbidden node '{leaf}' (matched /{pat}/)"
                    )

    # 3. GLaDOS isolation check (owner rule 2026-12-24)
    for gname in NO_GLADOS_GROUPS:
        if gname not in groups_by_name:
            continue
        for leaf in expand_group_leaves(ir, gname):
            if leaf.startswith("[glados]"):
                errors.append(
                    f"Non-AI/general group '{gname}' must not contain GLaDOS node '{leaf}'"
                )

    # 4. ByWave auto_update=false check (owner rule 2026-12-24)
    for s in ir.get("subscriptions", []):
        if "bywave" in (s.get("name", "") or "").lower():
            if s.get("auto_update") is True:
                errors.append("ByWave subscription must keep auto_update=false")

    return errors


def evaluate_probe_results(
    ir: dict, probe_by_node: Dict[str, dict]
) -> Tuple[bool, List[str]]:
    """
    Evaluate real sandbox probe telemetry against hard AI & Telegram gates.
    Returns (passed, failure_reasons).
    """
    failures: List[str] = []
    groups_by_name = {g["name"]: g for g in ir.get("groups", []) if g.get("name")}

    # Check every leaf node in AI_ROOT_GROUPS
    ai_leaves: Set[str] = set()
    for root in AI_ROOT_GROUPS:
        ai_leaves.update(expand_group_leaves(ir, root))

    for leaf in sorted(ai_leaves):
        res = probe_by_node.get(leaf)
        if not res:
            failures.append(f"Missing sandbox probe result for AI node '{leaf}'")
            continue
        if not res.get("alive"):
            failures.append(f"AI node '{leaf}' is NOT alive: {res.get('err', 'timeout')}")
            continue
        for field in ("cf_loc", "chatgpt_loc", "claude_loc"):
            loc = (res.get(field) or "").upper()
            if not loc or loc in BLOCKED_AI_REGIONS:
                failures.append(
                    f"AI node '{leaf}' failed region gate: {field}='{loc}' is blocked/empty"
                )
        if res.get("cf_loc") and res.get("chatgpt_loc") and res["cf_loc"] != res["chatgpt_loc"]:
            failures.append(
                f"AI node '{leaf}' exhibits split routing ({res['cf_loc']} -> ChatGPT {res['chatgpt_loc']})"
            )
        if res.get("cf_loc") and res.get("claude_loc") and res["cf_loc"] != res["claude_loc"]:
            failures.append(
                f"AI node '{leaf}' exhibits split routing ({res['cf_loc']} -> Claude {res['claude_loc']})"
            )
        if not res.get("ag_ok"):
            failures.append(f"AI node '{leaf}' failed Antigravity API check (code={res.get('ag_code')})")
        if not res.get("openai_ok"):
            failures.append(f"AI node '{leaf}' failed OpenAI API check (code={res.get('openai_code')})")
        if not res.get("anthropic_ok"):
            failures.append(
                f"AI node '{leaf}' failed Anthropic API check (code={res.get('anthropic_code')})"
            )

    # Check primary node of each AI tier has sameIP=True (ChatGPT & Claude exact IP match)
    for root in AI_ROOT_GROUPS:
        g = groups_by_name.get(root)
        if not g:
            continue
        for tier in g.get("proxies", []):
            tier_leaves = expand_group_leaves(ir, tier)
            if not tier_leaves:
                failures.append(f"AI tier '{tier}' has 0 leaves")
                continue
            primary = tier_leaves[0]
            pres = probe_by_node.get(primary, {})
            if pres.get("alive") and not pres.get("same_ai_ip"):
                failures.append(
                    f"Primary node '{primary}' of tier '{tier}' failed sameIP check (ChatGPT vs Claude IP drift)"
                )

    # Check Telegram primary group leaves
    if "Telegram" in groups_by_name:
        tg_first = groups_by_name["Telegram"]["proxies"][0]
        for leaf in expand_group_leaves(ir, tg_first):
            res = probe_by_node.get(leaf)
            if not res or not res.get("alive") or not res.get("tg_ok"):
                failures.append(
                    f"Telegram primary node '{leaf}' failed Telegram API check"
                )

    return len(failures) == 0, failures


REMOTE_SANDBOX_PROBE_PY = r'''
import os, re, sys, json, time, shutil, subprocess, urllib.request, urllib.error, concurrent.futures

nodes_to_probe = json.loads(sys.stdin.read())
WORKDIR = f"/tmp/cubex-safe-reload-probe-{int(time.time())}"
shutil.rmtree(WORKDIR, ignore_errors=True)
os.makedirs(WORKDIR, exist_ok=True)

with open("/opt/cubex/store/etc/config.yaml") as f:
    raw = f.read()
m = re.search(r'(?m)^proxies:\n(.*?)(?=^\S|\Z)', raw, re.S)
assert m, "proxies block not found in production config.yaml"
proxies_block = "proxies:\n" + m.group(1)

BASE_PORT = 23100
listeners = ["listeners:"]
for idx, name in enumerate(nodes_to_probe):
    listeners.extend([
        f"  - name: p{idx}",
        f"    type: http",
        f"    port: {BASE_PORT + idx}",
        f"    listen: 127.0.0.1",
        f"    proxy: {json.dumps(name, ensure_ascii=False)}",
    ])

cfg = "\n".join([
    "mode: rule",
    "allow-lan: false",
    "ipv6: true",
    "log-level: silent",
    "external-controller: 127.0.0.1:19995",
    *listeners,
    proxies_block,
    "rules:",
    "  - MATCH,DIRECT",
])
cfg_path = os.path.join(WORKDIR, "probe.yaml")
with open(cfg_path, "w") as f:
    f.write(cfg)

proc = subprocess.Popen(
    ["/opt/cubex/bin/mihomo", "-d", "/opt/cubex/store/etc", "-f", cfg_path],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE
)

def parse_trace(txt):
    return {k.strip(): v.strip() for line in txt.splitlines() if "=" in line for k, v in [line.split("=", 1)]}

def fetch(port, url, method="GET", data=None, headers=None, timeout=5.5):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}),
    )
    hdrs = {"User-Agent": "curl/8.7"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    t0 = time.time()
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, int((time.time()-t0)*1000), r.read(1024).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, int((time.time()-t0)*1000), e.read(1024).decode("utf-8", "replace")
    except Exception as e:
        return -1, int((time.time()-t0)*1000), str(e)[:140]

def probe_one(idx_name):
    idx, name = idx_name
    port = BASE_PORT + idx
    out = {"name": name, "alive": False}
    st, ms, err = fetch(port, "https://www.gstatic.com/generate_204", timeout=5)
    out["gstatic_ms"] = ms
    if st not in (200, 204):
        out["err"] = f"code={st} {err}"
        return out
    out["alive"] = True

    st_cf, _, b_cf = fetch(port, "https://1.1.1.1/cdn-cgi/trace", timeout=5)
    cf = parse_trace(b_cf) if st_cf == 200 else {}
    out["cf_ip"] = cf.get("ip", "")
    out["cf_loc"] = cf.get("loc", "")

    st_cg, _, b_cg = fetch(port, "https://chatgpt.com/cdn-cgi/trace", timeout=5)
    cg = parse_trace(b_cg) if st_cg == 200 else {}
    out["chatgpt_ip"] = cg.get("ip", "")
    out["chatgpt_loc"] = cg.get("loc", "")

    st_cl, _, b_cl = fetch(port, "https://claude.ai/cdn-cgi/trace", timeout=5)
    cl = parse_trace(b_cl) if st_cl == 200 else {}
    out["claude_ip"] = cl.get("ip", "")
    out["claude_loc"] = cl.get("loc", "")
    out["same_ai_ip"] = bool(out["chatgpt_ip"] and out["claude_ip"] and out["chatgpt_ip"] == out["claude_ip"])

    st_ag, ms_ag, b_ag = fetch(
        port, "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
        method="POST", data=b"{}", headers={"Content-Type": "application/json"}, timeout=6
    )
    out["ag_code"] = st_ag
    out["ag_ms"] = ms_ag
    out["ag_ok"] = (st_ag == 401 and "UNAUTHENTICATED" in b_ag)

    st_oa, ms_oa, b_oa = fetch(port, "https://api.openai.com/v1/models", timeout=6)
    out["openai_code"] = st_oa
    out["openai_ms"] = ms_oa
    out["openai_ok"] = (st_oa == 401 and "unsupported_country" not in b_oa.lower())

    st_an, ms_an, b_an = fetch(
        port, "https://api.anthropic.com/v1/messages",
        method="POST", data=b"{}",
        headers={"Content-Type": "application/json", "anthropic-version": "2023-06-01"}, timeout=6
    )
    out["anthropic_code"] = st_an
    out["anthropic_ms"] = ms_an
    out["anthropic_ok"] = (st_an == 401 and "authentication_error" in b_an)

    st_tg, ms_tg, b_tg = fetch(port, "https://api.telegram.org/bot0:test/getMe", timeout=6)
    out["tg_code"] = st_tg
    out["tg_ms"] = ms_tg
    out["tg_ok"] = (st_tg == 401 and "Unauthorized" in b_tg)
    return out

try:
    time.sleep(2.5)
    assert proc.poll() is None, proc.stderr.read().decode()
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(probe_one, list(enumerate(nodes_to_probe))))
    print(json.dumps({r["name"]: r for r in results}, ensure_ascii=False))
finally:
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except Exception:
        proc.kill()
    shutil.rmtree(WORKDIR, ignore_errors=True)
'''


REMOTE_POST_VERIFY_PY = r'''
import json, sys, time, urllib.request, urllib.error

expected_groups = json.loads(sys.stdin.read() or "{}")

BLOCKED = {
    "AT","BE","BG","HR","CY","CZ","DK","EE","FI","FR","DE","GR","HU","IE","IT",
    "LV","LT","LU","MT","NL","PL","PT","RO","SK","SI","ES","SE","IS","LI","NO",
    "HK","CN","MO","RU","BY","IR","KP","CU","SY","GB","UK","CH",
}

def parse_trace(txt):
    return {k.strip(): v.strip() for line in txt.splitlines() if "=" in line for k, v in [line.split("=", 1)]}

def fetch_live(url, method="GET", data=None, headers=None, timeout=6):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": "http://127.0.0.1:7890", "https": "http://127.0.0.1:7890"}),
    )
    hdrs = {"User-Agent": "curl/8.7"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    t0 = time.time()
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, int((time.time()-t0)*1000), r.read(1024).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, int((time.time()-t0)*1000), e.read(1024).decode("utf-8", "replace")
    except Exception as e:
        return -1, int((time.time()-t0)*1000), str(e)[:140]

errors = []
report = {}

# 1. CubeX health
try:
    h = urllib.request.urlopen("http://127.0.0.1:2026/api/health", timeout=4).read().decode()
    report["cubex_health"] = h[:120]
except Exception as e:
    errors.append(f"cubex /api/health failed: {e}")

# 2. Mihomo live proxy group state & exact member list check (prevents SyncAllStrategyGroups silent overwrite)
with open("/opt/cubex/store/etc/config.yaml") as f:
    txt = f.read()
sec = ""
for line in txt.splitlines():
    if line.startswith("secret:"):
        sec = line.split(":", 1)[1].strip().strip('"').strip("'")
headers = {"Authorization": f"Bearer {sec}"} if sec else {}
proxies = json.loads(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:9090/proxies", headers=headers), timeout=4).read()).get("proxies", {})

def trace_now(name):
    chain = []
    cur = name
    for _ in range(6):
        info = proxies.get(cur, {})
        nxt = info.get("now")
        if not nxt:
            break
        chain.append(nxt)
        cur = nxt
    return chain

for g in ("Gemini & Antigravity", "AI 专线", "Telegram"):
    ch = trace_now(g)
    report[f"chain:{g}"] = ch
    if not ch:
        errors.append(f"Group '{g}' has no active selection")

for gname, spec in expected_groups.items():
    actual_all = proxies.get(gname, {}).get("all", [])
    report[f"all:{gname}"] = actual_all
    exp_all = spec["proxies"]
    if spec.get("ordered", True):
        if actual_all != exp_all:
            errors.append(f"Live tier group '{gname}' order/members drifted: actual={actual_all} expected={exp_all}")
    else:
        if set(actual_all) != set(exp_all) or len(actual_all) != len(exp_all):
            errors.append(f"Live leaf pool '{gname}' member set drifted: actual={actual_all} expected={exp_all}")

# 3. Real end-to-end live API verification via production mixed-port 7890
st_ag, ms_ag, b_ag = fetch_live("https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", "POST", b"{}", {"Content-Type": "application/json"})
report["ag"] = {"code": st_ag, "ms": ms_ag}
if not (st_ag == 401 and "UNAUTHENTICATED" in b_ag):
    errors.append(f"Live AG failed: code={st_ag} body={b_ag[:100]}")

st_oa, ms_oa, b_oa = fetch_live("https://api.openai.com/v1/models")
report["openai"] = {"code": st_oa, "ms": ms_oa}
if not (st_oa == 401 and "unsupported_country" not in b_oa.lower()):
    errors.append(f"Live OpenAI failed: code={st_oa} body={b_oa[:100]}")

st_an, ms_an, b_an = fetch_live("https://api.anthropic.com/v1/messages", "POST", b"{}", {"Content-Type": "application/json", "anthropic-version": "2023-06-01"})
report["anthropic"] = {"code": st_an, "ms": ms_an}
if not (st_an == 401 and "authentication_error" in b_an):
    errors.append(f"Live Anthropic failed: code={st_an} body={b_an[:100]}")

st_cg, ms_cg, b_cg = fetch_live("https://chatgpt.com/cdn-cgi/trace")
cg = parse_trace(b_cg) if st_cg == 200 else {}
report["chatgpt_trace"] = {"loc": cg.get("loc"), "ip": cg.get("ip"), "ms": ms_cg}
if not cg.get("loc") or cg.get("loc") in BLOCKED:
    errors.append(f"Live ChatGPT egress blocked/invalid: loc={cg.get('loc')}")

st_cl, ms_cl, b_cl = fetch_live("https://claude.ai/cdn-cgi/trace")
cl = parse_trace(b_cl) if st_cl == 200 else {}
report["claude_trace"] = {"loc": cl.get("loc"), "ip": cl.get("ip"), "ms": ms_cl}
if not cl.get("loc") or cl.get("loc") in BLOCKED:
    errors.append(f"Live Claude egress blocked/invalid: loc={cl.get('loc')}")

st_tg, ms_tg, b_tg = fetch_live("https://api.telegram.org/bot0:test/getMe")
report["telegram"] = {"code": st_tg, "ms": ms_tg}
if not (st_tg == 401 and "Unauthorized" in b_tg):
    errors.append(f"Live Telegram failed: code={st_tg}")

print(json.dumps({"ok": len(errors) == 0, "errors": errors, "report": report}, ensure_ascii=False, indent=2))
'''


REMOTE_FAILOVER_DRILL_PY = r'''
import os, re, sys, json, time, shutil, subprocess, urllib.request, urllib.error

ir = json.loads(sys.stdin.read())
WORKDIR = f"/tmp/cubex-safe-reload-failover-{int(time.time())}"
shutil.rmtree(WORKDIR, ignore_errors=True)
os.makedirs(WORKDIR, exist_ok=True)

with open("/opt/cubex/store/etc/config.yaml") as f:
    raw = f.read()
m = re.search(r'(?m)^proxies:\n(.*?)(?=^\S|\Z)', raw, re.S)
assert m, "proxies block not found"
proxies_block = "proxies:\n" + m.group(1)

groups_by_name = {g["name"]: g for g in ir.get("groups", [])}

def fetch(port, url, method="GET", data=None, headers=None, timeout=6):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}", "https": f"http://127.0.0.1:{port}"}),
    )
    hdrs = {"User-Agent": "curl/8.7"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    t0 = time.time()
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, int((time.time()-t0)*1000), r.read(1024).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, int((time.time()-t0)*1000), e.read(1024).decode("utf-8", "replace")
    except Exception as e:
        return -1, int((time.time()-t0)*1000), str(e)[:120]

def parse_trace(txt):
    return {k.strip(): v.strip() for line in txt.splitlines() if "=" in line for k, v in [line.split("=", 1)]}

def run_stage(stage_name, disabled_tiers, port, ctrl_port):
    # Replace disabled tier groups with a dead blackhole proxy to simulate complete airport outage
    pg_lines = ["proxy-groups:"]
    # Detect exact indentation of proxies list in production config.yaml
    ind_m = re.search(r'(?m)^([ \t]*)- ', proxies_block)
    ind = ind_m.group(1) if ind_m else "  "
    dead_proxy = (
        f"\n{ind}- name: SIMULATED-DEAD-AIRPORT\n"
        f"{ind}  type: http\n"
        f"{ind}  server: 127.0.0.1\n"
        f"{ind}  port: 19\n"
    )
    needed_groups = [
        "🥇 AI-Glados固", "🥈 AI-ByWave家宽", "🥉 AI-JMS固",
        "🥇 港线-ByWave固", "Gemini & Antigravity", "AI 专线", "Telegram"
    ]
    for gname in needed_groups:
        g = groups_by_name.get(gname)
        if not g:
            continue
        members = ["SIMULATED-DEAD-AIRPORT"] if gname in disabled_tiers else [
            p for p in g["proxies"] if p in needed_groups or p not in groups_by_name
        ]
        pg_lines.append(f"  - name: {json.dumps(gname, ensure_ascii=False)}")
        pg_lines.append(f"    type: fallback")
        pg_lines.append(f"    url: https://www.gstatic.com/generate_204")
        pg_lines.append(f"    interval: 15")
        pg_lines.append(f"    lazy: false")
        pg_lines.append(f"    proxies:")
        for p in members:
            pg_lines.append(f"      - {json.dumps(p, ensure_ascii=False)}")

    cfg = "\n".join([
        "mode: rule",
        "allow-lan: false",
        "ipv6: true",
        "log-level: silent",
        f"external-controller: 127.0.0.1:{ctrl_port}",
        "listeners:",
        f"  - name: ai",
        f"    type: http",
        f"    port: {port}",
        f"    listen: 127.0.0.1",
        f"    proxy: {json.dumps('Gemini & Antigravity', ensure_ascii=False)}",
        f"  - name: tg",
        f"    type: http",
        f"    port: {port + 1}",
        f"    listen: 127.0.0.1",
        f"    proxy: Telegram",
        proxies_block.rstrip("\n") + dead_proxy,
        "\n".join(pg_lines),
        "rules:",
        "  - MATCH,DIRECT",
    ])
    cfg_path = os.path.join(WORKDIR, f"{stage_name}.yaml")
    with open(cfg_path, "w") as f:
        f.write(cfg)

    proc = subprocess.Popen(
        ["/opt/cubex/bin/mihomo", "-d", "/opt/cubex/store/etc", "-f", cfg_path],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        # Wait for healthcheck to settle on dead/live tiers
        time.sleep(6.0)
        assert proc.poll() is None, (proc.stdout.read() + proc.stderr.read()).decode("utf-8", "replace")
        proxies = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{ctrl_port}/proxies", timeout=4).read()).get("proxies", {})
        def trace(n):
            ch, cur = [], n
            for _ in range(5):
                nxt = proxies.get(cur, {}).get("now")
                if not nxt: break
                ch.append(nxt)
                cur = nxt
            return ch
        ai_chain = trace("Gemini & Antigravity")
        tg_chain = trace("Telegram")
        st_ag, ms_ag, b_ag = fetch(port, "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", "POST", b"{}", {"Content-Type": "application/json"})
        st_oa, ms_oa, b_oa = fetch(port, "https://api.openai.com/v1/models")
        st_an, ms_an, b_an = fetch(port, "https://api.anthropic.com/v1/messages", "POST", b"{}", {"Content-Type": "application/json", "anthropic-version": "2023-06-01"})
        st_cg, _, b_cg = fetch(port, "https://chatgpt.com/cdn-cgi/trace")
        st_tg, ms_tg, b_tg = fetch(port + 1, "https://api.telegram.org/bot0:test/getMe")
        cg = parse_trace(b_cg) if st_cg == 200 else {}
        return {
            "stage": stage_name,
            "disabled": sorted(disabled_tiers),
            "ai_chain": ai_chain,
            "tg_chain": tg_chain,
            "loc": cg.get("loc", ""),
            "ip": cg.get("ip", ""),
            "ag_ok": (st_ag == 401 and "UNAUTHENTICATED" in b_ag),
            "ag_ms": ms_ag,
            "openai_ok": (st_oa == 401 and "unsupported_country" not in b_oa.lower()),
            "anthropic_ok": (st_an == 401 and "authentication_error" in b_an),
            "tg_ok": (st_tg == 401 and "Unauthorized" in b_tg),
            "tg_ms": ms_tg,
        }
    finally:
        proc.terminate()
        try: proc.wait(timeout=3)
        except Exception: proc.kill()

try:
    stages = [
        run_stage("T1_normal", set(), 23300, 19996),
        run_stage("T2_glados_down", {"🥇 AI-Glados固", "🥇 港线-ByWave固"}, 23310, 19997),
        run_stage("T3_glados_bywave_down", {"🥇 AI-Glados固", "🥈 AI-ByWave家宽", "🥇 港线-ByWave固"}, 23320, 19998),
    ]
    print(json.dumps({"stages": stages}, ensure_ascii=False, indent=2))
finally:
    shutil.rmtree(WORKDIR, ignore_errors=True)
'''


def run_ssh_python(host: str, script: str, stdin_text: str = "") -> str:
    b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    remote_cmd = f"sudo python3 -c 'import base64; exec(base64.b64decode(\"{b64}\").decode(\"utf-8\"))'"
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host, remote_cmd]
    p = subprocess.run(cmd, input=stdin_text, text=True, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"SSH python failed (rc={p.returncode}): {p.stderr.strip()}")
    return p.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description="CubeX Safe Reload Gate (Sandbox Preflight + Auto-Rollback)")
    parser.add_argument("--host", default="rp5", help="SSH host alias for Pi 5 (default: rp5)")
    parser.add_argument("--ir", required=True, help="Path to candidate config.ir.json")
    parser.add_argument("--check-only", action="store_true", help="Run static policy guardrail check only")
    parser.add_argument("--preflight", action="store_true", help="Run static check + remote isolated sandbox probe")
    parser.add_argument("--apply", action="store_true", help="Run preflight, then backup + hot-reload + 10s verify + auto-rollback")
    parser.add_argument("--test-failover", action="store_true", help="Run 3-tier airport outage failover drill in isolated sandbox")
    args = parser.parse_args()

    with open(args.ir, "r", encoding="utf-8") as f:
        ir = json.load(f)

    # Step 1: Static guardrail
    static_errs = validate_ir_static(ir)
    if static_errs:
        print("STATIC GUARDRAIL FAILED:", file=sys.stderr)
        for e in static_errs:
            print(f"  - {e}", file=sys.stderr)
        return 2
    print("[PASS] Static policy guardrails (AI regions/no-HK/no-EEA/no-UK, GLaDOS isolation, no dangling refs)")

    if args.check_only:
        return 0

    if args.test_failover:
        print(f"[INFO] Running 3-tier failover drill in isolated sandbox on {args.host}...")
        out = run_ssh_python(args.host, REMOTE_FAILOVER_DRILL_PY, json.dumps(ir, ensure_ascii=False))
        print(out)
        data = json.loads(out)
        for st in data["stages"]:
            if not (st["ag_ok"] and st["openai_ok"] and st["anthropic_ok"] and st["tg_ok"]):
                print(f"[FAIL] Failover stage {st['stage']} failed!", file=sys.stderr)
                return 4
            if not st["loc"] or st["loc"].upper() in BLOCKED_AI_REGIONS:
                print(f"[FAIL] Failover stage {st['stage']} landed in blocked region '{st['loc']}'!", file=sys.stderr)
                return 4
        print("[PASS] 3-tier failover drill passed across all stages!")
        return 0

    # Step 2: Isolated sandbox probe on all AI + Telegram primary nodes
    nodes_set: List[str] = []
    seen: Set[str] = set()
    for root in AI_ROOT_GROUPS:
        for leaf in expand_group_leaves(ir, root):
            if leaf not in seen:
                seen.add(leaf)
                nodes_set.append(leaf)
    groups_by_name = {g["name"]: g for g in ir.get("groups", [])}
    if "Telegram" in groups_by_name:
        for leaf in expand_group_leaves(ir, groups_by_name["Telegram"]["proxies"][0]):
            if leaf not in seen:
                seen.add(leaf)
                nodes_set.append(leaf)

    print(f"[INFO] Probing {len(nodes_set)} candidate nodes in isolated sandbox on {args.host}...")
    probe_json = run_ssh_python(args.host, REMOTE_SANDBOX_PROBE_PY, json.dumps(nodes_set, ensure_ascii=False))
    probe_map = json.loads(probe_json)
    for n in nodes_set:
        r = probe_map.get(n, {})
        print(
            f"  {n:58s} | alive={str(r.get('alive')):5s} | loc={r.get('cf_loc','?')}/{r.get('chatgpt_loc','?')}/{r.get('claude_loc','?')} "
            f"| sameIP={str(r.get('same_ai_ip')):5s} | AG={r.get('ag_ok')}({r.get('ag_ms',0)}ms) OA={r.get('openai_ok')} CL={r.get('anthropic_ok')} TG={r.get('tg_ok')}"
        )

    passed, failures = evaluate_probe_results(ir, probe_map)
    if not passed:
        print("\n[FAIL] SANDBOX PREFLIGHT REJECTED — ABORTING HOT RELOAD:", file=sys.stderr)
        for f_err in failures:
            print(f"  - {f_err}", file=sys.stderr)
        return 3
    print("[PASS] Isolated sandbox preflight: 100% of candidate AI & Telegram nodes verified!")

    if args.preflight and not args.apply:
        return 0

    if not args.apply:
        return 0

    # Step 3: Backup + PUT IR + Reload + 10s Post-Reload Verification + Auto-Rollback
    ts = time.strftime("%Y%m%d-%H%M%S")
    bak_ir = f"/opt/cubex/store/data/config.ir.json.bak-safe-reload-{ts}"
    bak_yaml = f"/opt/cubex/store/etc/config.yaml.bak-safe-reload-{ts}"

    apply_script = f"""
import json, shutil, sys, urllib.request

ir_bytes = sys.stdin.buffer.read()
shutil.copy2("/opt/cubex/store/data/config.ir.json", {bak_ir!r})
shutil.copy2("/opt/cubex/store/etc/config.yaml", {bak_yaml!r})

req = urllib.request.Request(
    "http://127.0.0.1:2026/api/v1/config/ir",
    data=ir_bytes,
    method="PUT",
    headers={{"Content-Type": "application/json"}},
)
with urllib.request.urlopen(req, timeout=15) as r:
    put_resp = r.read().decode()

req2 = urllib.request.Request(
    "http://127.0.0.1:2026/api/v1/system/reload-config",
    data=b"{{}}",
    method="POST",
    headers={{"Content-Type": "application/json"}},
)
with urllib.request.urlopen(req2, timeout=30) as r:
    reload_resp = r.read().decode()

print(json.dumps({{"backup_ir": {bak_ir!r}, "backup_yaml": {bak_yaml!r}, "put": put_resp, "reload": reload_resp}}, ensure_ascii=False))
"""
    print(f"[INFO] Backing up & applying hot reload on {args.host}...")
    apply_out = run_ssh_python(args.host, apply_script, json.dumps(ir, ensure_ascii=False))
    print(apply_out.strip())

    # Wait briefly for Mihomo healthcheck warm-up, then run mandatory <10s post-reload verification
    time.sleep(3.5)
    print("[INFO] Running mandatory post-reload live verification (<10s)...")
    verify_targets = {}
    for gname in ("Gemini & Antigravity", "AI 专线", "Telegram"):
        if gname in groups_by_name:
            verify_targets[gname] = {"proxies": groups_by_name[gname]["proxies"], "ordered": True}
    for gname in ("🥇 AI-Glados固", "🥈 AI-ByWave家宽", "🥉 AI-JMS固", "🥇 港线-ByWave固"):
        if gname in groups_by_name:
            verify_targets[gname] = {"proxies": groups_by_name[gname]["proxies"], "ordered": False}
    verify_out = run_ssh_python(args.host, REMOTE_POST_VERIFY_PY, json.dumps(verify_targets, ensure_ascii=False))
    print(verify_out)
    vdata = json.loads(verify_out)
    if vdata.get("ok"):
        print("[PASS] Post-reload live end-to-end verification PASSED! Zero errors.")
        return 0

    # Auto-rollback!
    print("[CRITICAL] Post-reload verification FAILED! Triggering automatic rollback...", file=sys.stderr)
    rollback_script = f"""
import urllib.request
with open({bak_ir!r}, "rb") as f:
    old_ir = f.read()
req = urllib.request.Request(
    "http://127.0.0.1:2026/api/v1/config/ir",
    data=old_ir,
    method="PUT",
    headers={{"Content-Type": "application/json"}},
)
urllib.request.urlopen(req, timeout=15).read()
req2 = urllib.request.Request(
    "http://127.0.0.1:2026/api/v1/system/reload-config",
    data=b"{{}}",
    method="POST",
    headers={{"Content-Type": "application/json"}},
)
print(urllib.request.urlopen(req2, timeout=30).read().decode())
"""
    rb_out = run_ssh_python(args.host, rollback_script)
    print(f"[ROLLBACK DONE] Restored {bak_ir}: {rb_out.strip()}", file=sys.stderr)
    return 5


if __name__ == "__main__":
    sys.exit(main())
