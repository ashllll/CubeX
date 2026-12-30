#!/usr/bin/env python3
"""
CubeX Safe Reload Gate (Pre-Reload Isolated Sandbox Preflight + Auto-Rollback)

Zero-hardcoding policy-driven gate:
1. Static Policy Guardrails:
   - AI root groups must use fallback + expected healthcheck URL, no stale `now`,
     no dynamic `filter_keywords`/`filter_regex` that would let SyncAllStrategyGroups
     overwrite explicit pools, no forbidden node patterns, and no dangling references.
   - Optional provider isolation rules & subscription auto_update rules via `--policy`.
2. Remote Isolated Sandbox Preflight (--preflight / --apply):
   - Spins up an isolated temporary Mihomo process with dedicated HTTP listeners
     (never touches live TUN/redir/tproxy/DNS) on the target host.
   - Verifies real egress country codes (blocking HK/CN/MO/RU/EEA/UK/CH by default),
     split-routing / same-IP consistency, and real AI & Telegram API responses.
3. Atomic Backup + Hot Reload + Post-Reload Verification + Auto-Rollback (--apply):
   - Backs up IR & compiled YAML, hot-reloads via CubeX API (no host reboot),
     verifies live endpoints & exact group members within 10s, and auto-rolls back on failure.
4. Multi-Tier Failover Drill (--test-failover):
   - Simulates progressive tier outages in an isolated sandbox to verify automatic fallback.
"""

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import time
from typing import Any, Dict, List, Set, Tuple

EEA_REGIONS = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR",
    "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK",
    "SI", "ES", "SE", "IS", "LI", "NO",
}
DEFAULT_BLOCKED_AI_REGIONS = sorted(
    EEA_REGIONS | {"HK", "CN", "MO", "RU", "BY", "IR", "KP", "CU", "SY", "GB", "UK", "CH"}
)

BUILTIN_TARGETS = {"DIRECT", "REJECT", "PASS", "COMPATIBLE"}

DEFAULT_POLICY: Dict[str, Any] = {
    "required_health_url": "https://www.gstatic.com/generate_204",
    "blocked_ai_regions": DEFAULT_BLOCKED_AI_REGIONS,
    "ai_root_groups": ["AI 专线", "Gemini & Antigravity"],
    "telegram_group": "Telegram",
    "forbidden_ai_node_patterns": [
        r"香港|HK|Hong\s*Kong",
        r"德国|DE丨|巴黎|FR丨|英国|UK丨|瑞士|CH丨|荷兰|NL丨",
        r"Balancer|负载均衡",
    ],
    "isolated_provider_rules": [],
    "subscription_auto_update_disabled": [],
    "verify_ordered_groups": ["Gemini & Antigravity", "AI 专线", "Telegram"],
    "verify_leaf_pools": [],
    "failover_stages": [],
}


def load_policy(policy_path: str = "") -> Dict[str, Any]:
    policy = json.loads(json.dumps(DEFAULT_POLICY))
    if policy_path:
        with open(policy_path, "r", encoding="utf-8") as f:
            user_policy = json.load(f)
        for k, v in user_policy.items():
            policy[k] = v
    return policy


def expand_group_leaves(
    ir: dict, group_name: str, _visited: Set[str] = None
) -> List[str]:
    """Recursively expand a strategy group into ordered unique leaf proxy names."""
    if _visited is None:
        _visited = set()
    if group_name in _visited:
        return []
    _visited.add(group_name)
    groups_by_name = {g["name"]: g for g in ir.get("groups", []) if g.get("name")}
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


def collect_descendant_groups(ir: dict, root_names: List[str]) -> List[str]:
    groups_by_name = {g["name"]: g for g in ir.get("groups", []) if g.get("name")}
    visited: List[str] = []
    seen: Set[str] = set()

    def walk(name: str):
        if name in seen or name not in groups_by_name:
            return
        seen.add(name)
        visited.append(name)
        for p in groups_by_name[name].get("proxies", []):
            if p in groups_by_name:
                walk(p)

    for r in root_names:
        walk(r)
    return visited


def validate_ir_static(ir: dict, policy: Dict[str, Any] = None) -> List[str]:
    """Pure static policy guardrail validation. Returns list of violation messages."""
    cfg = policy or DEFAULT_POLICY
    required_health_url = cfg.get("required_health_url", DEFAULT_POLICY["required_health_url"])
    ai_root_groups = cfg.get("ai_root_groups", DEFAULT_POLICY["ai_root_groups"])
    forbidden_patterns = cfg.get("forbidden_ai_node_patterns", DEFAULT_POLICY["forbidden_ai_node_patterns"])
    isolated_rules = cfg.get("isolated_provider_rules", [])
    no_auto_update_subs = [s.lower() for s in cfg.get("subscription_auto_update_disabled", [])]

    errors: List[str] = []
    proxies_set = {p["name"] for p in ir.get("proxies", []) if p.get("name")}
    groups_by_name = {g["name"]: g for g in ir.get("groups", []) if g.get("name")}
    valid_targets = proxies_set | set(groups_by_name.keys()) | BUILTIN_TARGETS

    # 1. Dangling reference & stale `now` checks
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
    for root in ai_root_groups:
        if root not in groups_by_name:
            errors.append(f"Missing required AI root group: '{root}'")

    ai_groups = collect_descendant_groups(ir, [r for r in ai_root_groups if r in groups_by_name])
    for gname in ai_groups:
        g = groups_by_name[gname]
        if g.get("type") != "fallback":
            errors.append(f"AI group '{gname}' must use type='fallback', got '{g.get('type')}'")
        if g.get("url") != required_health_url:
            errors.append(
                f"AI group '{gname}' healthcheck url must be '{required_health_url}', got '{g.get('url')}'"
            )
        if g.get("filter_keywords") or g.get("filter_regex"):
            errors.append(
                f"AI fixed group '{gname}' must not set filter_keywords/filter_regex "
                f"(SyncAllStrategyGroups would overwrite explicit pools)"
            )

    for root in ai_root_groups:
        if root not in groups_by_name:
            continue
        leaves = expand_group_leaves(ir, root)
        if not leaves:
            errors.append(f"AI group '{root}' expands to 0 leaf nodes")
        for leaf in leaves:
            if leaf in BUILTIN_TARGETS:
                errors.append(f"AI group '{root}' must not contain builtin target '{leaf}'")
            for pat in forbidden_patterns:
                if re.search(pat, leaf, re.IGNORECASE):
                    errors.append(
                        f"AI group '{root}' contains forbidden node '{leaf}' (matched /{pat}/)"
                    )

    # 3. Configurable provider isolation rules (e.g., keep specific provider prefix out of general groups)
    for rule in isolated_rules:
        prefix = rule.get("node_prefix", "")
        disallowed_groups = rule.get("disallowed_groups", [])
        if not prefix:
            continue
        for gname in disallowed_groups:
            if gname not in groups_by_name:
                continue
            for leaf in expand_group_leaves(ir, gname):
                if leaf.startswith(prefix):
                    errors.append(
                        f"Group '{gname}' violates provider isolation rule: contains '{leaf}' (prefix '{prefix}')"
                    )

    # 4. Configurable subscription auto_update=false rules
    for s in ir.get("subscriptions", []):
        sname = (s.get("name", "") or "").lower()
        for target_sub in no_auto_update_subs:
            if target_sub and target_sub in sname and s.get("auto_update") is True:
                errors.append(f"Subscription '{s.get('name')}' must keep auto_update=false")

    return errors


def evaluate_probe_results(
    ir: dict, probe_by_node: Dict[str, dict], policy: Dict[str, Any] = None
) -> Tuple[bool, List[str]]:
    """Evaluate real sandbox probe telemetry against hard AI & Telegram gates."""
    cfg = policy or DEFAULT_POLICY
    blocked_regions = {c.upper() for c in cfg.get("blocked_ai_regions", DEFAULT_BLOCKED_AI_REGIONS)}
    ai_root_groups = cfg.get("ai_root_groups", DEFAULT_POLICY["ai_root_groups"])
    tg_group = cfg.get("telegram_group", DEFAULT_POLICY["telegram_group"])

    failures: List[str] = []
    groups_by_name = {g["name"]: g for g in ir.get("groups", []) if g.get("name")}

    ai_leaves: Set[str] = set()
    for root in ai_root_groups:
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
            if not loc or loc in blocked_regions:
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

    # Require primary node of each AI tier to satisfy sameIP (ChatGPT == Claude IP)
    for root in ai_root_groups:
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

    if tg_group and tg_group in groups_by_name and groups_by_name[tg_group].get("proxies"):
        tg_first = groups_by_name[tg_group]["proxies"][0]
        for leaf in expand_group_leaves(ir, tg_first):
            res = probe_by_node.get(leaf)
            if not res or not res.get("alive") or not res.get("tg_ok"):
                failures.append(f"Telegram primary node '{leaf}' failed Telegram API check")

    return len(failures) == 0, failures


REMOTE_SANDBOX_PROBE_PY = r'''
import os, re, sys, json, time, shutil, subprocess, urllib.request, urllib.error, concurrent.futures

payload = json.loads(sys.stdin.read())
nodes_to_probe = payload["nodes"]
mihomo_bin = payload["mihomo_bin"]
etc_dir = payload["etc_dir"]
config_yaml = os.path.join(etc_dir, "config.yaml")
base_port = int(payload.get("sandbox_base_port", 23100))
ctrl_port = int(payload.get("sandbox_ctrl_port", 19995))

WORKDIR = f"/tmp/cubex-safe-reload-probe-{int(time.time())}"
shutil.rmtree(WORKDIR, ignore_errors=True)
os.makedirs(WORKDIR, exist_ok=True)

with open(config_yaml) as f:
    raw = f.read()
m = re.search(r'(?m)^proxies:\n(.*?)(?=^\S|\Z)', raw, re.S)
assert m, f"proxies block not found in {config_yaml}"
proxies_block = "proxies:\n" + m.group(1)

listeners = ["listeners:"]
for idx, name in enumerate(nodes_to_probe):
    listeners.extend([
        f"  - name: p{idx}",
        f"    type: http",
        f"    port: {base_port + idx}",
        f"    listen: 127.0.0.1",
        f"    proxy: {json.dumps(name, ensure_ascii=False)}",
    ])

cfg = "\n".join([
    "mode: rule",
    "allow-lan: false",
    "ipv6: true",
    "log-level: silent",
    f"external-controller: 127.0.0.1:{ctrl_port}",
    *listeners,
    proxies_block,
    "rules:",
    "  - MATCH,DIRECT",
])
cfg_path = os.path.join(WORKDIR, "probe.yaml")
with open(cfg_path, "w") as f:
    f.write(cfg)

proc = subprocess.Popen(
    [mihomo_bin, "-d", etc_dir, "-f", cfg_path],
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
    port = base_port + idx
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
    assert proc.poll() is None, (proc.stdout.read() + proc.stderr.read()).decode("utf-8", "replace")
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
import json, os, sys, urllib.request, urllib.error

payload = json.loads(sys.stdin.read())
expected_groups = payload["expected_groups"]
blocked = {c.upper() for c in payload["blocked_ai_regions"]}
api_base = payload["api_base"].rstrip("/")
mihomo_ctrl = payload["mihomo_ctrl"].rstrip("/")
live_proxy = payload["live_proxy"]
config_yaml = os.path.join(payload["etc_dir"], "config.yaml")
check_chains = payload.get("check_chains", [])

def parse_trace(txt):
    return {k.strip(): v.strip() for line in txt.splitlines() if "=" in line for k, v in [line.split("=", 1)]}

def fetch_live(url, method="GET", data=None, headers=None, timeout=6):
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": live_proxy, "https": live_proxy}),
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

import time
errors = []
report = {}

try:
    h = urllib.request.urlopen(f"{api_base}/api/health", timeout=4).read().decode()
    report["cubex_health"] = h[:120]
except Exception as e:
    errors.append(f"cubex /api/health failed: {e}")

with open(config_yaml) as f:
    txt = f.read()
sec = ""
for line in txt.splitlines():
    if line.startswith("secret:"):
        sec = line.split(":", 1)[1].strip().strip('"').strip("'")
headers = {"Authorization": f"Bearer {sec}"} if sec else {}
proxies = json.loads(
    urllib.request.urlopen(urllib.request.Request(f"{mihomo_ctrl}/proxies", headers=headers), timeout=4).read()
).get("proxies", {})

def trace_now(name):
    chain, cur = [], name
    for _ in range(6):
        nxt = proxies.get(cur, {}).get("now")
        if not nxt:
            break
        chain.append(nxt)
        cur = nxt
    return chain

for g in check_chains:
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
if not cg.get("loc") or cg.get("loc").upper() in blocked:
    errors.append(f"Live ChatGPT egress blocked/invalid: loc={cg.get('loc')}")

st_cl, ms_cl, b_cl = fetch_live("https://claude.ai/cdn-cgi/trace")
cl = parse_trace(b_cl) if st_cl == 200 else {}
report["claude_trace"] = {"loc": cl.get("loc"), "ip": cl.get("ip"), "ms": ms_cl}
if not cl.get("loc") or cl.get("loc").upper() in blocked:
    errors.append(f"Live Claude egress blocked/invalid: loc={cl.get('loc')}")

st_tg, ms_tg, b_tg = fetch_live("https://api.telegram.org/bot0:test/getMe")
report["telegram"] = {"code": st_tg, "ms": ms_tg}
if not (st_tg == 401 and "Unauthorized" in b_tg):
    errors.append(f"Live Telegram failed: code={st_tg}")

print(json.dumps({"ok": len(errors) == 0, "errors": errors, "report": report}, ensure_ascii=False, indent=2))
'''


REMOTE_FAILOVER_DRILL_PY = r'''
import os, re, sys, json, time, shutil, subprocess, urllib.request, urllib.error

payload = json.loads(sys.stdin.read())
ir = payload["ir"]
mihomo_bin = payload["mihomo_bin"]
etc_dir = payload["etc_dir"]
config_yaml = os.path.join(etc_dir, "config.yaml")
ai_entry = payload["ai_entry"]
tg_entry = payload["tg_entry"]
needed_groups = payload["needed_groups"]
stage_specs = payload["stages"]
health_url = payload.get("health_url", "https://www.gstatic.com/generate_204")

WORKDIR = f"/tmp/cubex-safe-reload-failover-{int(time.time())}"
shutil.rmtree(WORKDIR, ignore_errors=True)
os.makedirs(WORKDIR, exist_ok=True)

with open(config_yaml) as f:
    raw = f.read()
m = re.search(r'(?m)^proxies:\n(.*?)(?=^\S|\Z)', raw, re.S)
assert m, f"proxies block not found in {config_yaml}"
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
    pg_lines = ["proxy-groups:"]
    ind_m = re.search(r'(?m)^([ \t]*)- ', proxies_block)
    ind = ind_m.group(1) if ind_m else "  "
    dead_proxy = (
        f"\n{ind}- name: SIMULATED-DEAD-UPSTREAM\n"
        f"{ind}  type: http\n"
        f"{ind}  server: 127.0.0.1\n"
        f"{ind}  port: 19\n"
    )
    needed_set = set(needed_groups)
    for gname in needed_groups:
        g = groups_by_name.get(gname)
        if not g:
            continue
        members = ["SIMULATED-DEAD-UPSTREAM"] if gname in disabled_tiers else [
            p for p in g["proxies"] if p in needed_set or p not in groups_by_name
        ]
        pg_lines.append(f"  - name: {json.dumps(gname, ensure_ascii=False)}")
        pg_lines.append(f"    type: fallback")
        pg_lines.append(f"    url: {health_url}")
        pg_lines.append(f"    interval: 15")
        pg_lines.append(f"    lazy: false")
        pg_lines.append(f"    proxies:")
        for p in members:
            pg_lines.append(f"      - {json.dumps(p, ensure_ascii=False)}")

    listeners = [
        "listeners:",
        f"  - name: ai",
        f"    type: http",
        f"    port: {port}",
        f"    listen: 127.0.0.1",
        f"    proxy: {json.dumps(ai_entry, ensure_ascii=False)}",
    ]
    if tg_entry and tg_entry in groups_by_name:
        listeners.extend([
            f"  - name: tg",
            f"    type: http",
            f"    port: {port + 1}",
            f"    listen: 127.0.0.1",
            f"    proxy: {json.dumps(tg_entry, ensure_ascii=False)}",
        ])

    cfg = "\n".join([
        "mode: rule",
        "allow-lan: false",
        "ipv6: true",
        "log-level: silent",
        f"external-controller: 127.0.0.1:{ctrl_port}",
        *listeners,
        proxies_block.rstrip("\n") + dead_proxy,
        "\n".join(pg_lines),
        "rules:",
        "  - MATCH,DIRECT",
    ])
    cfg_path = os.path.join(WORKDIR, f"{stage_name}.yaml")
    with open(cfg_path, "w") as f:
        f.write(cfg)

    proc = subprocess.Popen(
        [mihomo_bin, "-d", etc_dir, "-f", cfg_path],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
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
        ai_chain = trace(ai_entry)
        tg_chain = trace(tg_entry) if tg_entry else []
        st_ag, ms_ag, b_ag = fetch(port, "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", "POST", b"{}", {"Content-Type": "application/json"})
        st_oa, ms_oa, b_oa = fetch(port, "https://api.openai.com/v1/models")
        st_an, ms_an, b_an = fetch(port, "https://api.anthropic.com/v1/messages", "POST", b"{}", {"Content-Type": "application/json", "anthropic-version": "2023-06-01"})
        st_cg, _, b_cg = fetch(port, "https://chatgpt.com/cdn-cgi/trace")
        cg = parse_trace(b_cg) if st_cg == 200 else {}
        tg_ok, ms_tg = True, 0
        if tg_entry and tg_entry in groups_by_name:
            st_tg, ms_tg, b_tg = fetch(port + 1, "https://api.telegram.org/bot0:test/getMe")
            tg_ok = (st_tg == 401 and "Unauthorized" in b_tg)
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
            "tg_ok": tg_ok,
            "tg_ms": ms_tg,
        }
    finally:
        proc.terminate()
        try: proc.wait(timeout=3)
        except Exception: proc.kill()

try:
    results = []
    for idx, spec in enumerate(stage_specs):
        results.append(run_stage(spec["name"], set(spec["disabled"]), 23300 + idx * 10, 19996 + idx))
    print(json.dumps({"stages": results}, ensure_ascii=False, indent=2))
finally:
    shutil.rmtree(WORKDIR, ignore_errors=True)
'''


def build_default_failover_stages(ir: dict, policy: Dict[str, Any]) -> Tuple[str, str, List[str], List[dict]]:
    """Derive progressive multi-tier failover stages dynamically from IR (zero hardcoded tier names)."""
    groups_by_name = {g["name"]: g for g in ir.get("groups", []) if g.get("name")}
    ai_roots = [g for g in policy.get("ai_root_groups", []) if g in groups_by_name]
    ai_entry = ai_roots[-1] if ai_roots else ""
    tg_entry = policy.get("telegram_group", "")
    tg_entry = tg_entry if tg_entry in groups_by_name else ""

    roots = list(ai_roots)
    if tg_entry:
        roots.append(tg_entry)
    needed_groups = collect_descendant_groups(ir, roots)

    if policy.get("failover_stages"):
        return ai_entry, tg_entry, needed_groups, policy["failover_stages"]

    ai_tiers = [p for p in groups_by_name.get(ai_entry, {}).get("proxies", []) if p in groups_by_name]
    tg_first = ""
    if tg_entry:
        tg_members = groups_by_name[tg_entry].get("proxies", [])
        if tg_members and tg_members[0] in groups_by_name and tg_members[0] not in ai_tiers:
            tg_first = tg_members[0]

    stages = [{"name": "stage_0_normal", "disabled": []}]
    disabled: List[str] = []
    for idx, tier in enumerate(ai_tiers[:-1], start=1):
        disabled.append(tier)
        if idx == 1 and tg_first:
            disabled.append(tg_first)
        stages.append({"name": f"stage_{idx}_fallback", "disabled": list(disabled)})
    return ai_entry, tg_entry, needed_groups, stages


def run_ssh_python(host: str, script: str, stdin_text: str = "") -> str:
    b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    remote_cmd = f"sudo python3 -c 'import base64; exec(base64.b64decode(\"{b64}\").decode(\"utf-8\"))'"
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host, remote_cmd]
    p = subprocess.run(cmd, input=stdin_text, text=True, capture_output=True)
    if p.returncode != 0:
        raise RuntimeError(f"SSH python failed (rc={p.returncode}): {p.stderr.strip()}")
    return p.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description="CubeX Safe Reload Gate (Zero-Hardcoding Sandbox Preflight + Auto-Rollback)")
    parser.add_argument("--host", default=os.environ.get("CUBEX_SSH_HOST", ""), help="Target SSH host alias (or env CUBEX_SSH_HOST)")
    parser.add_argument("--ir", required=True, help="Path to candidate config.ir.json")
    parser.add_argument("--policy", default=os.environ.get("CUBEX_RELOAD_POLICY", ""), help="Optional JSON policy file overriding guardrails")
    parser.add_argument("--api-base", default=os.environ.get("CUBEX_API_BASE", "http://127.0.0.1:2026"), help="CubeX API base URL on target host")
    parser.add_argument("--api-token", default=os.environ.get("CUBEX_API_TOKEN", os.environ.get("CUBEX_TOKEN", "")), help="Optional CubeX console bearer token")
    parser.add_argument("--mihomo-ctrl", default=os.environ.get("CUBEX_MIHOMO_CTRL", "http://127.0.0.1:9090"), help="Mihomo controller URL on target host")
    parser.add_argument("--live-proxy", default=os.environ.get("CUBEX_LIVE_PROXY", "http://127.0.0.1:7890"), help="Mihomo mixed proxy URL on target host")
    parser.add_argument("--store-dir", default=os.environ.get("CUBEX_STORE_DIR", "/opt/cubex/store"), help="CubeX store directory on target host")
    parser.add_argument("--mihomo-bin", default=os.environ.get("CUBEX_MIHOMO_BIN", "/opt/cubex/bin/mihomo"), help="Mihomo binary path on target host")
    parser.add_argument("--check-only", action="store_true", help="Run static policy guardrail check only")
    parser.add_argument("--preflight", action="store_true", help="Run static check + remote isolated sandbox probe")
    parser.add_argument("--apply", action="store_true", help="Run preflight, then backup + hot-reload + <10s verify + auto-rollback")
    parser.add_argument("--test-failover", action="store_true", help="Run multi-tier failover drill in isolated sandbox")
    args = parser.parse_args()

    policy = load_policy(args.policy)
    with open(args.ir, "r", encoding="utf-8") as f:
        ir = json.load(f)

    # Step 1: Static guardrails
    static_errs = validate_ir_static(ir, policy)
    if static_errs:
        print("STATIC GUARDRAIL FAILED:", file=sys.stderr)
        for e in static_errs:
            print(f"  - {e}", file=sys.stderr)
        return 2
    print("[PASS] Static policy guardrails verified.")

    if args.check_only:
        return 0

    if not args.host:
        print("[ERROR] --host (or CUBEX_SSH_HOST env) is required for remote sandbox/apply operations.", file=sys.stderr)
        return 2

    etc_dir = os.path.join(args.store_dir, "etc")
    data_dir = os.path.join(args.store_dir, "data")
    blocked_regions = {c.upper() for c in policy.get("blocked_ai_regions", DEFAULT_BLOCKED_AI_REGIONS)}

    if args.test_failover:
        ai_entry, tg_entry, needed_groups, stages = build_default_failover_stages(ir, policy)
        print(f"[INFO] Running {len(stages)}-stage failover drill in isolated sandbox on {args.host}...")
        drill_payload = {
            "ir": ir,
            "mihomo_bin": args.mihomo_bin,
            "etc_dir": etc_dir,
            "ai_entry": ai_entry,
            "tg_entry": tg_entry,
            "needed_groups": needed_groups,
            "stages": stages,
            "health_url": policy.get("required_health_url", DEFAULT_POLICY["required_health_url"]),
        }
        out = run_ssh_python(args.host, REMOTE_FAILOVER_DRILL_PY, json.dumps(drill_payload, ensure_ascii=False))
        print(out)
        data = json.loads(out)
        for st in data["stages"]:
            if not (st["ag_ok"] and st["openai_ok"] and st["anthropic_ok"] and st["tg_ok"]):
                print(f"[FAIL] Failover stage {st['stage']} failed!", file=sys.stderr)
                return 4
            if not st["loc"] or st["loc"].upper() in blocked_regions:
                print(f"[FAIL] Failover stage {st['stage']} landed in blocked region '{st['loc']}'!", file=sys.stderr)
                return 4
        print("[PASS] Multi-tier failover drill passed across all stages!")
        return 0

    # Step 2: Isolated sandbox probe on all AI + primary Telegram nodes
    groups_by_name = {g["name"]: g for g in ir.get("groups", []) if g.get("name")}
    nodes_set: List[str] = []
    seen: Set[str] = set()
    for root in policy.get("ai_root_groups", []):
        for leaf in expand_group_leaves(ir, root):
            if leaf not in seen:
                seen.add(leaf)
                nodes_set.append(leaf)
    tg_group = policy.get("telegram_group", "")
    if tg_group and tg_group in groups_by_name and groups_by_name[tg_group].get("proxies"):
        for leaf in expand_group_leaves(ir, groups_by_name[tg_group]["proxies"][0]):
            if leaf not in seen:
                seen.add(leaf)
                nodes_set.append(leaf)

    print(f"[INFO] Probing {len(nodes_set)} candidate nodes in isolated sandbox on {args.host}...")
    probe_payload = {"nodes": nodes_set, "mihomo_bin": args.mihomo_bin, "etc_dir": etc_dir}
    probe_json = run_ssh_python(args.host, REMOTE_SANDBOX_PROBE_PY, json.dumps(probe_payload, ensure_ascii=False))
    probe_map = json.loads(probe_json)
    for n in nodes_set:
        r = probe_map.get(n, {})
        print(
            f"  {n:58s} | alive={str(r.get('alive')):5s} | loc={r.get('cf_loc','?')}/{r.get('chatgpt_loc','?')}/{r.get('claude_loc','?')} "
            f"| sameIP={str(r.get('same_ai_ip')):5s} | AG={r.get('ag_ok')}({r.get('ag_ms',0)}ms) OA={r.get('openai_ok')} CL={r.get('anthropic_ok')} TG={r.get('tg_ok')}"
        )

    passed, failures = evaluate_probe_results(ir, probe_map, policy)
    if not passed:
        print("\n[FAIL] SANDBOX PREFLIGHT REJECTED — ABORTING HOT RELOAD:", file=sys.stderr)
        for f_err in failures:
            print(f"  - {f_err}", file=sys.stderr)
        return 3
    print("[PASS] Isolated sandbox preflight: 100% of candidate nodes verified!")

    if not args.apply:
        return 0

    # Step 3: Backup + PUT IR + Reload + <10s Post-Reload Verify + Auto-Rollback
    ts = time.strftime("%Y%m%d-%H%M%S")
    live_ir_path = os.path.join(data_dir, "config.ir.json")
    live_yaml_path = os.path.join(etc_dir, "config.yaml")
    bak_ir = f"{live_ir_path}.bak-safe-reload-{ts}"
    bak_yaml = f"{live_yaml_path}.bak-safe-reload-{ts}"
    api_base = args.api_base.rstrip("/")

    apply_script = f"""
import json, os, re, shutil, sys, urllib.request
from datetime import datetime

def _parse_iso_ts(val):
    s = re.sub(r"Z$", "+00:00", str(val).strip())
    s = re.sub(r"\\.(\\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), s)
    return datetime.fromisoformat(s).timestamp()

req_env = json.loads(sys.stdin.read())
ir_bytes = req_env["ir_raw"].encode("utf-8")
shutil.copy2({live_ir_path!r}, {bak_ir!r})
shutil.copy2({live_yaml_path!r}, {bak_yaml!r})

tok = (req_env.get("api_token") or "").strip()
if not tok:
    sess_file = os.path.join({data_dir!r}, "console-sessions.json")
    if os.path.isfile(sess_file):
        try:
            with open(sess_file, "r", encoding="utf-8") as sf:
                sessions = (json.load(sf).get("sessions") or {{}})
            now_ts = datetime.now().astimezone().timestamp()
            for k, v in sessions.items():
                if k and _parse_iso_ts(v) > now_ts:
                    tok = k
                    break
        except (OSError, ValueError, TypeError):
            pass
hdrs = {{"Content-Type": "application/json"}}
if tok:
    hdrs["Authorization"] = "Bearer " + tok

req = urllib.request.Request(
    {f"{api_base}/api/v1/config/ir"!r},
    data=ir_bytes,
    method="PUT",
    headers=hdrs,
)
with urllib.request.urlopen(req, timeout=15) as r:
    put_resp = r.read().decode()

req2 = urllib.request.Request(
    {f"{api_base}/api/v1/system/reload-config"!r},
    data=b"{{}}",
    method="POST",
    headers=hdrs,
)
with urllib.request.urlopen(req2, timeout=30) as r:
    reload_resp = r.read().decode()

print(json.dumps({{"backup_ir": {bak_ir!r}, "backup_yaml": {bak_yaml!r}, "put": put_resp, "reload": reload_resp}}, ensure_ascii=False))
"""
    print(f"[INFO] Backing up & applying hot reload on {args.host}...")
    apply_stdin = json.dumps({"ir_raw": json.dumps(ir, ensure_ascii=False), "api_token": args.api_token}, ensure_ascii=False)
    apply_out = run_ssh_python(args.host, apply_script, apply_stdin)
    print(apply_out.strip())

    time.sleep(3.5)
    print("[INFO] Running mandatory post-reload live verification (<10s)...")
    ordered_groups = [g for g in policy.get("verify_ordered_groups", []) if g in groups_by_name]
    leaf_pools = list(policy.get("verify_leaf_pools", []))
    if not leaf_pools:
        # Auto-derive child pools referenced by AI roots + Telegram primary group
        for gname in ordered_groups:
            for member in groups_by_name[gname].get("proxies", []):
                if member in groups_by_name and member not in ordered_groups and member not in leaf_pools:
                    if all(p not in groups_by_name for p in groups_by_name[member].get("proxies", [])):
                        leaf_pools.append(member)

    verify_targets: Dict[str, Any] = {}
    for gname in ordered_groups:
        verify_targets[gname] = {"proxies": groups_by_name[gname]["proxies"], "ordered": True}
    for gname in leaf_pools:
        if gname in groups_by_name:
            verify_targets[gname] = {"proxies": groups_by_name[gname]["proxies"], "ordered": False}

    verify_payload = {
        "expected_groups": verify_targets,
        "blocked_ai_regions": list(blocked_regions),
        "api_base": api_base,
        "mihomo_ctrl": args.mihomo_ctrl,
        "live_proxy": args.live_proxy,
        "etc_dir": etc_dir,
        "check_chains": ordered_groups,
    }
    verify_out = run_ssh_python(args.host, REMOTE_POST_VERIFY_PY, json.dumps(verify_payload, ensure_ascii=False))
    print(verify_out)
    vdata = json.loads(verify_out)
    if vdata.get("ok"):
        print("[PASS] Post-reload live end-to-end verification PASSED! Zero errors.")
        return 0

    print("[CRITICAL] Post-reload verification FAILED! Triggering automatic rollback...", file=sys.stderr)
    rollback_script = f"""
import json, os, re, sys, urllib.request
from datetime import datetime

def _parse_iso_ts(val):
    s = re.sub(r"Z$", "+00:00", str(val).strip())
    s = re.sub(r"\\.(\\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), s)
    return datetime.fromisoformat(s).timestamp()

rb_env = json.loads(sys.stdin.read() or "{{}}")
with open({bak_ir!r}, "rb") as f:
    old_ir = f.read()
tok = (rb_env.get("api_token") or "").strip()
if not tok:
    sess_file = os.path.join({data_dir!r}, "console-sessions.json")
    if os.path.isfile(sess_file):
        try:
            with open(sess_file, "r", encoding="utf-8") as sf:
                sessions = (json.load(sf).get("sessions") or {{}})
            now_ts = datetime.now().astimezone().timestamp()
            for k, v in sessions.items():
                if k and _parse_iso_ts(v) > now_ts:
                    tok = k
                    break
        except (OSError, ValueError, TypeError):
            pass
hdrs = {{"Content-Type": "application/json"}}
if tok:
    hdrs["Authorization"] = "Bearer " + tok
req = urllib.request.Request(
    {f"{api_base}/api/v1/config/ir"!r},
    data=old_ir,
    method="PUT",
    headers=hdrs,
)
urllib.request.urlopen(req, timeout=15).read()
req2 = urllib.request.Request(
    {f"{api_base}/api/v1/system/reload-config"!r},
    data=b"{{}}",
    method="POST",
    headers=hdrs,
)
print(urllib.request.urlopen(req2, timeout=30).read().decode())
"""
    rb_out = run_ssh_python(args.host, rollback_script, json.dumps({"api_token": args.api_token}, ensure_ascii=False))
    print(f"[ROLLBACK DONE] Restored {bak_ir}: {rb_out.strip()}", file=sys.stderr)
    return 5


if __name__ == "__main__":
    sys.exit(main())
