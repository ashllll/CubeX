import fnmatch
import json
import os
import re
import shutil
import sys

STANDARD_STRATEGY_TARGETS = {
    "DIRECT", "REJECT",
    "🇭🇰 香港自动", "🇭🇰 香港手动", "🇭🇰 香港故转", "🇭🇰 香港容灾",
    "🇹🇼 台湾自动", "🇹🇼 台湾手动", "🇹🇼 台湾故转", "🇹🇼 台湾容灾",
    "🇯🇵 日本自动", "🇯🇵 日本手动", "🇯🇵 日本故转", "🇯🇵 日本容灾",
    "🇸🇬🇯🇵🇰🇷 新日韩自动", "🇸🇬🇯🇵🇰🇷 新日韩手动", "🇸🇬🇯🇵🇰🇷 新日韩故转", "🇸🇬🇯🇵🇰🇷 新日韩容灾",
    "🇺🇸 美国自动", "🇺🇸 美国手动", "🇺🇸 美国故转", "🇺🇸 美国容灾",
    "🏠 自建自动", "🏠 自建手动", "🏠 自建故转", "🏠 自建容灾",
    "🌐 其它自动", "🌐 其它手动", "🌐 其它故转", "🌐 其它容灾",
}

SECRET_NAMES = {
    "console-auth.json",
    "console-sessions.json",
    "ai-config.json",
    "portable_export.json",
    "sub_snapshots",
    "lkg.json",
    "config.last-known-good.json",
    "commit_confirm.json",
}
SECRET_PATTERNS = ("portable_sub*.json",)
CACHE_PATTERNS = ("*.db",)

LAYOUT_BASES = ("", "store", "app", os.path.join("app", "store"))


def discover_layouts(target_dir):
    layouts = []
    seen = set()
    for base in LAYOUT_BASES:
        root = os.path.join(target_dir, base) if base else target_dir
        data_dir = os.path.join(root, "data")
        etc_dir = os.path.join(root, "etc")
        if os.path.isdir(data_dir) or os.path.isdir(etc_dir):
            key = (os.path.abspath(data_dir), os.path.abspath(etc_dir))
            if key not in seen:
                seen.add(key)
                layouts.append((data_dir, etc_dir))
    return layouts


def _scrub_ir(data_dir):
    ir_path = os.path.join(data_dir, "config.ir.json")
    if not os.path.exists(ir_path):
        return
    try:
        with open(ir_path, "r", encoding="utf-8") as f:
            ir = json.load(f)
        ir["subscriptions"] = []
        ir["proxies"] = []
        ir["device_policies"] = []
        if isinstance(ir.get("network"), dict) and "clash_secret" in ir["network"]:
            ir["network"]["clash_secret"] = ""
        for g in ir.get("groups", []):
            name = g.get("name", "")
            cat = g.get("category", "")
            if cat == "region" or any(k in name for k in ["香港", "台湾", "日本", "新日韩", "美国", "自建", "其它"]):
                g["proxies"] = ["DIRECT"]
                g["now"] = "DIRECT"
            else:
                g["proxies"] = [p for p in g.get("proxies", []) if p in STANDARD_STRATEGY_TARGETS]
                if not g["proxies"]:
                    g["proxies"] = ["🇯🇵 日本自动", "🇭🇰 香港自动", "DIRECT"]
                if g.get("now") not in STANDARD_STRATEGY_TARGETS:
                    g["now"] = g["proxies"][0]
        with open(ir_path, "w", encoding="utf-8") as f:
            json.dump(ir, f, indent=2, ensure_ascii=False)
        print(f"  ✓ Desensitized {ir_path} (0 subs, 0 proxies, pristine groups)")
    except Exception as e:
        print(f"  Error desensitizing IR {ir_path}: {e}")
        raise


def _scrub_singbox(etc_dir):
    sb_path = os.path.join(etc_dir, "config.json")
    if not os.path.exists(sb_path):
        return
    try:
        with open(sb_path, "r", encoding="utf-8") as f:
            sb = json.load(f)
        clean_outbounds = []
        for ob in sb.get("outbounds", []):
            ob_type = ob.get("type", "")
            if ob_type in ["direct", "block", "dns"]:
                clean_outbounds.append(ob)
            elif ob_type in ["selector", "urltest"]:
                filtered = [o for o in ob.get("outbounds", []) if o in ["direct", "block", "dns-out"] or o in STANDARD_STRATEGY_TARGETS]
                if not filtered:
                    filtered = ["direct"]
                ob["outbounds"] = filtered
                clean_outbounds.append(ob)
        sb["outbounds"] = clean_outbounds
        exp_cfg = sb.get("experimental")
        if isinstance(exp_cfg, dict) and isinstance(exp_cfg.get("clash_api"), dict):
            if "secret" in exp_cfg["clash_api"]:
                exp_cfg["clash_api"]["secret"] = ""
        route_cfg = sb.get("route")
        if isinstance(route_cfg, dict) and isinstance(route_cfg.get("rules"), list):
            clean_rules = []
            for rule in route_cfg["rules"]:
                src_cidrs = rule.get("source_ip_cidr") if isinstance(rule, dict) else None
                if isinstance(src_cidrs, list) and any(
                    str(c).startswith(("10.", "192.168.", "172.")) for c in src_cidrs
                ):
                    continue
                clean_rules.append(rule)
            route_cfg["rules"] = clean_rules
        with open(sb_path, "w", encoding="utf-8") as f:
            json.dump(sb, f, indent=2, ensure_ascii=False)
        print(f"  ✓ Desensitized {sb_path}")
    except Exception as e:
        print(f"  Error desensitizing sing-box {sb_path}: {e}")
        raise


def _scrub_mihomo(etc_dir):
    mh_path = os.path.join(etc_dir, "config.yaml")
    if not os.path.exists(mh_path):
        return
    try:
        with open(mh_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        new_lines = []
        skip_proxies = False
        personal_src_cidr = re.compile(r"^\s*-\s*SRC-IP-CIDR,(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)")
        top_secret_re = re.compile(r"^secret\s*:")
        for line in lines:
            if top_secret_re.match(line):
                new_lines.append('secret: ""\n')
                continue
            if line.startswith("proxies:"):
                new_lines.append("proxies: []\n")
                skip_proxies = True
                continue
            if skip_proxies:
                if line.startswith("proxy-groups:") or (line and not line.startswith(" ") and not line.startswith("-") and ":" in line):
                    skip_proxies = False
                    new_lines.append(line)
                continue
            if personal_src_cidr.match(line):
                continue
            new_lines.append(line)
        with open(mh_path, "w", encoding="utf-8") as f:
            f.writelines(new_lines)
        print(f"  ✓ Desensitized {mh_path}")
    except Exception as e:
        print(f"  Error desensitizing mihomo {mh_path}: {e}")
        raise


def _scrub_wireguard(data_dir):
    wg_path = os.path.join(data_dir, "wireguard.json")
    if not os.path.exists(wg_path):
        return
    try:
        with open(wg_path, "r", encoding="utf-8") as f:
            wg = json.load(f)
        cfg = wg.get("config", {})
        cfg["private_key"] = ""
        cfg["public_key"] = ""
        cfg["endpoint_host"] = ""
        cfg["cloud_ddns"] = ""
        wg["peers"] = []
        with open(wg_path, "w", encoding="utf-8") as f:
            json.dump(wg, f, indent=2, ensure_ascii=False)
        print(f"  ✓ Desensitized {wg_path} (0 keys, 0 peers, 0 ddns)")
    except Exception as e:
        print(f"  Error desensitizing wireguard {wg_path}: {e}")
        raise


def _scrub_host_ros(data_dir):
    for cfg_file in ["host-config.json", "ros-config.json"]:
        cp = os.path.join(data_dir, cfg_file)
        if not os.path.exists(cp):
            continue
        try:
            with open(cp, "r", encoding="utf-8") as f:
                c = json.load(f)
            c["password"] = ""
            c["host"] = ""
            if "private_key" in c:
                c["private_key"] = ""
            with open(cp, "w", encoding="utf-8") as f:
                json.dump(c, f, indent=2, ensure_ascii=False)
            print(f"  ✓ Desensitized {cp}")
        except Exception as e:
            print(f"  Error desensitizing {cp}: {e}")
            raise


def _scrub_glados(data_dir):
    glados_path = os.path.join(data_dir, "glados-config.json")
    if not os.path.exists(glados_path):
        return
    try:
        with open(glados_path, "r", encoding="utf-8") as f:
            gc = json.load(f)
        gc["cookie"] = ""
        gc["sub_url"] = ""
        gc["email"] = ""
        gc["points"] = 0
        gc["left_days"] = "0"
        gc["synced_nodes"] = 0
        gc["last_checkin_status"] = ""
        gc["enabled"] = False
        with open(glados_path, "w", encoding="utf-8") as f:
            json.dump(gc, f, indent=2, ensure_ascii=False)
        print(f"  ✓ Desensitized {glados_path} (0 cookie, 0 sub_url)")
    except Exception as e:
        print(f"  Error desensitizing {glados_path}: {e}")
        raise


def _remove_secret_files(data_dir):
    if not os.path.isdir(data_dir):
        return
    try:
        entries = sorted(os.listdir(data_dir))
    except OSError as e:
        raise RuntimeError(f"Failed to list data directory {data_dir}: {e}") from e
    for name in entries:
        matched = name in SECRET_NAMES or any(fnmatch.fnmatch(name, p) for p in SECRET_PATTERNS + CACHE_PATTERNS)
        if name.endswith(("-wal", "-shm")):
            base = name[:-4]
            if base.endswith(".db"):
                matched = True
        if not matched:
            continue
        path = os.path.join(data_dir, name)
        try:
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path)
            elif os.path.lexists(path):
                os.remove(path)
            else:
                continue
        except OSError as e:
            raise RuntimeError(f"Failed to remove secret/cache file {path}: {e}") from e
        print(f"  ✓ Removed secret/cache file: {path}")


def desensitize(target_dir):
    if not os.path.isdir(target_dir):
        raise FileNotFoundError(f"Target directory does not exist: {target_dir}")

    print(f"🧹 Running strict desensitization on: {target_dir}")

    # 0. Thoroughly remove any backup directories (e.g. ros_backup, backups, etc.)
    for root, dirs, files in os.walk(target_dir, topdown=True):
        for d in list(dirs):
            if "backup" in d.lower() or d == "ros_backup":
                bp = os.path.join(root, d)
                try:
                    shutil.rmtree(bp)
                    print(f"  ✓ Removed backup directory: {bp}")
                    dirs.remove(d)
                except OSError as e:
                    print(f"  Error removing backup dir {bp}: {e}")
                    raise

    layouts = discover_layouts(target_dir)
    for data_dir, etc_dir in layouts:
        _scrub_ir(data_dir)
        _scrub_singbox(etc_dir)
        _scrub_mihomo(etc_dir)
        _scrub_wireguard(data_dir)
        _scrub_host_ros(data_dir)
        _scrub_glados(data_dir)
        _remove_secret_files(data_dir)

    # Delete runtime artifacts and scratch files across all layouts
    for root, dirs, files in os.walk(target_dir):
        for fl in files:
            if fl == "cache.db" or fl.endswith(".log") or fl.endswith(".sqlite") or fl.endswith(".pid"):
                p = os.path.join(root, fl)
                try:
                    if os.path.lexists(p):
                        os.remove(p)
                        print(f"  ✓ Removed runtime file: {fl}")
                except OSError as e:
                    print(f"  Error removing runtime file {p}: {e}")
                    raise


if __name__ == "__main__":
    if len(sys.argv) > 1:
        desensitize(sys.argv[1])
    else:
        print("Usage: python desensitize.py <directory>")
        sys.exit(1)
