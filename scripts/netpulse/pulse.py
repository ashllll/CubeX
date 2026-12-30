"""Read-only gateway probes. Probe results cannot request repair actions."""
import asyncio
import http.client
import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

STATE = Path(os.environ.get("STATE_DIRECTORY", "/var/lib/cubex-netpulse")) / "state.json"
LIVE = Path(os.environ.get("RUNTIME_DIRECTORY", "/run/cubex-netpulse")) / "live.json"
WAN = os.environ.get("NETPULSE_WAN", "wan0")
INTERFACES = (WAN, os.environ.get("NETPULSE_LAN", "lan0"), "cubex-tun")
DNS_SERVER = os.environ.get("NETPULSE_DNS", "127.0.0.1")
TCP = "TCP重传"
TCP_BAD_SAMPLES = 10
TCP_QUIET_SECONDS = 60
FAILURE_CONFIRM_SECONDS = 30
FAILURE_CONFIRM_SAMPLES = 2
PINGS = {"网关": os.environ.get("NETPULSE_GATEWAY", ""), "公网IPv4甲": "223.5.5.5", "公网IPv4乙": "119.29.29.29",
         "公网IPv6": "2400:3200::1"}
DNS = {"DNS哨兵": "health.cubex.local", "DNS直连": "www.baidu.com", "DNS代理": "api.openai.com"}
MODEL_HOST = os.environ.get("NETPULSE_MODEL_HOST", "")
MODEL = os.environ.get("NETPULSE_MODEL", "Qwen4-35B-A3B")
CN = ("https://connectivitycheck.platform.hicloud.com/generate_204",
      "https://connect.rom.miui.com/generate_204")
PROXY = ("https://www.gstatic.com/generate_204", "https://cp.cloudflare.com/generate_204")


def _resolve_cubex_token():
    for env_key in ("NETPULSE_CUBEX_TOKEN", "NETDOCTOR_CUBEX_TOKEN", "CUBEX_API_TOKEN", "CUBEX_TOKEN"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return val
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY", "").strip()
    if cred_dir:
        for name in ("cubex-token", "cubex-api-token", "cubex_token", "cubex_api_token", "api-token"):
            try:
                val = (Path(cred_dir) / name).read_text(encoding="utf-8").strip()
            except (OSError, UnicodeError):
                continue
            if val:
                return val
    now = time.time()
    for cand in ("/opt/cubex/store/data/console-sessions.json", "/opt/cubex/data/console-sessions.json",
                 "store/data/console-sessions.json", "data/console-sessions.json"):
        try:
            data = json.loads(Path(cand).read_text(encoding="utf-8"))
            sessions = data.get("sessions") or {}
            best_tok, best_exp = "", 0.0
            for tok, exp_raw in sessions.items():
                exp_ts = timestamp(exp_raw)
                if tok and exp_ts > now and exp_ts > best_exp:
                    best_tok, best_exp = tok, exp_ts
            if best_tok:
                return best_tok
        except (OSError, ValueError, TypeError, AttributeError, UnicodeError):
            continue
    return None


def fetch(path, timeout=1):
    conn = http.client.HTTPConnection("127.0.0.1:2026", timeout=timeout)
    try:
        headers = {}
        token = _resolve_cubex_token()
        if token:
            headers["Authorization"] = "Bearer " + token
        conn.request("GET", path, headers=headers)
        res = conn.getresponse()
        if res.status != 200 and not (path == "/healthz/dataplane" and res.status == 503):
            raise ValueError(f"HTTP {res.status}")
        raw = res.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("oversized response")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError("unexpected JSON")
        return result
    finally:
        conn.close()


def timestamp(value):
    try:
        s = re.sub(r"Z$", "+00:00", str(value).strip())
        s = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), s)
        return datetime.fromisoformat(s).timestamp()
    except (TypeError, ValueError, OverflowError):
        return 0


def run(*args, timeout=8):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""


def notice(state, now, title, body):
    state.setdefault("outbox", []).append({"at": now, "title": title, "body": body})


def save(path, state):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w") as f:
        json.dump(state, f, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    tmp.replace(path)
    parent = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def flush_notices(state, now, sender):
    queue = state.get("outbox", [])
    if not queue or now < state.get("push_retry_at", 0):
        return False
    batch = queue[:8]
    title = "CubeX · " + batch[-1]["title"]
    entries = []
    for item in batch:
        stamp = datetime.fromtimestamp(item["at"]).strftime("%m-%d %H:%M:%S")
        entries.append(f"{stamp} {item['title']}\n\n{item['body'][:1800]}")
    result = sender(title, "\n\n---\n\n".join(entries))
    title = result.get("title", title)
    state["last_push"] = dict(at=now, title=title, count=len(batch), result=result)
    if result.get("ok"):
        del queue[:len(batch)]
        state["push_failures"] = 0
        state.pop("push_retry_at", None)
    else:
        failures = state.get("push_failures", 0) + 1
        state["push_failures"] = failures
        state["push_retry_at"] = now + min(900, 60 * 2 ** min(failures - 1, 4))
    return True


def ping(addr):
    rc, out = run("/usr/bin/ping", "-n", "-c1", "-W0.8", addr, timeout=1.5)
    match = re.search(r"time[=<]([\d.]+) ms", out)
    if rc or not match:
        raise ValueError("无回包" if rc == 1 else "探测执行失败")
    return float(match[1])


def dns(name):
    rc, out = run("/usr/bin/dig", "@" + DNS_SERVER, name, "A", "+short", "+time=1", "+tries=1", timeout=2)
    ips = [ipaddress.IPv4Address(s) for s in out.splitlines() if re.fullmatch(r"[0-9.]+", s)]
    if rc or not ips:
        raise ValueError("无A记录")
    if name == DNS["DNS哨兵"] and str(ips[0]) != "127.0.20.26":
        raise ValueError("哨兵地址不符")
    if name == DNS["DNS代理"] and not all(i in ipaddress.ip_network("198.18.0.0/15") for i in ips):
        raise ValueError("未返回代理地址")
    if name == DNS["DNS直连"] and not all(i.is_global for i in ips):
        raise ValueError("未返回公网地址")


class HTTPS:
    def __init__(self, urls, proxy):
        self.targets = [urlsplit(u) for u in urls]
        self.proxy = proxy
        self.conn = None

    def __call__(self):
        host = self.targets[0].hostname
        if not self.conn:
            if self.proxy:
                self.conn = http.client.HTTPSConnection("127.0.0.1", 7890, timeout=2)
                self.conn.set_tunnel(host, 443)
            else:
                self.conn = http.client.HTTPSConnection(host, timeout=2)
        try:
            self.conn.request("GET", self.targets[0].path, headers={"Host": host, "Accept-Encoding": "identity"})
            r = self.conn.getresponse()
            if r.status != 204 or r.read(1):
                raise ValueError("HTTP " + str(r.status))
        except (OSError, ValueError, http.client.HTTPException):
            self.conn.close()
            self.conn = None
            self.targets.reverse()
            raise


def plane():
    data = fetch("/healthz/dataplane")
    if abs(time.time() - timestamp(data.get("checked_at"))) > 6:
        raise ValueError("健康数据过期")
    if data.get("healthy") is not True:
        bad = [k for k in ("core_alive", "clash_api", "tun_ready", "dns_service", "dns_sentinel")
               if data.get(k) is False]
        raise ValueError("健康异常 " + ",".join(bad))


def model():
    key = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "model-key").read_text().strip()
    conn = http.client.HTTPConnection(MODEL_HOST, timeout=3)
    try:
        conn.request("GET", "/v1/models", headers={"Authorization": "Bearer " + key})
        res = conn.getresponse()
        if res.status != 200:
            raise ValueError(f"HTTP {res.status}")
        data = json.loads(res.read(1024 * 1024)).get("data")
        if not isinstance(data, list) or not any(isinstance(m, dict) and m.get("id") == MODEL for m in data):
            raise ValueError("未找到通知模型")
    finally:
        conn.close()


def counters():
    values = {}
    for path in ("snmp", "netstat"):
        lines = Path("/proc/net", path).read_text().splitlines()
        for names, numbers in zip(lines[::2], lines[1::2]):
            proto, *keys = names.split()
            if proto in ("Tcp:", "TcpExt:", "Udp:"):
                values.update({proto + k: int(v) for k, v in zip(keys, numbers.split()[1:])})
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        name, raw = line.strip().split(":")
        if name not in INTERFACES:
            continue
        cols = list(map(int, raw.split()))
        for k, v in (("rx", cols[0]), ("tx", cols[8]), ("errors", cols[2]+cols[10]), ("drops", cols[3]+cols[11])):
            values[name+"."+k] = v
    for line in Path("/proc/net/snmp6").read_text().splitlines():
        key, value = line.split()
        if key in ("Udp6InErrors", "Udp6SndbufErrors"):
            values[key] = int(value)
    cpu = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    values.update(cpu=sum(cpu), idle=cpu[3], iowait=cpu[4])
    return values


def network_stats(now, old):
    def delta(k):
        return max(0, now.get(k, 0) - old.get(k, now.get(k, 0)))

    errors = {}
    stats = {"established": now["Tcp:CurrEstab"]}
    drops = ("TcpExt:ListenDrops", "TcpExt:ListenOverflows", "Udp:InErrors", "Udp:SndbufErrors",
             "Udp6InErrors", "Udp6SndbufErrors")
    for k in ("Tcp:RetransSegs", "Tcp:OutSegs", "Tcp:EstabResets", "Tcp:AttemptFails", *drops,
              *(i+"."+k for i in INTERFACES for k in ("rx", "tx", "errors", "drops"))):
        stats[k] = delta(k)
    for name in INTERFACES:
        if name+".rx" not in now:
            errors[name] = "接口不可见"
        elif stats[name+".errors"] or stats[name+".drops"]:
            errors[name] = f"收发错误增加{stats[name+'.errors']}，丢弃增加{stats[name+'.drops']}"
    retrans, sent = stats["Tcp:RetransSegs"], stats["Tcp:OutSegs"]
    if retrans >= 20 and retrans >= sent * 0.08:
        errors[TCP] = f"重传增加{retrans}，发送增加{sent}"
    for k in drops:
        if stats[k]:
            errors[k] = f"计数增加{stats[k]}"
    if delta("cpu"):
        stats["cpu_pct"] = round(100 * (1 - (delta("idle")+delta("iowait"))/delta("cpu")), 1)
        stats["iowait_pct"] = round(100 * delta("iowait")/delta("cpu"), 1)
    return stats, errors


def resources():
    mem = dict(re.findall(r"^(MemTotal|MemAvailable):\s+(\d+)", Path("/proc/meminfo").read_text(), re.M))
    disk = shutil.disk_usage("/")
    ct = Path("/proc/sys/net/netfilter")
    stats = dict(mem_available_pct=round(100*int(mem["MemAvailable"])/int(mem["MemTotal"]), 1),
                 disk_used_pct=round(100*disk.used/disk.total, 1),
                 load1=os.getloadavg()[0],
                 conntrack=int((ct/"nf_conntrack_count").read_text()),
                 conntrack_max=int((ct/"nf_conntrack_max").read_text()))
    issues = {}
    if stats["conntrack"] >= 0.85 * stats["conntrack_max"]:
        issues["连接跟踪"] = f"{stats['conntrack']}/{stats['conntrack_max']}"
    for row in Path("/sys/class/hwmon").glob("hwmon*"):
        name = (row/"name").read_text().strip()
        for item in ("temp1_input", "fan1_input", "temp1_alarm", "in0_lcrit_alarm"):
            path = row/item
            if path.exists():
                val = int(path.read_text())
                stats[name+"."+item] = val
                if item.endswith("_alarm") and val:
                    issues[name] = "硬件报告 " + item
                if name == "cpu_thermal" and item == "temp1_input" and val >= 85000:
                    issues["CPU温度"] = f"{val/1000}°C"
    if stats["mem_available_pct"] < 5:
        issues["内存不足"] = f"可用{stats['mem_available_pct']}%"
    if stats["disk_used_pct"] >= 95:
        issues["磁盘空间"] = f"使用{stats['disk_used_pct']}%"
    return stats, issues


def clock(t):
    return time.strftime("%H:%M:%S", time.localtime(t))


class Pulse:
    def __init__(self, state):
        self.state = state
        self.active = state.setdefault("active", {})
        self.waiting = state.setdefault("waiting", {})
        self.window = defaultdict(deque)
        self.metrics = {}
        self.paused = None
        self.dirty = False
        self.started = time.time()
        for name, record in self.active.items():
            record["good"] = 0
            if name in self.waiting:
                self.waiting[name] = record

    def record(self, name, at, reason, ms=None, group=None):
        if ms is not None:
            self.window[name].append((at, round(ms, 1), reason))
        row = self.active.get(name)
        if reason:
            if row:
                previous_good = row.get("good", 0)
                row.update(bad=at, reason=reason, count=row["count"]+1, good=0)
                if name != TCP:
                    if previous_good or "fail_since" not in row:
                        row["fail_since"] = at
                        row["fails"] = 1
                    else:
                        row["fails"] = row.get("fails", 0) + 1
                if name == TCP:
                    if row["count"] == TCP_BAD_SAMPLES:
                        self.state.setdefault("tcp_alert", {"episodes": 0})
                    self.dirty = True
                return
            row = self.active[name] = dict(start=at, bad=at, reason=reason, count=1, good=0, group=group,
                                           episodes=self.waiting.get(name, {}).get("episodes", 0)+1)
            if name != TCP:
                row.update(notified=False, fails=1, fail_since=at)
        elif not row:
            return
        else:
            previous_good = row.get("good", 0)
            row["good"] += 1
            if name != TCP:
                row["fails"] = 0
                row.pop("fail_since", None)
            if row["good"] < 2:
                return
            self.active.pop(name)
            row["cleared"] = at
        self.state.setdefault("history", []).append(dict(row, name=name))
        self.state["history"] = self.state["history"][-512:]
        self.dirty = True
        if name == TCP:
            alert = self.state.get("tcp_alert")
            if alert and not reason:
                alert.update(row, episodes=alert["episodes"]+1)
            return
        if not row.get("notified", True):
            if self.waiting.get(name) is row:
                self.waiting.pop(name, None)
                if not self.waiting:
                    self.state.pop("due", None)
            return
        if (not reason and name.startswith("公网") and name.endswith(" ICMP") and row["reason"] == "无回包"
                and row["count"] == row["episodes"] == 1 and self.waiting.get(name) is row
                and self.overlaps_tcp(row)):
            del self.waiting[name]
            if not self.waiting:
                self.state.pop("due", None)
            return
        self.waiting[name] = row
        self.state.setdefault("due", at + 3)

    def overlaps_tcp(self, row):
        end = row.get("cleared", float("inf"))
        if TCP in self.active and self.active[TCP]["start"] <= end:
            return True
        return any(e["name"] == TCP and "cleared" in e and e["start"] <= end and e["cleared"] >= row["start"]
                   for e in reversed(self.state["history"]))

    def update_metrics(self, group, at, stats, errors):
        self.metrics[group] = stats
        active = {name for name, row in self.active.items() if row.get("group") == group}
        for name in active | set(errors):
            self.record(name, at, errors.get(name), group=group)

    def snapshot(self, now):
        probes = {}
        for name, samples in self.window.items():
            while samples and samples[0][0] < now-60:
                samples.popleft()
            if not samples:
                continue
            delays = sorted(ms for _, ms, _ in samples)
            probes[name] = dict(at=samples[-1][0], ms=samples[-1][1], reason=samples[-1][2],
                                no_reply=sum(s[2]=="无回包" for s in samples),
                                samples=len(samples), abnormal=sum(bool(s[2]) for s in samples),
                                max_ms=delays[-1], p95_ms=delays[int(0.95*(len(delays)-1))],
                                jitter_ms=round(max((abs(a[1]-b[1]) for a,b in zip(samples,list(samples)[1:])),default=0),1))
        return dict(at=now, started=self.started, paused=self.paused, probes=probes,
                    metrics=self.metrics, active=list(self.active))

    def prepare(self, now):
        if self.state.get("outbox"):
            return
        for name, row in self.active.items():
            if name == TCP or row.get("notified", True):
                continue
            if (row.get("fails", 0) >= FAILURE_CONFIRM_SAMPLES
                    and now - row.get("fail_since", now) >= FAILURE_CONFIRM_SECONDS):
                row["notified"] = True
                self.waiting[name] = row
                self.state["due"] = now
                self.dirty = True
        alert = self.state.get("tcp_alert")
        if (alert and TCP in self.active and not alert.get("notified")
                and self.active[TCP]["count"] >= TCP_BAD_SAMPLES):
            self.waiting[TCP] = self.active[TCP]
            alert["notified"] = True
            self.state["due"] = now
        elif alert and TCP not in self.active and now >= alert["cleared"] + TCP_QUIET_SECONDS:
            self.waiting[TCP] = self.state.pop("tcp_alert")
            self.state["due"] = now
        if not self.waiting or now < self.state["due"]:
            return
        # Keep noisy single-target fluctuations in history and batch recurring ones.
        isolated = (len(self.waiting) == 1 and self.active.keys() <= {TCP}
                    and next(iter(self.waiting)).endswith(" ICMP"))
        if isolated and now < self.state.get("next_single", 0):
            return
        if isolated:
            self.state["next_single"] = now + 180
        lines = []
        for name, row in self.waiting.items():
            stage = f"{clock(row['cleared'])}连续两次复测正常" if "cleared" in row else "尚未确认恢复"
            burst = f"共{row['episodes']}段，最近一段" if row["episodes"] > 1 else ""
            lines.append(f"{burst}{clock(row['start'])} {name} {row['reason']}，异常{row['count']}次，{stage}")
        if TCP not in self.waiting and any(self.overlaps_tcp(row) for name, row in self.waiting.items()
                                           if name.startswith(("DNS", "CubeX")) or name.endswith("HTTPS")):
            lines.append("同期观测到TCP重传升高。")
        recent = [name for name, q in self.window.items() if q and now-q[-1][0] < 9 and not q[-1][2]
                  and name not in self.active and name not in self.waiting]
        context = "，".join(recent) or "无"
        body = "\n".join(lines) + "\n其余近期探测通过项：" + context
        if self.paused is True:
            body += "\n代理处于暂停状态。"
        notice(self.state, int(now), "网关实时观测", body)
        self.waiting.clear()
        self.state.pop("due")
        self.dirty = True

    def commit(self):
        if self.dirty:
            save(STATE, self.state)
            self.dirty = False

    async def notify(self, sender):
        # Keep live state on the event loop while the sender runs in a worker.
        while True:
            await asyncio.sleep(0.5)
            now = time.time()
            self.prepare(now)
            self.commit()
            if not self.state.get("outbox") or now < self.state.get("push_retry_at", 0):
                continue
            copy = dict(self.state, outbox=self.state["outbox"][:])
            await asyncio.to_thread(flush_notices, copy, int(now), sender)
            for k in ("outbox", "last_push", "push_failures", "push_retry_at"):
                if k in copy:
                    self.state[k] = copy[k]
                else:
                    self.state.pop(k, None)
            self.dirty = True
            self.commit()

    async def probe(self, name, interval, limit, check, *args, offset=0, proxy=False):
        await asyncio.sleep(offset)
        while True:
            start = time.monotonic()
            if not proxy or self.paused is not True:
                reason = ""
                try:
                    result = await asyncio.to_thread(check, *args)
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    result = None
                    reason = str(exc)[:60] if isinstance(exc, ValueError) else type(exc).__name__
                ms = result if result is not None else (time.monotonic()-start)*1000
                if not reason and ms >= limit:
                    reason = f"延迟{round(ms)}ms"
                self.record(name, time.time(), reason, ms)
            delay = 1 if name in self.active and self.active[name]["count"] < 4 else interval
            await asyncio.sleep(max(0.15, start + delay - time.monotonic()))

    async def host(self):
        old = {}
        tick = 0
        while True:
            start = time.monotonic()
            now = time.time()
            try:
                current = counters()
                stats, issues = network_stats(current, old)
                old = current
                if not any(line.startswith(WAN + "\t00000000\t") for line in Path("/proc/net/route").read_text().splitlines()):
                    issues["IPv4默认路由"] = f"未见{WAN}默认路由"
                if not any(line.startswith("0"*32+" 00 ") and line.split()[-1] == WAN
                           for line in Path("/proc/net/ipv6_route").read_text().splitlines()):
                    issues["IPv6默认路由"] = f"未见{WAN}默认路由"
                self.update_metrics("network", now, stats, issues)
                if tick % 5 == 0:
                    self.update_metrics("system", now, *resources())
                self.record("内核指标采集", now, None)
            except (OSError, ValueError, KeyError, IndexError) as exc:
                self.record("内核指标采集", now, type(exc).__name__)
            tmp = LIVE.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.snapshot(now), ensure_ascii=False))
            tmp.replace(LIVE)
            self.commit()
            tick += 1
            await asyncio.sleep(max(0.2, start + 1 - time.monotonic()))

    def status(self):
        status = fetch("/api/v1/system/status")
        if not isinstance(status.get("proxy_paused"), bool):
            raise ValueError("代理状态未知")
        self.paused = status["proxy_paused"]
        if status.get("engine_circuit_broken"):
            raise ValueError("代理熔断")

    async def run(self, sender):
        for name, address in (("NETPULSE_GATEWAY", PINGS["网关"]), ("NETPULSE_DNS", DNS_SERVER)):
            try:
                ipaddress.ip_address(address)
            except ValueError:
                raise ValueError(f"{name} 需要有效的 IP 地址") from None
        async with asyncio.TaskGroup() as group:
            group.create_task(self.host())
            group.create_task(self.notify(sender))
            for offset, (name, addr) in zip((0, 0.25, 0.75, 0.5), PINGS.items()):
                group.create_task(self.probe(name+" ICMP", 1, 100 if name == "网关" else 250, ping, addr, offset=offset))
            for i, (name, domain) in enumerate(DNS.items()):
                group.create_task(self.probe(name, 2 if i == 0 else 5, 500, dns, domain, offset=0.4*i, proxy=i != 1))
            group.create_task(self.probe("CubeX状态", 2, 700, self.status))
            if MODEL_HOST:
                group.create_task(self.probe("本地模型接口", 30, 2500, model, offset=1))
            group.create_task(self.probe("CubeX数据面", 1, 700, plane, offset=0.3, proxy=True))
            group.create_task(self.probe("直连HTTPS", 5, 1200, HTTPS(CN, False)))
            group.create_task(self.probe("代理HTTPS", 5, 1500, HTTPS(PROXY, True), offset=0.6, proxy=True))


def log_notice(title, body):
    try:
        print(title, body, sep="\n", flush=True)
    except OSError:
        return {"ok": False}
    return {"ok": True}


def notification_sender():
    if os.environ.get("NETPULSE_NOTIFY", "").strip().lower() in ("iphone", "netdoctor"):
        import netdoctor
        return netdoctor.send_iphone
    return log_notice


if __name__ == "__main__":
    pulse = Pulse(json.loads(STATE.read_text()) if STATE.exists() else {})
    asyncio.run(pulse.run(notification_sender()))
