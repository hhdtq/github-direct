#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""GitHub 直连助手

原理：
1. 通过 DoH（阿里/腾讯/AdGuard）拿到 GitHub 各域名的候选 IP，并叠加社区常用 IP 池、
   官方 api.github.com/meta 公布的地址段；
2. 对每条候选线路做真实的 TLS + HTTP 握手（不是只测 TCP 端口），只有真正握手成功的
   才算可用，按耗时排序取最快；
3. 把最优 IP 写入 hosts（带标记块，随时可一键还原），刷新 DNS；
4. 再用域名做一次完整访问验证，结果直接显示在界面上。

不依赖任何第三方加速服务，不改系统代理，卸载即恢复。
"""

import ctypes
import json
import os
import queue
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from tkinter import ttk, messagebox

APP_NAME = "GitHub 直连助手"
VERSION = "1.0"

TAG_BEGIN = "# >>> GitHub Direct BEGIN >>>"
TAG_END = "# <<< GitHub Direct END >>>"

HOSTS_PATH = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                          "System32", "drivers", "etc", "hosts")
DATA_DIR = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "GitHubDirect")
STATE_PATH = os.path.join(DATA_DIR, "state.json")
LOG_PATH = os.path.join(DATA_DIR, "run.log")

CREATE_NO_WINDOW = 0x08000000
UA = "GitHubDirect/1.0"

# 需要加速的域名（顺序即表格顺序）
DOMAINS = [
    "github.com",
    "api.github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "gist.githubusercontent.com",
    "avatars.githubusercontent.com",
    "camo.githubusercontent.com",
    "media.githubusercontent.com",
    "user-images.githubusercontent.com",
    "github.githubassets.com",
]

DOH_ENDPOINTS = [
    ("https://dns.alidns.com/resolve?name={d}&type=A", "阿里 DoH"),
    ("https://doh.pub/dns-query?name={d}&type=A", "腾讯 DoH"),
    ("https://dns.adguard-dns.com/resolve?name={d}&type=A", "AdGuard DoH"),
]

# 社区长期使用的 GitHub 前端 IP（仅作候选，实测不过的就淘汰）
SEED_CORE = [
    "20.205.243.166", "20.207.73.82", "20.27.177.113", "20.200.245.247",
    "20.175.192.147", "20.233.83.145", "20.29.134.23", "20.199.39.232",
    "20.217.135.5", "20.26.156.215", "20.250.119.67", "140.82.112.3",
    "140.82.113.3", "140.82.114.3", "140.82.121.3",
]
SEED_API = [
    "20.205.243.168", "20.200.245.245", "20.27.177.116", "20.207.73.85",
    "20.199.39.228", "20.26.156.210", "140.82.112.6", "140.82.121.6",
]
SEED_FASTLY = ["185.199.108.133", "185.199.109.133", "185.199.110.133", "185.199.111.133"]
SEED_ASSETS = ["185.199.108.215", "185.199.109.215", "185.199.110.215", "185.199.111.215"]


def seed_for(domain):
    if domain == "github.com":
        return SEED_CORE
    if domain == "api.github.com":
        return SEED_API
    if domain == "github.githubassets.com":
        return SEED_ASSETS
    if domain.endswith("githubusercontent.com") or domain == "gist.github.com":
        return SEED_FASTLY
    return SEED_CORE


# ---------------------------------------------------------------- 基础工具

def log_raw(msg):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write("%s  %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def resource_path(name):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)


def flush_dns():
    try:
        subprocess.run(["ipconfig", "/flushdns"], capture_output=True,
                       creationflags=CREATE_NO_WINDOW, timeout=15)
        return True
    except Exception:
        return False


def valid_ip(text):
    if not isinstance(text, str):
        return False
    parts = text.strip().split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit() or not 0 <= int(p) <= 255:
            return False
    first = int(parts[0])
    return not (first == 0 or first == 127 or first >= 224)


def uniq(seq):
    seen, out = set(), []
    for x in seq:
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


SYS_CTX = ssl.create_default_context()
SYS_CTX.set_alpn_protocols(["http/1.1"])


def tls_probe(ip, domain, timeout=5.0):
    """直连 ip 并用 domain 做 SNI，完成一次 TLS + HTTP 请求。成功返回耗时(ms)。"""
    t0 = time.perf_counter()
    sock = None
    try:
        sock = socket.create_connection((ip, 443), timeout=timeout)
        with SYS_CTX.wrap_socket(sock, server_hostname=domain) as ssock:
            sock = None
            ssock.settimeout(timeout)
            ssock.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
                           "Connection: close\r\n\r\n" % (domain, UA)).encode())
            head = ssock.recv(32)
            if not head.startswith(b"HTTP/"):
                return None
            return (time.perf_counter() - t0) * 1000.0
    except Exception:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def measure(domain, ips, timeout=4.0, workers=16):
    """对一组 IP 做真实握手测试，返回按耗时排序的 [(ms, ip)]。"""
    ok = []
    if not ips:
        return ok
    with ThreadPoolExecutor(max_workers=min(workers, len(ips))) as ex:
        futs = {ex.submit(tls_probe, ip, domain, timeout): ip for ip in ips}
        for f in as_completed(futs):
            try:
                ms = f.result()
            except Exception:
                ms = None
            if ms is not None:
                ok.append((ms, futs[f]))
    ok.sort()
    return ok


def https_check(domain, timeout=6.0, attempts=1):
    """用系统解析（即 hosts）访问，验证整条链路。"""
    req = ("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n"
           "Connection: close\r\n\r\n" % (domain, UA))
    for attempt in range(attempts):
        sock = None
        try:
            sock = socket.create_connection((domain, 443), timeout=timeout)
            with SYS_CTX.wrap_socket(sock, server_hostname=domain) as ssock:
                sock = None
                ssock.settimeout(timeout)
                ssock.sendall(req.encode())
                head = ssock.recv(64).decode("latin-1", "ignore")
            m = re.match(r"HTTP/\d\.\d\s+(\d{3})", head)
            if m:
                return True, m.group(1)
        except Exception:
            pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        if attempt == 0:
            time.sleep(0.5)
    return False, ""


def verify_all(timeout=6.0, domains=None):
    """并行验证域名，默认全部，返回 {domain: (ok, code)}。"""
    targets = list(domains) if domains else list(DOMAINS)
    out = {}
    with ThreadPoolExecutor(max_workers=max(1, len(targets))) as ex:
        futs = {ex.submit(https_check, d, timeout, 1): d for d in targets}
        for f in as_completed(futs):
            d = futs[f]
            try:
                out[d] = f.result()
            except Exception:
                out[d] = (False, "")
    return out


# ---------------------------------------------------------------- 候选来源

def doh_query(domain, endpoint, timeout=3.0):
    try:
        req = urllib.request.Request(endpoint.format(d=domain),
                                     headers={"accept": "application/dns-json",
                                              "user-agent": UA})
        with urllib.request.urlopen(req, timeout=timeout, context=SYS_CTX) as resp:
            data = json.loads(resp.read().decode("utf-8", "ignore"))
    except Exception:
        return []
    return [str(a.get("data", "")).strip()
            for a in data.get("Answer") or []
            if a.get("type") == 1 and valid_ip(str(a.get("data", "")).strip())]


def doh_all(domain):
    """并行查多个 DoH，合并去重。"""
    out = []
    with ThreadPoolExecutor(max_workers=len(DOH_ENDPOINTS)) as ex:
        futs = [ex.submit(doh_query, domain, ep) for ep, _ in DOH_ENDPOINTS]
        for f in as_completed(futs):
            try:
                out.extend(f.result())
            except Exception:
                pass
    return uniq(out)


_meta_cache = {"data": None, "ts": 0.0}


def meta_pool(domain):
    """从官方 api.github.com/meta 取地址段，只取单 IP 和小网段，避免全段扫描。"""
    now = time.time()
    if _meta_cache["data"] is None or now - _meta_cache["ts"] > 3600:
        try:
            req = urllib.request.Request("https://api.github.com/meta",
                                         headers={"user-agent": UA})
            with urllib.request.urlopen(req, timeout=6, context=SYS_CTX) as resp:
                _meta_cache["data"] = json.loads(resp.read().decode("utf-8", "ignore"))
                _meta_cache["ts"] = now
        except Exception:
            _meta_cache["data"] = {}
            _meta_cache["ts"] = now
    key = "api" if domain == "api.github.com" else "web"
    blocks = _meta_cache["data"].get(key) or []
    ips = []
    for block in blocks:
        try:
            addr, _, mask = block.partition("/")
            if ":" in addr:
                continue
            if mask in ("32", ""):
                ips.append(addr)
            elif mask in ("28", "29", "30"):
                base = addr.rsplit(".", 1)[0]
                last = int(addr.rsplit(".", 1)[1])
                for i in range(1, 4):
                    if last + i < 256:
                        ips.append("%s.%d" % (base, last + i))
        except Exception:
            continue
    return uniq(ips)[:14]


def load_state():
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        best = data.get("best") or {}
        return {k: v for k, v in best.items() if isinstance(v, str) and valid_ip(v)}
    except Exception:
        return {}


def save_state(mapping):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(STATE_PATH, "w", encoding="utf-8") as f:
            json.dump({"updated": time.strftime("%Y-%m-%d %H:%M:%S"),
                       "best": {d: v[1] for d, v in mapping.items()}}, f, indent=2)
    except Exception:
        pass


# ---------------------------------------------------------------- hosts 读写

def read_hosts():
    try:
        with open(HOSTS_PATH, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""


def has_block(text=None):
    text = read_hosts() if text is None else text
    return TAG_BEGIN in text


def strip_block(text):
    pattern = re.compile(re.escape(TAG_BEGIN) + r".*?" + re.escape(TAG_END) + r"[ \t]*\r?\n?",
                         re.S)
    return pattern.sub("", text)


def backup_hosts():
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        dst = os.path.join(DATA_DIR, "hosts_backup_%s.txt" % time.strftime("%Y%m%d_%H%M%S"))
        with open(dst, "w", encoding="utf-8", errors="ignore") as f:
            f.write(read_hosts())
        items = sorted(p for p in os.listdir(DATA_DIR) if p.startswith("hosts_backup_"))
        for old in items[:-10]:
            try:
                os.remove(os.path.join(DATA_DIR, old))
            except Exception:
                pass
        return dst
    except Exception:
        return None


def write_hosts(text):
    try:
        subprocess.run(["attrib", "-R", HOSTS_PATH], capture_output=True,
                       creationflags=CREATE_NO_WINDOW, timeout=10)
    except Exception:
        pass
    try:
        with open(HOSTS_PATH, "w", encoding="utf-8", newline="\r\n") as f:
            f.write(text)
        return True, "ok"
    except PermissionError:
        return False, "没有写入 hosts 的权限，请以管理员身份运行"
    except Exception as e:
        return False, "写入失败：%s" % e


def build_block(mapping):
    lines = [TAG_BEGIN]
    for d in DOMAINS:
        if d in mapping:
            lines.append("%-16s %s" % (mapping[d][1], d))
    lines.append(TAG_END)
    return "\n".join(lines)


def apply_hosts(mapping, progress=print):
    if not mapping:
        return False, "没有可用线路"
    if not is_admin():
        return False, "需要管理员权限"
    backup = backup_hosts()
    if backup:
        progress("原 hosts 已备份：%s" % backup)
    text = strip_block(read_hosts()).rstrip("\r\n")
    block = build_block(mapping)
    new_text = (text + "\n\n" + block + "\n") if text.strip() else (block + "\n")
    ok, msg = write_hosts(new_text)
    if ok:
        flush_dns()
        save_state(mapping)
        log_raw("hosts 写入成功：%d 个域名" % len(mapping))
        progress("hosts 已更新，DNS 缓存已刷新")
    else:
        progress("写入失败：%s" % msg)
    return ok, msg


def restore_hosts(progress=print):
    if not is_admin():
        return False, "需要管理员权限"
    if not has_block():
        return True, "当前没有注入记录，无需还原"
    backup_hosts()
    text = strip_block(read_hosts()).rstrip("\r\n")
    ok, msg = write_hosts(text + "\n")
    if ok:
        flush_dns()
        log_raw("hosts 已还原")
        progress("已移除注入条目，DNS 缓存已刷新")
    else:
        progress("还原失败：%s" % msg)
    return ok, msg


# ---------------------------------------------------------------- 核心：选线

def pick_one(domain, hints, progress):
    """三层候选：缓存/DoH → 社区 IP 池 → 官方地址段。返回 (ms, ip) 或 None。"""
    tried = []
    pool = uniq(hints + doh_all(domain))
    got = measure(domain, pool)
    tried.extend(pool)
    if got:
        progress("  %-34s %-15s %.0f ms" % (domain, got[0][1], got[0][0]))
        return got[0]

    pool2 = [ip for ip in uniq(seed_for(domain)) if ip not in tried]
    got = measure(domain, pool2)
    tried.extend(pool2)
    if got:
        progress("  %-34s %-15s %.0f ms（备用池）" % (domain, got[0][1], got[0][0]))
        return got[0]

    if domain in ("github.com", "api.github.com"):
        pool3 = [ip for ip in meta_pool(domain) if ip not in tried]
        got = measure(domain, pool3)
        if got:
            progress("  %-34s %-15s %.0f ms（官方地址段）" % (domain, got[0][1], got[0][0]))
            return got[0]

    progress("  %-34s 无可用线路" % domain)
    return None


def scan(progress=print):
    """返回 (mapping, failed)：mapping = {domain: (ms, ip)}"""
    hints = load_state()
    progress("开始选线：%d 个域名" % len(DOMAINS))
    results = {}

    def work(d):
        return d, pick_one(d, [hints[d]] if d in hints else [], progress)

    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(work, d) for d in DOMAINS]
        for f in as_completed(futs):
            try:
                d, res = f.result()
            except Exception:
                continue
            if res:
                results[d] = res

    mapping = {d: results[d] for d in DOMAINS if d in results}
    failed = [d for d in DOMAINS if d not in results]
    return mapping, failed


# ---------------------------------------------------------------- 命令行自检

def selftest(do_apply=False):
    def p(msg):
        log_raw(msg)
        if sys.stdout is None:
            return
        try:
            print(msg, flush=True)
        except Exception:
            pass

    p("== %s v%s ==" % (APP_NAME, VERSION))
    p("管理员权限：%s   已注入 hosts：%s" % ("是" if is_admin() else "否",
                                            "是" if has_block() else "否"))
    t0 = time.time()
    mapping, failed = scan(p)
    p("选线用时 %.1f 秒，可用 %d/%d" % (time.time() - t0, len(mapping), len(DOMAINS)))

    if do_apply:
        ok, msg = apply_hosts(mapping, p)
        p("写入结果：%s (%s)" % (ok, msg))

    p("-- 域名访问验证 --")
    checked = verify_all()
    allok = True
    for d in DOMAINS:
        ok, code = checked.get(d, (False, ""))
        allok = allok and ok
        p("  %-36s %s %s" % (d, "OK  " if ok else "FAIL", code))
    if failed:
        p("-- 未能选线 --  " + ", ".join(failed))
    p("== 全部可访问：%s ==" % allok)
    return 0 if allok else 1


# ---------------------------------------------------------------- 界面

class App:
    BG = "#f6f8fa"
    CARD = "#ffffff"
    LINE = "#d0d7de"
    FG = "#1f2328"
    MUTED = "#59636e"
    ACCENT = "#1f6feb"

    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        self.busy = False
        self.rows = {}
        self._build()
        self.root.after(80, self._poll)
        self._sync_state()
        self.log("就绪。点击「一键加速」自动选线并写入 hosts。")

    # ---------- 布局
    def _build(self):
        ui = "Microsoft YaHei UI"
        self.f = (ui, 9)
        r = self.root
        r.title("%s v%s" % (APP_NAME, VERSION))
        r.geometry("920x760")
        r.minsize(840, 620)
        r.configure(bg=self.BG)
        try:
            r.iconbitmap(resource_path("app.ico"))
        except Exception:
            pass

        head = tk.Frame(r, bg=self.CARD, padx=20, pady=14)
        head.pack(fill="x")
        left = tk.Frame(head, bg=self.CARD)
        left.pack(side="left")
        tk.Label(left, text=APP_NAME, bg=self.CARD, fg=self.FG,
                 font=(ui, 15, "bold")).pack(anchor="w")
        tk.Label(left, text="实测握手选最优线路 · 写入 hosts · 随时还原",
                 bg=self.CARD, fg=self.MUTED, font=(ui, 9)).pack(anchor="w", pady=(3, 0))
        self.chip = tk.Label(head, text="检测中…", bg="#eaeef2", fg=self.MUTED,
                             font=(ui, 9, "bold"), padx=12, pady=4)
        self.chip.pack(side="right")

        tk.Frame(r, bg=self.LINE, height=1).pack(fill="x")

        bar = tk.Frame(r, bg=self.BG, padx=20, pady=12)
        bar.pack(fill="x")
        self.btn_apply = tk.Button(bar, text="一键加速", command=self.do_apply,
                                   bg=self.ACCENT, fg="white", activebackground="#1a5fd0",
                                   activeforeground="white", relief="flat", bd=0,
                                   font=(ui, 9, "bold"), padx=20, pady=7, cursor="hand2")
        self.btn_apply.pack(side="left")
        self.btn_check = self._ghost(bar, "连通性自检", self.do_verify, wide=True)
        self.btn_restore = self._ghost(bar, "还原 hosts", self.do_restore)
        self.btn_mirror = self._ghost(bar, "链接转换", self.open_mirror)

        wrap = tk.Frame(r, bg=self.BG, padx=20)
        card = tk.Frame(wrap, bg=self.CARD, highlightthickness=1, highlightbackground=self.LINE)
        card.pack(fill="both", expand=True)

        style = ttk.Style()
        try:
            style.theme_use("vista")
        except Exception:
            pass
        style.configure("Treeview", font=self.f, rowheight=26, background=self.CARD,
                        fieldbackground=self.CARD, borderwidth=0)
        style.configure("Treeview.Heading", font=(ui, 9, "bold"), relief="flat")
        style.map("Treeview", background=[("selected", "#ddf4ff")],
                  foreground=[("selected", self.FG)])

        self.tree = ttk.Treeview(card, columns=("domain", "ip", "ms", "state"),
                                 show="headings", height=10)
        for key, text, width, anchor in (("domain", "域名", 320, "w"),
                                         ("ip", "选定 IP", 190, "w"),
                                         ("ms", "握手耗时", 110, "e"),
                                         ("state", "状态", 120, "center")):
            self.tree.heading(key, text=text, anchor=anchor)
            self.tree.column(key, width=width, minwidth=90, anchor=anchor,
                             stretch=(key == "state"))
        self.tree.pack(fill="both", expand=True, padx=1, pady=1)
        for d in DOMAINS:
            self.rows[d] = self.tree.insert("", "end", values=(d, "—", "—", "待检测"))

        logwrap = tk.Frame(r, bg=self.BG, padx=20, pady=12)
        logcard = tk.Frame(logwrap, bg=self.CARD, highlightthickness=1,
                           highlightbackground=self.LINE)
        logcard.pack(fill="both", expand=True)
        self.logbox = tk.Text(logcard, height=7, bg=self.CARD, fg=self.MUTED, bd=0,
                              font=("Consolas", 9), wrap="word", padx=10, pady=8,
                              highlightthickness=0)
        self.logbox.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(logcard, command=self.logbox.yview)
        sb.pack(side="right", fill="y")
        self.logbox.configure(yscrollcommand=sb.set, state="disabled")

        foot = tk.Frame(r, bg=self.BG, padx=20)
        foot.pack(side="bottom", fill="x", pady=(0, 12))
        self.foot_left = tk.Label(foot, text="", bg=self.BG, fg=self.MUTED, font=(ui, 8))
        self.foot_left.pack(side="left")
        self.btn_folder = tk.Button(foot, text="打开备份目录", command=self.open_folder,
                                    bg=self.BG, fg=self.MUTED, relief="flat", bd=0,
                                    activebackground=self.BG, font=(ui, 8), cursor="hand2")
        self.btn_folder.pack(side="right")

        logwrap.pack(side="bottom", fill="x")
        wrap.pack(fill="both", expand=True)

    def _ghost(self, parent, text, cmd, wide=False):
        b = tk.Button(parent, text=text, command=cmd, bg=self.CARD, fg=self.FG,
                      activebackground="#f3f4f6", relief="flat", bd=0,
                      highlightthickness=1, highlightbackground=self.LINE,
                      font=self.f, padx=18 if wide else 14, pady=7, cursor="hand2")
        b.pack(side="left", padx=(8, 0))
        return b

    # ---------- 消息泵
    def log(self, msg):
        self.q.put(("log", msg))

    def ui(self, fn):
        self.q.put(("ui", fn))

    def _poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "log":
                    self._append_log(payload)
                else:
                    try:
                        payload()
                    except Exception:
                        pass
        except queue.Empty:
            pass
        self.root.after(80, self._poll)

    def _append_log(self, msg):
        self.logbox.configure(state="normal")
        self.logbox.insert("end", msg + "\n")
        self.logbox.see("end")
        self.logbox.configure(state="disabled")

    def _set_row(self, domain, ip=None, ms=None, state=None):
        iid = self.rows.get(domain)
        if not iid:
            return
        vals = list(self.tree.item(iid, "values"))
        if ip is not None:
            vals[1] = ip
        if ms is not None:
            vals[2] = "%.0f ms" % ms if ms else "—"
        if state is not None:
            vals[3] = state
        self.tree.item(iid, values=vals)

    def _clear_rows(self):
        for d in DOMAINS:
            self.tree.item(self.rows[d], values=(d, "—", "—", "待检测"))

    def _sync_state(self):
        active = has_block()
        if active:
            self.set_chip("已加速", "ok")
        else:
            self.set_chip("未加速", "idle")
        self.foot_left.configure(
            text=("管理员权限 · hosts：%s" % HOSTS_PATH) if is_admin()
            else "普通权限 · 写入 hosts 需要管理员授权")

    def set_chip(self, text, kind="busy"):
        colors = {"idle": ("#eaeef2", self.MUTED), "busy": ("#ddf4ff", self.ACCENT),
                  "ok": ("#dafbe1", "#1a7f37"), "warn": ("#fff8c5", "#9a6700"),
                  "err": ("#ffebe9", "#cf222e")}
        bg, fg = colors.get(kind, colors["busy"])
        self.chip.configure(text=text, bg=bg, fg=fg)

    def _set_busy(self, busy, chip_text=None, kind="busy"):
        self.busy = busy
        state = "disabled" if busy else "normal"
        for b in (self.btn_apply, self.btn_check, self.btn_restore, self.btn_mirror):
            b.configure(state=state)
        if chip_text:
            self.set_chip(chip_text, kind)

    # ---------- 动作
    def _need_admin(self, extra):
        if messagebox.askyesno(APP_NAME, "此操作需要管理员权限，现在以管理员身份重启？"):
            if try_elevate([extra]):
                self.root.destroy()
                return True
        return False

    def do_apply(self):
        if self.busy:
            return
        if not is_admin():
            self._need_admin("--apply")
            return
        self._set_busy(True, "正在选线…")
        self._clear_rows()
        self.log("—— 开始选线 ——")
        threading.Thread(target=self._work_apply, daemon=True).start()

    def _work_apply(self):
        try:
            mapping, failed = scan(self.log)
            for d in DOMAINS:
                if d in mapping:
                    ms, ip = mapping[d]
                    self.ui(lambda d=d, ms=ms, ip=ip: self._set_row(d, ip, ms, "已选线"))
                else:
                    self.ui(lambda d=d: self._set_row(d, None, None, "无可用"))
            if not mapping:
                self.log("没有任何域名选到可用线路，请检查网络后重试。")
                self.ui(lambda: self._set_busy(False, "选线失败", "err"))
                return

            ok, msg = apply_hosts(mapping, self.log)
            if not ok:
                self.ui(lambda: self._set_busy(False, "写入失败", "err"))
                return

            self.log("—— 验证访问 ——")
            targets = list(mapping.keys())
            checked = verify_all(5.0, targets)
            good = 0
            for d in targets:
                ok2 = checked.get(d, (False, ""))[0]
                good += 1 if ok2 else 0
                self.ui(lambda d=d, ok2=ok2: self._set_row(
                    d, None, None, "可访问" if ok2 else "不可达"))
            self.log("结果：%d/%d 个已选线域名可访问" % (good, len(targets)))
            if failed:
                self.log("提示：%s 未能选线（多为按域名阻断，换 IP 无效），"
                         "需要时可用「链接转换」走镜像。" % "、".join(failed))
            kind = "ok" if good == len(targets) else "warn"
            self.ui(lambda: self._set_busy(False, "已加速" if good == len(targets)
                                           else "部分可用", kind))
            self.ui(self._sync_state)
        except Exception as e:
            self.log("异常：%s" % e)
            self.ui(lambda: self._set_busy(False, "出错", "err"))

    def do_verify(self):
        if self.busy:
            return
        self._set_busy(True, "检测中…")
        self.log("—— 连通性自检 ——")
        threading.Thread(target=self._work_verify, daemon=True).start()

    def _work_verify(self):
        try:
            checked = verify_all()
            good = 0
            for d in DOMAINS:
                ok = checked.get(d, (False, ""))[0]
                good += 1 if ok else 0
                self.ui(lambda d=d, ok=ok: self._set_row(d, None, None,
                                                         "可访问" if ok else "不可达"))
            self.log("自检：%d/%d 个域名可访问" % (good, len(DOMAINS)))
            kind = "ok" if good >= len(DOMAINS) - 1 else ("warn" if good else "err")
            self.ui(lambda: self._set_busy(False, "已加速" if has_block() else "未加速", kind))
            self.ui(self._sync_state)
        except Exception as e:
            self.log("异常：%s" % e)
            self.ui(lambda: self._set_busy(False, "出错", "err"))

    def do_restore(self):
        if self.busy:
            return
        if not is_admin():
            self._need_admin("--restore")
            return
        ok, msg = restore_hosts(self.log)
        self._clear_rows()
        self.log("还原：%s" % msg)
        self._sync_state()
        if ok:
            self.set_chip("未加速", "idle")

    def open_folder(self):
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            os.startfile(DATA_DIR)
        except Exception as e:
            messagebox.showerror(APP_NAME, "无法打开目录：%s" % e)

    def open_mirror(self):
        MirrorDialog(self.root)


class MirrorDialog:
    """把 GitHub 原始链接转成国内可直连的镜像链接（raw 类域名被按域名阻断时用）。"""

    def __init__(self, parent):
        ui = "Microsoft YaHei UI"
        self.win = tk.Toplevel(parent)
        self.win.title("链接转换")
        self.win.configure(bg="white")
        self.win.geometry("720x300")
        self.win.resizable(False, False)
        self.win.transient(parent)
        self.win.grab_set()
        try:
            self.win.iconbitmap(resource_path("app.ico"))
        except Exception:
            pass

        pad = 20
        tk.Label(self.win, text="把 GitHub 链接换成可直连的地址", bg="white", fg="#1f2328",
                 font=(ui, 12, "bold")).pack(anchor="w", padx=pad, pady=(pad, 4))
        tk.Label(self.win, text="支持 /blob/ /raw/ raw.githubusercontent.com 链接，"
                                "自动转为 jsDelivr 加速地址",
                 bg="white", fg="#59636e", font=(ui, 9)).pack(anchor="w", padx=pad)

        self.entry = tk.Entry(self.win, font=(ui, 9), relief="flat",
                              highlightthickness=1, highlightbackground="#d0d7de")
        self.entry.pack(fill="x", padx=pad, pady=(12, 8), ipady=6)
        self.entry.bind("<Return>", lambda e: self.convert())

        row = tk.Frame(self.win, bg="white")
        row.pack(fill="x", padx=pad)
        tk.Button(row, text="转换", command=self.convert, bg="#1f6feb", fg="white",
                  relief="flat", bd=0, font=(ui, 9, "bold"), padx=18, pady=6,
                  cursor="hand2").pack(side="left")
        tk.Button(row, text="复制结果", command=self.copy, bg="#f6f8fa", fg="#1f2328",
                  relief="flat", bd=0, highlightthickness=1, highlightbackground="#d0d7de",
                  font=(ui, 9), padx=14, pady=6, cursor="hand2").pack(side="left", padx=(8, 0))

        self.out = tk.Text(self.win, height=5, font=("Consolas", 9), bg="#f6f8fa",
                           fg="#1f2328", relief="flat", wrap="word", padx=10, pady=8)
        self.out.pack(fill="both", expand=True, padx=pad, pady=(10, pad))
        self.out.insert("1.0", "转换结果会显示在这里。")
        self.out.configure(state="disabled")

    @staticmethod
    def to_mirror(url):
        url = url.strip()
        m = re.match(r"https?://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.+)$", url)
        if m:
            return "https://fastly.jsdelivr.net/gh/%s/%s@%s/%s" % m.groups()
        m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/(?:blob|raw)/([^/]+)/(.+)$", url)
        if m:
            return "https://fastly.jsdelivr.net/gh/%s/%s@%s/%s" % m.groups()
        m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/archive/(?:refs/heads/)?(.+)\.zip$", url)
        if m:
            return "https://codeload.github.com/%s/%s/zip/refs/heads/%s" % m.groups()
        return None

    def convert(self):
        src = self.entry.get().strip()
        dst = self.to_mirror(src) if src else None
        self.out.configure(state="normal")
        self.out.delete("1.0", "end")
        if dst:
            self.out.insert("end", dst)
            self._last = dst
        else:
            self.out.insert("end", "无法识别该链接。\n请贴 /blob/、/raw/ 或 "
                                   "raw.githubusercontent.com 开头的文件链接；\n"
                                   "仓库首页、Issue 等直接走已加速的 github.com 即可。")
            self._last = ""
        self.out.configure(state="disabled")

    def copy(self):
        text = getattr(self, "_last", "")
        if not text:
            return
        self.win.clipboard_clear()
        self.win.clipboard_append(text)
        messagebox.showinfo(APP_NAME, "已复制到剪贴板", parent=self.win)


# ---------------------------------------------------------------- 入口

def try_elevate(extra_args):
    if getattr(sys, "frozen", False):
        exe, base = sys.executable, []
    else:
        exe, base = sys.executable, [os.path.abspath(__file__)]
    params = " ".join('"%s"' % a for a in base + list(extra_args))
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    except Exception:
        return False
    return rc > 32


def install_crash_guard():
    """把未捕获异常写进日志并弹窗提示，避免静默退出。"""
    import traceback

    def hook(exc_type, exc, tb):
        text = "".join(traceback.format_exception(exc_type, exc, tb))
        log_raw("CRASH\n" + text)
        try:
            ctypes.windll.user32.MessageBoxW(None, text[-1200:],
                                             APP_NAME + " 运行出错", 0x10)
        except Exception:
            pass

    sys.excepthook = hook
    try:
        threading.excepthook = lambda a: hook(a.exc_type, a.exc_value, a.exc_traceback)
    except Exception:
        pass


def main():
    argv = sys.argv[1:]
    install_crash_guard()
    if "--selftest" in argv:
        return selftest("--apply" in argv)
    if not is_admin() and "--no-elevate" not in argv:
        if try_elevate(argv):
            return 0

    root = tk.Tk()
    app = App(root)
    if "--apply" in argv:
        root.after(400, app.do_apply)
    elif "--restore" in argv:
        root.after(400, app.do_restore)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())

