#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# ban-check.py · Claude 封号总体检 · 终端深查（权威版）
#
# 读浏览器读不到的真实环境，汇成一份统一风险报告：
#   ① 接入路径 · 撇号隐写标记（从实际在跑的二进制现解名单）
#   ② 出口 IP  · 与 Claude 同链路的真实出口 + IP×时区×语言 三角矛盾
#   ③ 时区 / 语言
#   ④ DNS 解析器（判是否中国运营商 DNS）
#
# 安全：全程只读。查出口 IP 走 Claude 既定代理做只读探测；
#       绝不修改代理 / DNS / hosts / 环境变量；探测失败即如实报错，不回退直连。
#
# 用法：  python3 ban-check.py
# 或：    curl -fsSL https://raw.githubusercontent.com/Hype-yolo/claude-ban-check/main/ban-check.py | python3

import os, re, sys, json, base64, subprocess, urllib.parse, urllib.request

B="\033[1m"; R="\033[0m"; DIM="\033[2m"
GRN="\033[32m"; RED="\033[31m"; YEL="\033[33m"; CYN="\033[36m"

def c(txt, col): return col+txt+R
def dot(cls):  # cls: g/y/r/n
    return {"g":GRN+"●"+R, "y":YEL+"●"+R, "r":RED+"●"+R, "n":DIM+"○"+R}[cls]

# ───────────────────────── 环境读取 ─────────────────────────

def load_claude_env():
    """读 ~/.claude/settings.json 的 env 块（Claude Code 实际用的那套）。"""
    p = os.path.expanduser("~/.claude/settings.json")
    try:
        return (json.load(open(p, encoding="utf-8")).get("env") or {})
    except Exception:
        return {}

def get_tz():
    try:
        link = os.readlink("/etc/localtime")
        if "zoneinfo/" in link:
            return link.split("zoneinfo/")[-1]
    except Exception:
        pass
    return os.environ.get("TZ", "") or "(unknown)"

def get_lang_cn():
    for k in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        v = os.environ.get(k, "")
        if v and re.match(r"zh", v, re.I):
            return True, v
    return False, os.environ.get("LANG", "") or "(未设置)"

def find_binaries():
    """尽量全地找 Claude 二进制/入口文件（修旧脚本只认 homebrew、漏其他安装位置的 bug）。"""
    cands = []
    def add(p):
        if p and p not in cands:
            cands.append(p)
    # 1) which -a claude → realpath
    try:
        out = subprocess.run(["which", "-a", "claude"], capture_output=True, text=True).stdout
        for line in out.splitlines():
            line = line.strip()
            if line:
                add(os.path.realpath(line))
    except Exception:
        pass
    # 2) npm 全局 root
    try:
        root = subprocess.run(["npm", "root", "-g"], capture_output=True, text=True, timeout=6).stdout.strip()
        if root:
            add(os.path.join(root, "@anthropic-ai/claude-code/cli.js"))
            add(os.path.join(root, "@anthropic-ai/claude-code/bin/claude.exe"))
    except Exception:
        pass
    # 3) 常见固定路径（homebrew / 官方 native installer / 其他 npm 前缀 / 本地 App）
    home = os.path.expanduser("~")
    for p in [
        "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js",
        "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
        "/usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js",
        "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe",
        home + "/.claude/local/node_modules/@anthropic-ai/claude-code/cli.js",
        home + "/.claude/local/claude",
        home + "/.local/bin/claude",
        home + "/.local/share/claude/cli.js",
        home + "/.npm-global/lib/node_modules/@anthropic-ai/claude-code/cli.js",
        "/Applications/Claude.app/Contents/Resources/app/cli.js",
    ]:
        if os.path.exists(p):
            add(os.path.realpath(p))
    return [p for p in cands if os.path.isfile(p)]

def extract_lists(paths):
    """从任一二进制/bundle 里解出被 base64+XOR-91 混淆的域名 & 实验室名单。返回 (domains, labs, matched_path)。"""
    for binpath in paths:
        try:
            data = open(binpath, "rb").read()
        except Exception:
            continue
        domains = labs = None
        for m in re.finditer(rb"Asia/Shanghai", data):
            o = m.start()
            seg = data[max(0, o - 500):o + 4000]
            for b in re.findall(rb"[A-Za-z0-9+/]{80,}={0,2}", seg):
                try:
                    raw = base64.b64decode(b + b"=" * ((4 - len(b) % 4) % 4))
                    dec = "".join(chr(x ^ 91) for x in raw)
                except Exception:
                    continue
                if "deepseek" in dec and labs is None:
                    labs = [x for x in dec.split(",") if x]
                elif "bytedance" in dec and domains is None:
                    domains = [x for x in dec.split(",") if x]
            if domains and labs:
                return domains, labs, binpath
    return None, None, (paths[0] if paths else None)

# ───────────────────────── 出口 IP（只读探测） ─────────────────────────

def get_proxy(cenv):
    """Claude 实际出站用的代理：优先 settings.json，其次 shell 环境。"""
    for src in (cenv, os.environ):
        for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            v = src.get(k)
            if v:
                return v
    return None

def http_json(url, proxy=None, timeout=9):
    if proxy:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    else:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # 显式禁用环境代理
    req = urllib.request.Request(url, headers={"User-Agent": "claude-ban-check", "Accept": "application/json"})
    with opener.open(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))

def geo_ipwho(proxy):
    """走指定代理查出口 IP（只读）。失败返回 None，不回退直连。"""
    try:
        j = http_json("https://ipwho.is/", proxy=proxy)
        if not j or j.get("success") is False:
            return None
        conn = j.get("connection") or {}
        return {
            "ip": j.get("ip", "?"),
            "cc": (j.get("country_code") or "").upper(),
            "country": j.get("country", ""),
            "city": j.get("city", ""),
            "asn": ("AS" + str(conn.get("asn"))) if conn.get("asn") else "",
            "isp": conn.get("isp") or conn.get("org") or "",
            "tzid": (j.get("timezone") or {}).get("id", ""),
        }
    except Exception as e:
        return {"error": str(e)}

DC_KW = ["alibaba","aliyun","tencent","huawei","ucloud","volc","bytedance","amazon","aws","google","gcp",
         "microsoft","azure","oracle","ovh","m247","datacamp","psychz","quadranet","zenlayer","digitalocean",
         "linode","akamai","vultr","choopa","hetzner","leaseweb","contabo","gcore","cogent","hosting",
         "datacenter","data center","cloud","server","dedicated","vps","cloudflare","xtom","reliablesite"]
RES_KW = ["telecom","chinanet","unicom","china mobile","cmcc","comcast","verizon","at&t","spectrum","charter",
          "centurylink","ntt","kddi","softbank","docomo","deutsche telekom","vodafone","orange","telefonica",
          "virgin media","telstra","optus","rogers","chunghwa","hinet","broadband","fiber","cable","residential","communications"]

def classify_asn(text):
    s = (text or "").lower()
    if not s:
        return "unknown"
    for k in DC_KW:
        if k in s:
            return "dc"
    for k in RES_KW:
        if k in s:
            return "res"
    return "unknown"

def ip_reputation(ip, proxy):
    """查第三方风控库对出口 IP 的实际判定（只读）。比 ASN 关键词推断权威。
    风控厂商按段枚举代理/机房，租来的『住宅』段被指纹化后这里会先翻转。"""
    try:
        # 经代理链路首次 TLS 握手可能十几秒，超时给足，否则会误报查询失败
        j = http_json(f"https://api.ipapi.is/?q={ip}", proxy=proxy, timeout=25)
        if not j:
            return {"error": "无响应"}
        comp = j.get("company") or {}
        asn = j.get("asn") or {}
        return {
            "is_datacenter": bool(j.get("is_datacenter")),
            "is_proxy": bool(j.get("is_proxy")),
            "is_vpn": bool(j.get("is_vpn")),
            "is_abuser": bool(j.get("is_abuser")),
            "company_type": (comp.get("type") or "").lower(),
            "asn_type": (asn.get("type") or "").lower(),
            "asn_org": asn.get("org") or comp.get("name") or "",
        }
    except Exception as e:
        return {"error": str(e)}

# ───────────────────────── DNS 解析器 ─────────────────────────

CN_DNS = {"114.114.114.114","114.114.115.115","223.5.5.5","223.6.6.6","119.29.29.29",
          "182.254.116.116","180.76.76.76","1.2.4.8","210.2.4.8","101.226.4.6","117.50.11.11"}

def get_dns():
    servers = []
    try:
        out = subprocess.run(["scutil", "--dns"], capture_output=True, text=True, timeout=5).stdout
        for m in re.finditer(r"nameserver\[\d+\]\s*:\s*([0-9a-fA-F.:]+)", out):
            if m.group(1) not in servers:
                servers.append(m.group(1))
    except Exception:
        pass
    if not servers:
        try:
            for line in open("/etc/resolv.conf"):
                if line.startswith("nameserver"):
                    servers.append(line.split()[1])
        except Exception:
            pass
    return servers

def is_private(ip):
    return bool(re.match(r"^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|fe80:|fd)", ip))

# ───────────────────────── 主流程 ─────────────────────────

def main():
    cenv = load_claude_env()
    tz = get_tz()
    cnTZ = tz in ("Asia/Shanghai", "Asia/Urumqi")
    langCN, langVal = get_lang_cn()
    base = cenv.get("ANTHROPIC_BASE_URL") or os.environ.get("ANTHROPIC_BASE_URL")
    host = (urllib.parse.urlparse(base).hostname or "").lower() if base else None
    proxy = get_proxy(cenv)
    paths = find_binaries()

    print(f"{B}══════ Claude 封号总体检 · 终端深查 ══════{R}")
    print(f"{DIM}只读探测，不改任何网络配置{R}\n")
    print(f"  claude 二进制      : {c(paths[0], CYN) if paths else RED+'未找到'+R}")
    print(f"  ANTHROPIC_BASE_URL : {base or DIM+'(未设置 = 官方默认)'+R}")
    print(f"  系统时区           : {tz}   {'('+RED+'中国时区'+R+')' if cnTZ else '(非中国)'}")
    print(f"  语言(LANG)         : {langVal}   {'('+YEL+'含中文'+R+')' if langCN else ''}")
    print(f"  出站代理           : {proxy or DIM+'(未在 settings/env 检出)'+R}")
    print()

    verdicts = []  # 收集各层颜色，最后取最坏

    # ── ① 接入路径 · 撇号隐写 ──
    print(f"{B}① 接入路径 · 撇号隐写标记{R}")
    gate_clean = (not base) or (host == "api.anthropic.com")
    if gate_clean:
        print(f"   {dot('g')} {GRN}CLEAN{R} — H3() 第一行短路，打标逻辑不运行。撇号 = 普通 \"'\" (U+0027)。")
        verdicts.append("g")
    else:
        domains, labs, matched = extract_lists(paths)
        if not domains or not labs:
            print(f"   {dot('y')} {YEL}检测会运行，但未能从二进制解出名单{R}（结构可能随版本变了）。host={host}")
            verdicts.append("y")
        else:
            known = any(host == d or host.endswith("." + d) for d in domains)
            labKw = any(k in host for k in labs)
            glyph, name = "'", "U+0027 普通撇号"
            if known and not labKw: glyph, name = "’", "U+2019 右单引号"
            elif not known and labKw: glyph, name = "ʼ", "U+02BC 修饰字母撇号"
            elif known and labKw: glyph, name = "ʹ", "U+02B9 修饰字母 prime"
            sep = "/" if cnTZ else "-"
            if known or labKw:
                print(f"   {dot('r')} {RED}ACTIVE{R} — 命中名单(known={known}, labKw={labKw})，会被打标。")
                print(f"      → 撇号变 {c(glyph, YEL)}  {name}；日期分隔符 '{sep}'")
                print(f"      → 回传行: Today{glyph}s date is 2026{sep}07{sep}21.")
                verdicts.append("r")
            else:
                print(f"   {dot('y')} {YEL}已暴露非官方入口{R}（未命中名单，撇号仍普通，但走中转本身已暴露）。")
                verdicts.append("y")
            print(f"      {DIM}名单来源: {matched}{R}")

    # ── ② 出口 IP · 与 Claude 同链路 ──
    print(f"\n{B}② 出口 IP · 与 Claude 同链路{R}")
    if not proxy:
        print(f"   {dot('n')} 未检出 Claude 出站代理——将查{B}本机直连{R}出口做参考。")
    g = geo_ipwho(proxy)
    if g is None or (isinstance(g, dict) and g.get("error")):
        err = g.get("error") if isinstance(g, dict) else "无响应"
        print(f"   {dot('n')} {YEL}出口探测失败{R}：{err}")
        print(f"      {DIM}按安全约束，失败即报错、不回退直连。可检查代理是否在跑，或稍后重试。{R}")
    else:
        asn_cls = classify_asn(g["isp"] + " " + g["asn"])
        asn_label = {"dc": YEL+"疑似机房/VPN"+R, "res": GRN+"疑似住宅"+R, "unknown": DIM+"运营商不确定"+R}[asn_cls]
        print(f"   出口 IP : {c(g['ip'], CYN)}   {('中国' if g['cc']=='CN' else g['cc'] or '?')}"
              + (f" · {g['city']}" if g['city'] else ""))
        print(f"   ASN/运营商: {g['isp'] or g['asn'] or '未知'}  [{asn_label}] {DIM}(ASN 关键词推断，供参考){R}")
        print(f"   IP 反推时区: {g['tzid'] or '未知'}")

        # 风控库实际判定：比关键词推断权威，能覆盖它
        rep = ip_reputation(g["ip"], proxy)
        dc_hit = (asn_cls == "dc")
        if rep.get("error"):
            print(f"   风控库判定: {DIM}查询失败（{rep['error']}）—— 本项跳过，仍以上面的关键词推断为准{R}")
        else:
            def yn(v, bad_col=YEL):
                return (bad_col + "是" + R) if v else (GRN + "否" + R)
            print(f"   风控库判定: 机房={yn(rep['is_datacenter'])} 代理={yn(rep['is_proxy'])} "
                  f"VPN={yn(rep['is_vpn'])} 滥用={yn(rep['is_abuser'], RED)}"
                  f"  {DIM}(ipapi.is: company={rep['company_type'] or '?'}, asn={rep['asn_type'] or '?'}){R}")
            if rep["is_datacenter"] or rep["is_proxy"] or rep["is_vpn"]:
                dc_hit = True
            elif rep["company_type"] in ("isp", "business") or rep["asn_type"] in ("isp", "business"):
                dc_hit = False  # 风控库判成运营商，覆盖关键词误报
            if rep["is_abuser"]:
                print(f"   {dot('r')} {RED}该出口 IP 在滥用名单上{R} —— 说明这段被别人用坏过，换 IP")
                verdicts.append("r")

        # 三角矛盾
        if g["cc"] == "CN":
            print(f"   {dot('r')} {RED}出口落在中国 —— 直接暴露在封锁地区{R}")
            verdicts.append("r")
        else:
            bad = []
            if cnTZ: bad.append(f"系统时区={tz}")
            if langCN: bad.append("语言含中文")
            if bad:
                print(f"   {dot('r')} {RED}三角矛盾{R}：海外 IP({g['cc']}) 配 " + " + ".join(bad) + " —— 风控最爱抓这条")
                verdicts.append("r")
            elif dc_hit:
                print(f"   {dot('y')} {YEL}出口被判成机房/代理{R}，时区语言已对齐；原生住宅线路更稳")
                verdicts.append("y")
            else:
                print(f"   {dot('g')} {GRN}IP / 时区 / 语言 三者一致，干净的海外身份{R}")
                verdicts.append("g")

    # ── ③ 时区 / 语言（单列强调）──
    print(f"\n{B}③ 时区 / 语言{R}")
    tl = "r" if (cnTZ or langCN) else "g"
    msg = []
    if cnTZ: msg.append("系统时区是中国时区")
    if langCN: msg.append("语言偏好含中文")
    print(f"   {dot(tl)} " + ("；".join(msg) + "（海外出口下这就是矛盾点，建议对齐 en-US + 当地时区）" if msg
          else f"{GRN}时区、语言均非中国，未暴露{R}"))
    # 仅当出口海外时才把它算成风险；出口中国已在②计红，这里不重复加权
    if tl == "r" and (isinstance(g, dict) and not g.get("error") and g and g.get("cc") not in (None, "CN")):
        verdicts.append("y")

    # ── ④ DNS 解析器 ──
    print(f"\n{B}④ DNS 解析器{R}")
    dns = get_dns()
    if not dns:
        print(f"   {dot('n')} 未读到 DNS 解析器")
    else:
        cn_hit = [s for s in dns if s in CN_DNS]
        priv = [s for s in dns if is_private(s)]
        shown = ", ".join(dns[:6])
        if cn_hit:
            print(f"   {dot('r')} {RED}用了中国公共 DNS{R}: {', '.join(cn_hit)} —— 可能泄漏你在中国 / DNS 分流暴露")
            verdicts.append("r")
        elif priv and len(priv) == len(dns):
            print(f"   {dot('n')} 解析器是本地/路由器地址（{shown}）——上游未知；开 TUN + DoH 通常安全，"
                  f"用下方判断为准")
        else:
            print(f"   {dot('g')} {GRN}未命中已知中国公共 DNS{R}: {shown}")

    # ── 总结 ──
    order = {"g": 0, "y": 1, "r": 2, "n": -1}
    worst = "g"
    for v in verdicts:
        if order.get(v, -1) > order[worst]:
            worst = v
    print(f"\n{B}══════ 总判定 ══════{R}")
    if worst == "r":
        print(f"  {dot('r')} {RED}{B}高危{R} —— 存在会被判封锁地区/打标的信号，按上面各红项对齐（见网页版「五命脉」）。")
    elif worst == "y":
        print(f"  {dot('y')} {YEL}{B}留意{R} —— 有可疑信号，建议收紧（住宅 IP / 对齐时区语言 / 官方端点）。")
    else:
        print(f"  {dot('g')} {GRN}{B}干净{R} —— 未检出明显封控信号。")
    print(f"  {DIM}结论仅供参考；跨版本逻辑可能变化。网页总体检: https://hype-yolo.github.io/claude-ban-check/{R}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
