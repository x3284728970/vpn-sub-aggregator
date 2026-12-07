#!/usr/bin/env python3
import os
import sys
import base64
import subprocess
import json
import re
import time
from pathlib import Path
from datetime import datetime
import urllib.parse

try:
    import requests
except ImportError:
    requests = None

import naming

BASE_DIR = Path(__file__).resolve().parent
SCRIPTS_DIR = BASE_DIR / "scripts"
OUTPUT_DIR = BASE_DIR / "output"
OUTPUT_DIR.mkdir(exist_ok=True)

# 必须排除的敏感/中间文件
EXCLUDE_FILES = {
    "last_account.json",
    "all_nodes_full_configs.json",
    "all_outbounds_merged.json",
    "subscription_base64.txt",
    "all_nodes_sharable_links.txt",
    "all_nodes_full_configs (1).json",
    # 含凭据的中间文件，绝不能进订阅
    "token.json",
    ".fengniao_token_cache.json",
    "fengniao_data.json",
    "lanmao_sub_base64.txt",
    # iPoW 的中间文件（钱包记录与原始配置，属于运行痕迹，不是订阅）
    "iPoW_wallets.json",
    "iPoW_unusable.json",
    "iPoW_nodes.json",
    "extract_accounts.jsonl",
    # ipow_get 的中间产物；订阅只取 iPoW.txt（=可达清单），避免把不可达节点混进来
    "all_nodes.json",
    "all_uris.txt",
    "reachable_uris.txt",
    "reachable_nodes.json",
    "singbox_config.json",
    "clash_proxies.yaml",
    "singbox_proxies.json",
}

# 各脚本期望的节点输出文件（用于日志报告）
EXPECTED_NODE_FILES = {
    "__.py": ["cainiao.txt"],
    "xunhu.py": ["xunhu.txt", "yinhu.txt", "TF__.txt", "foxlink.txt"],
    "Surfer.py": ["surfer.txt", "SF.txt"],
    "de.py": ["nodes.txt", "devpn.txt"],
    "sulian.py": ["sulian.txt", "sulianb.txt", "sulianc.txt"],
    "lanmao.py": ["lanmao.txt", "lanmao_sub_base64.txt"],
    # fengniao.py 不加（用户自己单独用）
}

# ================================================================
# 安全阀 / 链接规范化
# ================================================================

# 本地试跑必须能绕开线上订阅：默认上传，--no-upload / AGG_NO_UPLOAD=1 关闭
DRY_RUN = False


def parse_flags(argv):
    global DRY_RUN
    for arg in argv[1:]:
        if arg in ("--no-upload", "--dry-run", "-n"):
            DRY_RUN = True
        elif arg in ("-h", "--help"):
            print("用法: python aggregate.py [--no-upload|--dry-run]")
            print("  --no-upload   只生成本地 output/，不写 Gist（试跑用）")
            raise SystemExit(0)
    if os.environ.get("AGG_NO_UPLOAD", "").strip().lower() in ("1", "true", "yes"):
        DRY_RUN = True


UUID_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
UUID_HEX36 = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def canon_uuid(value):
    """把 32 位裸 hex 补成带连字符的标准 UUID。

    Devpn（de.py）服务端下发的 uuid 就是 32 位无连字符，sing-box / mihomo 的
    严格 uuid.Parse 会直接拒绝，表现为「订阅里有 70 个节点，客户端只认 0 个」。
    这里统一成标准形式，无损，客户端全兼容。
    """
    v = (value or "").strip()
    if UUID_HEX32.match(v):
        v = "{}-{}-{}-{}-{}".format(v[0:8], v[8:12], v[12:16], v[16:20], v[20:32])
    return v.lower() if UUID_HEX36.match(v) else value


def vmess_cfg(link):
    try:
        body = link[8:].strip()
        raw = base64.b64decode(body + "=" * (-len(body) % 4))
        cfg = json.loads(raw.decode("utf-8", "replace"))
        return cfg if isinstance(cfg, dict) else None
    except Exception:
        return None


def normalize_link(link):
    """返回规范化后的链接；判定为死节点时返回 None。"""
    try:
        if link.startswith("vmess://"):
            cfg = vmess_cfg(link)
            if cfg is None:
                return link
            uid = canon_uuid(str(cfg.get("id") or ""))
            if uid.replace("-", "") == "0" * 32:
                return None  # 全零 uuid：base64 里藏着，filter_dead_pairs 看不到
            cfg["id"] = uid
            cfg.setdefault("v", "2")
            if str(cfg.get("aid") or "") in ("", "None", "null"):
                cfg["aid"] = "0"
            out = json.dumps(cfg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return "vmess://" + base64.b64encode(out).decode("ascii")

        if link.startswith(("vless://", "tuic://")):
            scheme, rest = link.split("://", 1)
            if "@" not in rest:
                return link
            userinfo, tail = rest.split("@", 1)
            if scheme == "tuic":
                uid, sep, password = userinfo.partition(":")
                fixed = canon_uuid(uid) + (sep + password if sep else "")
            else:
                fixed = canon_uuid(userinfo)
            return link if fixed == userinfo else f"{scheme}://{fixed}@{tail}"
    except Exception:
        return link
    return link


def link_key(link):
    """去重键：vmess 走字段级比较（base64 里 ps 不同、padding/键序不同都算同一个节点）。"""
    if link.startswith("vmess://"):
        cfg = vmess_cfg(link)
        if cfg:
            return "vmess|" + "|".join(
                str(cfg.get(k, "")).lower()
                for k in ("add", "port", "id", "net", "path", "host", "tls", "sni")
            )
    base = link.split("#", 1)[0] if "#" in link else link
    if "?" in base:
        proto_and_rest, query = base.split("?", 1)
        params = urllib.parse.parse_qsl(query, keep_blank_values=True)
        params.sort(key=lambda x: x[0])
        return f"{proto_and_rest}?{urllib.parse.urlencode(params)}"
    return base.strip()


# ================================================================
# GitHub Gist 上传（私有 Gist，无需仓库/Pages 设置）
# ================================================================

GIST_DESC = "daily data"
GIST_FILENAME = "jvhe.txt"


def _github_token() -> str | None:
    token = os.environ.get("MY_GITHUB_TOKEN", "").strip()
    if not token:
        token = os.environ.get("GITHUB_TOKEN", "").strip()
    return token or None


def _find_gist_id(token: str) -> str | None:
    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github.v3+json",
    }
    page = 1
    while True:
        try:
            r = requests.get(
                "https://api.github.com/gists",
                headers=headers,
                params={"per_page": 100, "page": page},
                timeout=30,
            )
        except Exception as e:
            print(f"[GIST] 列出 Gist 失败: {e}")
            return None
        if r.status_code != 200:
            return None
        gists = r.json()
        if not gists:
            return None
        for g in gists:
            if g.get("description") == GIST_DESC:
                files = g.get("files", {})
                if GIST_FILENAME in files:
                    return g["id"]
        if len(gists) < 100:
            return None
        page += 1


def upload_to_gist(content: str) -> str | None:
    if DRY_RUN:
        print("[GIST] --no-upload 已启用，跳过上传（本次只写本地 output/）")
        return None
    if requests is None:
        print("[GIST] requests 未安装，跳过 Gist 上传")
        return None
    token = _github_token()
    if not token:
        print("[GIST] 未设置 MY_GITHUB_TOKEN / GITHUB_TOKEN，跳过 Gist 上传")
        return None

    headers = {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github.v3+json",
    }
    gist_id = _find_gist_id(token)
    payload = {
        "description": GIST_DESC,
        "public": False,
        "files": {GIST_FILENAME: {"content": content}},
    }

    try:
        if gist_id:
            r = requests.patch(
                f"https://api.github.com/gists/{gist_id}",
                headers=headers,
                json=payload,
                timeout=30,
            )
            action = "更新"
        else:
            r = requests.post(
                "https://api.github.com/gists",
                headers=headers,
                json=payload,
                timeout=30,
            )
            action = "创建"

        if r.status_code in (200, 201):
            gist_id = r.json()["id"]
            raw_url = f"https://gist.githubusercontent.com/raw/{gist_id}/{GIST_FILENAME}"
            print(f"[GIST] {action}成功，raw 链接: {raw_url}")
            return raw_url
        else:
            print(f"[GIST] {action}失败: {r.status_code} {r.text[:200]}")
            return None
    except Exception as e:
        print(f"[GIST] 上传异常: {e}")
        return None


# ================================================================
# 脚本运行
# ================================================================


def run_script(name, extra_env=None, args=None):
    script_path = SCRIPTS_DIR / name
    if not script_path.exists():
        print(f"[SKIP] {name} 不存在")
        return None

    print(f"\n{'='*60}")
    print(f"[*] 运行 {name}")
    print(f"{'='*60}")

    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    env.setdefault("PYTHONUNBUFFERED", "1")

    cmd = [sys.executable, str(script_path)] + list(args or [])
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            cwd=str(SCRIPTS_DIR),
            timeout=1200,  # 单脚本上限 20 分钟
        )
        stdout = (result.stdout or "").strip()
        stderr = (result.stderr or "").strip()

        if stdout:
            print(stdout[-4000:])

        if result.returncode != 0:
            print(f"[WARN] {name} 退出码 {result.returncode}")
            if stderr:
                print(f"[STDERR] {stderr[:1000]}")
            return False
        else:
            print(f"[OK] {name} 完成")
            return True

    except subprocess.TimeoutExpired:
        print(f"[TIMEOUT] {name} 超过 1200 秒，已终止")
        return False
    except Exception as e:
        print(f"[ERROR] {name}: {e}")
        return False


# ================================================================
# 收集与合并
# ================================================================


def collect_outputs(run_start, active_scripts):
    """只收「本次真正跑成功的脚本」声明的输出文件。

    旧实现把 scripts/ 下所有 .txt/.json/.log 都吞进去，本地/CI 缓存里残留的
    lanmao.txt、nodes.txt 这类已下线来源的旧产物会被当成本次结果合并进订阅，
    而且没有任何提示。现在按 EXPECTED_NODE_FILES 白名单收，另加一条
    「本次运行期间新写出的文件」兜底，方便新加脚本还没登记白名单时也能收上来。
    """
    allowed = set()
    for name in active_scripts:
        allowed.update(EXPECTED_NODE_FILES.get(name, []))

    candidates, skipped = [], []
    for f in sorted(os.listdir(str(SCRIPTS_DIR))):
        fp = SCRIPTS_DIR / f
        if not fp.is_file() or f in EXCLUDE_FILES:
            continue
        if not f.endswith((".txt", ".json", ".log")):
            continue
        try:
            fresh = fp.stat().st_mtime >= run_start - 5
        except Exception:
            fresh = False
        if f in allowed or fresh:
            candidates.append(fp)
        else:
            skipped.append(f)

    if skipped:
        print(f"[*] 忽略过期/未调度来源的输出: {', '.join(skipped)}")

    print(f"[*] 收集到 {len(candidates)} 个输出文件:")
    for u in candidates:
        try:
            size = u.stat().st_size
        except Exception:
            size = -1
        try:
            shown = u.relative_to(BASE_DIR)
        except ValueError:
            shown = u
        print(f"    - {shown} ({size} bytes)")
    return candidates


def is_node_line(line: str) -> bool:
    line = line.strip()
    if not line or line.startswith("#") or line.startswith("//"):
        return False
    return line.startswith(("vless://", "vmess://", "trojan://", "ss://", "ssr://", "tuic://",
                            "hysteria2://", "hy2://"))


def extract_links(path: Path):
    links = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
        for line in text.splitlines():
            line = line.strip()
            if is_node_line(line):
                links.append(line)
    except Exception as e:
        print(f"[WARN] 读取 {path} 失败: {e}")
    return links


def merge_all(file_list):
    seen = set()
    merged = []

    for fpath in file_list:
        for raw_link in extract_links(fpath):
            link = normalize_link(raw_link)
            if not link:
                continue
            try:
                key = link_key(link)
            except Exception:
                key = link
            key = key.strip()
            if not key or key in seen:
                continue
            seen.add(key)
            merged.append((link, fpath.name))

    return merged


def count_by_type(links):
    stats = {}
    for l in links:
        if l.startswith("vless://"):
            t = "VLESS"
        elif l.startswith("vmess://"):
            t = "VMESS"
        elif l.startswith("trojan://"):
            t = "TROJAN"
        elif l.startswith("ss://"):
            t = "SS"
        elif l.startswith("ssr://"):
            t = "SSR"
        elif l.startswith("tuic://"):
            t = "TUIC"
        elif l.startswith(("hysteria2://", "hy2://")):
            t = "HY2"
        else:
            t = "OTHER"
        stats[t] = stats.get(t, 0) + 1
    return stats


# ================================================================
# 确定性死节点过滤（不联网，纯参数级保险层）
# ================================================================

DEAD_UUID = "00000000-0000-0000-0000-000000000000"
BAD_HOSTS = {"127.0.0.1", "0.0.0.0", "localhost", "::1"}


def filter_dead_pairs(pairs):
    """剔除参数上就注定连不上的节点：全零 uuid、回环地址、无效端口。
    xunhu 历史上给无凭据黄金节点发全零 uuid 兜底，2026-10-17 起源头已停发，
    这层兜底防止任何来源再混进同类死链。"""
    import re
    out, dropped = [], 0
    for link, src in pairs:
        base = link.split("#", 1)[0].lower()
        bad = False
        if DEAD_UUID in base:
            bad = True
        else:
            m = re.match(r'^[a-z0-9]+://[^@/]+@([^:/?#]+):(\d+)', base)
            if m and (m.group(1) in BAD_HOSTS or m.group(2) in ("0", "1")):
                bad = True
        if bad:
            dropped += 1
        else:
            out.append((link, src))
    if dropped:
        print(f"[*] 死节点过滤：剔除 {dropped} 个（全零uuid/回环地址/无效端口）")
    return out


# ================================================================
# main
# ================================================================


def main():
    parse_flags(sys.argv)
    run_start = time.time()
    print("=" * 60)
    print("VPN 节点聚合器" + ("（试跑模式：不写 Gist）" if DRY_RUN else ""))
    print(f"开始时间: {datetime.now().isoformat()}")
    print(f"工作目录: {BASE_DIR}")
    print("=" * 60)

    # 依次运行提取脚本（只收集跑成功的脚本的输出）
    results = {}
    active = []
    for name in ("xunhu.py", "Surfer.py", "__.py", "sulian.py"):
        ok = run_script(name)
        results[name] = ok
        if ok:
            active.append(name)
    # fengniao.py 不加（用户自己单独用；2026-12 起上游 /server/info 恒返回 code=-1 system busy）
    # results["fengniao.py"] = run_script("fengniao.py")
    # zytvpn.py 已删除（注册接口返回 error，无法修复）
    # butterflyds.py 已删除（需要交互式输入，无法自动化）
    # de.py / lanmao.py moved to the panel, not aggregated here
    # results["devpn.py"] = run_script("devpn.py")
    # results["lanmao.py"] = run_script("lanmao.py")
    # ipow.py：旧链路（订阅 /sub/<hash> + P2P capability）上游已下线（503
    #   nodes_unavailable / p2p_dht_capability_unavailable，2026-10-17 起常态），
    #   换成 configs 现行链路（POST /v1/vpn/configs，不依赖订阅状态）
    # iPoW 已迁至 KataBump 提取面板（2026-10-18）：新号+邀请码，4.5h 间隔
    # results["ipow_configs.py"] = run_script("ipow_configs.py")
    # 老脚本保留作参考，不再调度：results["ipow.py"] = run_script("ipow.py", args=["--links-scope", "all"])
    # kite.py 已删除（2026-10-07，kite-daily 连挂后用户弃用）

    # 收集输出文件
    files = collect_outputs(run_start, active)
    if not files:
        print("[!] 没有收集到任何输出文件")
        sys.exit(1)

    # 合并去重
    pairs = merge_all(files)
    print(f"\n[*] 合并去重后共 {len(pairs)} 个节点")

    # 确定性死节点过滤（全零 uuid / 回环地址 / 无效端口）
    pairs = filter_dead_pairs(pairs)
    print(f"[*] 过滤后剩余 {len(pairs)} 个节点")

    # 按「VPN名+地区」统一重命名
    merged = naming.apply(pairs)

    per_source = {}
    for _link, src in pairs:
        tag = naming.FILE_TAGS.get(src, src)
        per_source[tag] = per_source.get(tag, 0) + 1

    print("[*] 来源统计（重命名后的节点名前缀）:")
    for tag in sorted(per_source, key=lambda t: (-per_source[t], t)):
        print(f"    {tag:<10} {per_source[tag]} 个")
    examples = [naming.current_name(l) for l in merged[:6]]
    print("[*] 节点名示例: " + "，".join(e for e in examples if e))

    # 统计
    stats = count_by_type(merged)
    print(f"[*] 类型统计: {stats}")

    # 写出纯文本订阅
    sub_txt = OUTPUT_DIR / "sub.txt"
    sub_txt.write_text("\n".join(merged) + "\n", encoding="utf-8")
    print(f"[+] 纯文本订阅: {sub_txt}")

    # 写出 Base64 订阅
    b64_content = base64.b64encode(
        "\n".join(merged).encode("utf-8")
    ).decode("ascii")

    sub_b64 = OUTPUT_DIR / "jvhe.txt"
    sub_b64.write_text(b64_content, encoding="utf-8")
    print(f"[+] Base64 订阅: {sub_b64} (长度 {len(b64_content)})")

    # 上传到 GitHub Gist（私有 Gist，直链当订阅地址）
    gist_raw_url = upload_to_gist(b64_content)
    if gist_raw_url:
        print(f"[+] 订阅链接: {gist_raw_url}")
    else:
        print(f"[!] Gist 上传失败或跳过，订阅仅在本地: file://{sub_b64}")

    # 写出统计报告
    report = {
        "timestamp": datetime.now().isoformat(),
        "total_nodes": len(merged),
        "by_type": stats,
        "source_files": [str(p.relative_to(BASE_DIR)) for p in files],
        "results": {k: ("skip" if v is None else ("ok" if v else "fail")) for k, v in results.items()},
        "gist_raw_url": gist_raw_url,
        "dry_run": DRY_RUN,
    }
    report_path = OUTPUT_DIR / "report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"[+] 运行报告: {report_path}")

    print("=" * 60)
    print("聚合完成")
    print(f"结束时间: {datetime.now().isoformat()}")
    print("=" * 60)


if __name__ == "__main__":
    main()