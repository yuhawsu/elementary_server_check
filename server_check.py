#!/usr/bin/env python3
"""
초보자용 서버 보안 점검 스크립트 (초안 v0.1)

- 읽기 전용: 서버 설정을 절대 바꾸지 않습니다. 확인만 합니다.
- 대상: Ubuntu 서버 (AWS EC2, GCP Compute Engine 등)
- 실행: sudo python3 server_check.py
- 결과: scan_result.json 파일로 저장 → 웹 페이지에 업로드

비밀번호·키 같은 민감한 값은 결과 파일에 넣지 않고, 파일 위치와 줄 번호만 기록합니다.
"""

import argparse
import datetime
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import urllib.request

VERSION = "0.3"

# ---------------------------------------------------------------------------
# 기본 설정값
# ---------------------------------------------------------------------------

# 프로젝트·웹 파일을 찾아볼 폴더
DEFAULT_SCAN_DIRS = ["/home", "/root", "/var/www", "/srv", "/opt", "/usr/share/nginx/html"]

# 웹에 공개되는 폴더로 볼 경로 / 폴더 이름
WEB_ROOT_PREFIXES = ["/var/www", "/usr/share/nginx/html", "/srv/www"]
WEB_DIR_NAMES = {"public", "public_html", "htdocs", "html", "static", "www", "dist", "build"}

# 검사에서 건너뛸 폴더
SKIP_DIRS = {"node_modules", ".git", "venv", ".venv", "__pycache__", ".cache",
             "site-packages", ".npm", ".nvm", ".cargo", ".rustup", "snap"}

MAX_DEPTH = 7
MAX_FILES = 30000
MAX_READ_BYTES = 2 * 1024 * 1024  # 2MB 넘는 파일은 내용 검사 생략

# 외부에 열려 있어도 정상인 포트
NORMAL_PUBLIC_PORTS = {22, 80, 443}

# 서버가 스스로 쓰는 정상 시스템 포트 (외부 공격 경로가 아님)
SYSTEM_PORTS = {
    ("udp", 68): "DHCP (서버가 IP 주소를 받는 포트)",
    ("udp", 546): "DHCPv6 (서버가 IPv6 주소를 받는 포트)",
    ("udp", 323): "chrony (시간 동기화)",
}

# 데이터베이스 포트
DB_PORTS = {
    3306: "MySQL/MariaDB", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis",
    9200: "Elasticsearch", 11211: "Memcached", 5984: "CouchDB", 1433: "MS SQL",
}

# AI 예시·튜토리얼에 자주 나오는 계정 이름
WEAK_USERNAMES = {"appuser", "myuser", "user", "test", "testuser", "admin",
                  "demo", "guest", "dev", "developer", "newuser", "example"}

# 관리 도구 (외부에 열리면 위험)
ADMIN_TOOL_IMAGES = ["phpmyadmin", "adminer", "mongo-express", "redis-commander",
                     "portainer", "pgadmin"]


# ---------------------------------------------------------------------------
# 공통 도구
# ---------------------------------------------------------------------------

def run(cmd, timeout=30):
    """명령을 실행하고 (성공 여부, 출력)을 돌려줍니다. 명령이 없으면 (None, '')."""
    if shutil.which(cmd[0]) is None:
        return None, ""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode == 0, p.stdout + p.stderr
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def result(check_id, status, severity, detail, items=None):
    """
    status  : pass(안전) / fail(위험) / warn(주의) / skip(해당 없음) / unknown(확인 불가)
    severity: high / medium / low / info
    """
    r = {"id": check_id, "status": status, "severity": severity, "detail": detail}
    if items:
        r["items"] = items[:50]  # 너무 길어지지 않게 50개까지만
        if len(items) > 50:
            r["items_truncated"] = len(items)
    return r


def detect_cloud():
    """어느 클라우드에서 실행 중인지 알아냅니다 (GCP / AWS / 없음)."""
    texts = []
    for f in ("product_name", "sys_vendor", "bios_vendor", "board_vendor"):
        t = read_text(f"/sys/class/dmi/id/{f}")
        if t:
            texts.append(t.strip().lower())
    joined = " ".join(texts)
    if "google" in joined:
        return "GCP"
    if "amazon" in joined or "ec2" in joined:
        return "AWS"
    return None


CLOUD_FIREWALL_NAME = {"GCP": "GCP 방화벽 규칙(VPC 네트워크 → 방화벽)",
                       "AWS": "AWS 보안 그룹(EC2 → 보안 그룹)"}


def is_loopback(host):
    host = host.strip("[]").split("%")[0]
    return host.startswith("127.") or host in ("::1", "localhost")


def walk_files(scan_dirs):
    """검사 대상 폴더의 파일 경로를 하나씩 돌려줍니다 (깊이·개수 제한)."""
    count = 0
    for base in scan_dirs:
        if not os.path.isdir(base):
            continue
        base_depth = base.rstrip("/").count("/")
        for root, dirs, files in os.walk(base, followlinks=False):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            if root.count("/") - base_depth >= MAX_DEPTH:
                dirs[:] = []
            for name in files:
                count += 1
                if count > MAX_FILES:
                    return
                yield os.path.join(root, name)


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_READ_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except (OSError, PermissionError):
        return None


def find_lines(text, pattern):
    """정규식에 맞는 줄 번호 목록 (값은 기록하지 않음)."""
    lines = []
    for i, line in enumerate(text.splitlines(), 1):
        if pattern.search(line):
            lines.append(i)
    return lines


def in_web_root(path):
    if any(path.startswith(p) for p in WEB_ROOT_PREFIXES):
        return True
    parts = set(path.split("/"))
    return bool(parts & WEB_DIR_NAMES)


# ---------------------------------------------------------------------------
# 서버 상태 수집 (여러 검사에서 함께 사용)
# ---------------------------------------------------------------------------

def get_listening_ports():
    """ss로 대기 중인 포트 목록을 가져옵니다."""
    ok, out = run(["ss", "-tulnpH"])
    if ok is None:
        return None
    ports = []
    for line in out.splitlines():
        cols = line.split()
        if len(cols) < 5:
            continue
        proto, local = cols[0], cols[4]
        if ":" not in local:
            continue
        host, port = local.rsplit(":", 1)
        if not port.isdigit():
            continue
        proc = ""
        m = re.search(r'users:\(\("([^"]+)"', line)
        if m:
            proc = m.group(1)
        ports.append({
            "proto": proto, "host": host, "port": int(port),
            "process": proc, "public": not is_loopback(host),
        })
    return ports


def get_docker_containers():
    """실행 중인 Docker 컨테이너와 공개 포트를 가져옵니다."""
    ok, out = run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Ports}}"])
    if ok is None:
        return None  # Docker 미설치
    if not ok:
        return "error"
    containers = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        name, image, ports_str = parts
        published = []
        for m in re.finditer(r"([0-9a-fA-F\.:\[\]]*):(\d+)->(\d+)/(tcp|udp)", ports_str):
            host = m.group(1) or "0.0.0.0"
            published.append({
                "host": host, "host_port": int(m.group(2)),
                "container_port": int(m.group(3)), "public": not is_loopback(host),
            })
        containers.append({"name": name, "image": image, "ports": published})
    return containers


# ---------------------------------------------------------------------------
# [필수] 1~2. SSH 설정
# ---------------------------------------------------------------------------

def get_ssh_config():
    """실제 적용된 SSH 설정을 읽습니다. sshd -T가 가장 정확합니다."""
    ok, out = run(["sshd", "-T"])
    if ok:
        conf = {}
        for line in out.splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                conf.setdefault(parts[0].lower(), parts[1].lower())
        return conf, "sshd -T"

    # sshd -T를 못 쓰면 설정 파일을 직접 읽음 (sshd는 먼저 나온 값을 사용)
    files = []
    d = "/etc/ssh/sshd_config.d"
    if os.path.isdir(d):
        files += sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith(".conf"))
    files.append("/etc/ssh/sshd_config")
    conf = {}
    found_any = False
    for fpath in files:
        text = read_text(fpath)
        if text is None:
            continue
        found_any = True
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.lower().startswith("match"):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2:
                conf.setdefault(parts[0].lower(), parts[1].lower())
    if not found_any:
        return None, None
    return conf, "설정 파일 직접 읽기 (정확도 낮음: sudo로 실행 권장)"


def check_ssh(ssh_conf, source):
    results = []
    if ssh_conf is None:
        results.append(result("ssh_root_login", "skip", "info", "SSH 서버가 설치되어 있지 않습니다."))
        results.append(result("ssh_password_auth", "skip", "info", "SSH 서버가 설치되어 있지 않습니다."))
        return results

    root = ssh_conf.get("permitrootlogin", "prohibit-password")
    if root == "yes":
        results.append(result("ssh_root_login", "fail", "high",
                              f"root 계정이 비밀번호로 SSH 로그인 가능합니다 (PermitRootLogin {root}, 출처: {source})"))
    elif root == "no":
        results.append(result("ssh_root_login", "pass", "high", "root SSH 로그인이 막혀 있습니다."))
    else:
        results.append(result("ssh_root_login", "pass", "low",
                              f"root는 키로만 로그인 가능합니다 (PermitRootLogin {root}). 'no'로 바꾸면 더 안전합니다."))

    pw = ssh_conf.get("passwordauthentication", "yes")
    if pw == "yes":
        results.append(result("ssh_password_auth", "fail", "high",
                              f"SSH 비밀번호 로그인이 켜져 있어 무차별 대입 공격에 노출됩니다 (출처: {source})"))
    else:
        results.append(result("ssh_password_auth", "pass", "high", "SSH가 키 로그인만 허용합니다."))
    return results


# ---------------------------------------------------------------------------
# [필수] 3. 방화벽
# ---------------------------------------------------------------------------

def check_firewall(docker, cloud=None):
    ok, out = run(["ufw", "status"])
    active = None
    tool = None
    if ok is not None and "Status:" in out:
        tool = "ufw"
        active = "Status: active" in out
    else:
        ok2, out2 = run(["firewall-cmd", "--state"])
        if ok2 is not None:
            tool = "firewalld"
            active = "running" in out2

    if tool is None:
        return result("firewall", "unknown", "medium",
                      "ufw/firewalld를 찾지 못했습니다. 클라우드 콘솔의 방화벽(보안 그룹)이라도 꼭 확인하세요.")
    if not active:
        if cloud:
            return result("firewall", "warn", "medium",
                          f"서버 방화벽({tool})이 꺼져 있습니다. {cloud} 서버라서 바깥의 "
                          f"{CLOUD_FIREWALL_NAME[cloud]}이 1차로 막아주고 있지만, 그 설정을 실수로 열면 바로 노출됩니다. "
                          f"서버 방화벽도 켜두면 이중으로 안전합니다.")
        return result("firewall", "fail", "high", f"서버 방화벽({tool})이 꺼져 있습니다.")

    # Docker가 방화벽을 우회하는 경우
    if isinstance(docker, list):
        bypass = sorted({f"{c['name']}:{p['host_port']}" for c in docker for p in c["ports"] if p["public"]})
        if bypass:
            return result("firewall", "warn", "high",
                          f"방화벽({tool})은 켜져 있지만, Docker가 공개한 포트는 방화벽 규칙을 무시하고 열려 있습니다.",
                          bypass)
    return result("firewall", "pass", "high", f"서버 방화벽({tool})이 켜져 있습니다.")


# ---------------------------------------------------------------------------
# [필수] 4. 열린 포트 + Docker 공개 포트
# ---------------------------------------------------------------------------

def check_open_ports(ports, docker):
    results = []
    if ports is None:
        results.append(result("open_ports", "unknown", "medium", "ss 명령이 없어 포트를 확인하지 못했습니다."))
    else:
        extra = sorted({(p["port"], p["process"] or "?") for p in ports
                        if p["public"] and p["port"] not in NORMAL_PUBLIC_PORTS
                        and p["port"] not in DB_PORTS
                        and (p["proto"], p["port"]) not in SYSTEM_PORTS})
        if extra:
            results.append(result("open_ports", "warn", "medium",
                                  "외부에서 접속 가능한 포트가 있습니다. 꼭 필요한 포트인지 확인하세요.",
                                  [f"{port} ({proc})" for port, proc in extra]))
        else:
            results.append(result("open_ports", "pass", "medium",
                                  "기본 포트(22, 80, 443) 외에 외부에 열린 포트가 없습니다."))

    if docker is None:
        results.append(result("docker_ports", "skip", "info", "Docker가 설치되어 있지 않습니다."))
    elif docker == "error":
        results.append(result("docker_ports", "unknown", "medium",
                              "Docker 정보를 읽지 못했습니다. sudo로 실행했는지 확인하세요."))
    else:
        exposed = sorted({f"{c['name']} ({c['image']}) → {p['host_port']}"
                          for c in docker for p in c["ports"]
                          if p["public"] and p["host_port"] not in (80, 443)})
        if exposed:
            results.append(result("docker_ports", "warn", "medium",
                                  "Docker 컨테이너 포트가 모든 네트워크에 공개되어 있습니다. "
                                  "내부용이면 '127.0.0.1:포트:포트' 형식으로 바꾸세요.", exposed))
        else:
            results.append(result("docker_ports", "pass", "medium",
                                  "외부에 공개된 Docker 포트가 없습니다 (80/443 제외)."))
    return results


# ---------------------------------------------------------------------------
# [필수] 5. 외부에 열린 데이터베이스
# ---------------------------------------------------------------------------

def check_exposed_db(ports, docker):
    found = []
    if ports:
        for p in ports:
            if p["public"] and p["port"] in DB_PORTS:
                found.append(f"{DB_PORTS[p['port']]} 포트 {p['port']} ({p['process'] or '?'})")
    if isinstance(docker, list):
        for c in docker:
            for p in c["ports"]:
                if p["public"] and (p["host_port"] in DB_PORTS or p["container_port"] in DB_PORTS):
                    name = DB_PORTS.get(p["container_port"]) or DB_PORTS.get(p["host_port"])
                    found.append(f"{name} - Docker 컨테이너 {c['name']} 포트 {p['host_port']}")
    found = sorted(set(found))

    if ports is None and docker is None:
        return result("exposed_db", "unknown", "high", "포트 정보를 확인하지 못했습니다.")
    if found:
        return result("exposed_db", "fail", "high",
                      "데이터베이스가 외부 인터넷에서 접속 가능한 상태입니다. "
                      "자동 스캐너가 몇 시간 안에 찾아낼 수 있습니다.", found)
    return result("exposed_db", "pass", "high", "외부에 열린 데이터베이스 포트가 없습니다.")


# ---------------------------------------------------------------------------
# [필수] 6. 민감 파일 (.env, 키 파일, 인증 파일)
# ---------------------------------------------------------------------------

ENV_SAFE_SUFFIXES = (".example", ".sample", ".template", ".dist")
PRIVATE_KEY_NAMES = {"id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"}


def classify_sensitive(path):
    name = os.path.basename(path)
    if name.endswith((".bak", ".old", ".orig", ".save", "~")) and ".env" in name:
        return "env_backup"
    if name == ".env" or (name.startswith(".env.") and not name.endswith(ENV_SAFE_SUFFIXES)):
        return "env"
    if name in PRIVATE_KEY_NAMES or name.endswith((".pem", ".key", ".p12", ".pfx")):
        return "key"
    if name == ".git-credentials":
        return "git_cred"
    if name == "credentials" and "/.aws/" in path:
        return "aws_cred"
    if path.endswith("/.config/gcloud/application_default_credentials.json"):
        return "gcp_cred"
    return None


def check_sensitive_files(file_list):
    high, medium = [], []
    for path in file_list:
        kind = classify_sensitive(path)
        if kind is None:
            continue
        try:
            mode = os.stat(path).st_mode
        except OSError:
            continue
        world_readable = bool(mode & stat.S_IROTH)
        perm = oct(mode & 0o777)[2:]

        if in_web_root(path) and kind in ("env", "env_backup", "key", "git_cred", "aws_cred"):
            high.append(f"{path} - 웹에 공개되는 폴더 안에 있음 (권한 {perm})")
        elif world_readable:
            high.append(f"{path} - 다른 사용자도 읽을 수 있음 (권한 {perm})")
        elif kind == "env_backup":
            medium.append(f"{path} - .env 백업 파일 (공격자가 자주 찾는 이름)")
        elif kind in ("aws_cred", "gcp_cred"):
            medium.append(f"{path} - 클라우드 인증 키 파일 (가능하면 IAM 역할/서비스 계정 사용 권장)")
        elif kind == "git_cred":
            medium.append(f"{path} - 깃허브 인증 정보가 평문으로 저장됨")

    # 웹 폴더 안의 .git 폴더
    for base in WEB_ROOT_PREFIXES:
        if os.path.isdir(base):
            for root, dirs, _ in os.walk(base):
                if ".git" in dirs:
                    high.append(f"{os.path.join(root, '.git')} - 웹 폴더 안에 .git 폴더가 있음 (소스 코드 유출 위험)")
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]

    if high:
        return result("sensitive_files", "fail", "high",
                      "비밀 정보가 담긴 파일이 노출될 수 있는 위치나 권한으로 저장되어 있습니다.", high + medium)
    if medium:
        return result("sensitive_files", "warn", "medium",
                      "주의가 필요한 민감 파일이 있습니다.", medium)
    return result("sensitive_files", "pass", "high", "노출 위험이 있는 민감 파일을 찾지 못했습니다.")


# ---------------------------------------------------------------------------
# [필수] 7. 보안 업데이트
# ---------------------------------------------------------------------------

def apt_lists_age_hours():
    """마지막 'apt update' 이후 몇 시간이 지났는지 (모르면 None)."""
    d = "/var/lib/apt/lists"
    try:
        times = [os.path.getmtime(os.path.join(d, f)) for f in os.listdir(d)
                 if f not in ("lock", "partial", "auxfiles")]
    except OSError:
        return None
    if not times:
        return None
    return (datetime.datetime.now().timestamp() - max(times)) / 3600


def check_updates():
    ok, out = run(["apt", "list", "--upgradable"], timeout=60)
    if ok is None:
        return result("security_updates", "unknown", "high", "apt를 찾지 못했습니다 (Ubuntu/Debian 전용 검사).")
    pkgs = [l.split("/")[0] for l in out.splitlines() if "-security" in l]
    note = ""
    age_h = apt_lists_age_hours()
    if age_h is None or age_h > 24:
        note = " (패키지 목록이 오래되었습니다. 정확한 결과를 위해 먼저 'sudo apt update'를 실행하세요)"
    if pkgs:
        return result("security_updates", "fail", "high",
                      f"설치되지 않은 보안 업데이트가 {len(pkgs)}개 있습니다.{note}", pkgs)
    return result("security_updates", "pass", "high", f"대기 중인 보안 업데이트가 없습니다.{note}")


# ---------------------------------------------------------------------------
# [필수] 8. 계정 (예시 계정 이름, 비밀번호 없는 계정)
# ---------------------------------------------------------------------------

def check_accounts():
    issues_high, issues_med = [], []
    login_users = []
    passwd = read_text("/etc/passwd") or ""
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, uid, shell = parts[0], parts[2], parts[6]
        if not uid.isdigit():
            continue
        if (int(uid) >= 1000 or int(uid) == 0) and not shell.endswith(("nologin", "false")):
            login_users.append(name)
            if name in WEAK_USERNAMES:
                issues_med.append(f"{name} - 튜토리얼/AI 예시에 자주 나와 공격자가 먼저 시도하는 이름")

    shadow = read_text("/etc/shadow")
    if shadow is not None:
        for line in shadow.splitlines():
            parts = line.split(":")
            if len(parts) > 1 and parts[0] in login_users and parts[1] == "":
                issues_high.append(f"{parts[0]} - 비밀번호가 비어 있음")
        shadow_note = ""
    else:
        shadow_note = " (비밀번호 없는 계정 검사는 sudo로 실행해야 가능)"

    if issues_high:
        return result("accounts", "fail", "high", "위험한 계정이 있습니다." + shadow_note,
                      issues_high + issues_med)
    if issues_med:
        return result("accounts", "warn", "medium",
                      "공격자가 무차별 대입에 자주 쓰는 계정 이름이 있습니다." + shadow_note, issues_med)
    return result("accounts", "pass", "medium", "위험한 계정을 찾지 못했습니다." + shadow_note)


# ---------------------------------------------------------------------------
# [필수] 9. 디버그 모드
# ---------------------------------------------------------------------------

DEBUG_PATTERNS = {
    ".py": [re.compile(r"\.run\([^)]*debug\s*=\s*True"),
            re.compile(r"^\s*DEBUG\s*=\s*True\b")],
    "env": [re.compile(r"^\s*(FLASK_DEBUG|DJANGO_DEBUG|DEBUG|APP_DEBUG)\s*=\s*['\"]?(1|true)['\"]?\s*$", re.I),
            re.compile(r"^\s*(NODE_ENV|FLASK_ENV|APP_ENV)\s*=\s*['\"]?(development|dev|local)['\"]?\s*$", re.I),
            re.compile(r"^\s*WERKZEUG_DEBUG_PIN\s*=\s*off", re.I)],
}
DEV_SERVER_PATTERNS = [
    (re.compile(r"flask\s+run.*--debug"), "Flask 디버그 서버"),
    (re.compile(r"manage\.py\s+runserver"), "Django 개발 서버"),
    (re.compile(r"next\s+dev|vite(\s|$)|nodemon|npm\s+run\s+dev|react-scripts\s+start"), "Node 개발 서버"),
    (re.compile(r"jupyter.*--NotebookApp\.token=''|jupyter.*--ServerApp\.token=''"), "토큰 없는 Jupyter"),
]


def check_debug_mode(file_list):
    files_found = []
    for path in file_list:
        name = os.path.basename(path)
        if path.endswith(".py"):
            pats = DEBUG_PATTERNS[".py"]
        elif name == ".env" or (name.startswith(".env.") and not name.endswith(ENV_SAFE_SUFFIXES)):
            if name.endswith((".development", ".local", ".dev")):
                continue  # 개발용 파일은 원래 디버그가 켜져 있는 게 정상
            pats = DEBUG_PATTERNS["env"]
        else:
            continue
        text = read_text(path)
        if not text:
            continue
        for pat in pats:
            lines = find_lines(text, pat)
            if lines:
                files_found.append(f"{path} (줄 {', '.join(map(str, lines[:5]))})")
                break

    procs = []
    ok, out = run(["ps", "-eo", "args"])
    if ok:
        for line in out.splitlines():
            argv0 = os.path.basename(line.split()[0]) if line.split() else ""
            if argv0 in ("bash", "sh", "zsh", "dash", "sudo", "ps", "grep"):
                continue  # 셸 명령줄 안의 글자는 실제 서버가 아님
            for pat, label in DEV_SERVER_PATTERNS:
                if pat.search(line):
                    procs.append(f"{label} 실행 중: {line[:80]}")
                    break

    if files_found:
        return result("debug_mode", "fail", "high",
                      "디버그 모드가 켜진 설정이 있습니다. 에러 화면으로 내부 정보가 새거나 서버가 장악될 수 있습니다.",
                      files_found + procs)
    if procs:
        return result("debug_mode", "warn", "medium",
                      "개발용 서버가 실행 중입니다. 실제 서비스에는 배포용 서버(gunicorn, nginx 등)를 쓰세요.", procs)
    return result("debug_mode", "pass", "high", "디버그 모드나 개발 서버를 찾지 못했습니다.")


# ---------------------------------------------------------------------------
# [권장] 10. 관리 페이지 노출 (phpMyAdmin 등)
# ---------------------------------------------------------------------------

def check_admin_pages(file_list, docker):
    found = []
    for d in ["/usr/share/phpmyadmin", "/var/www/phpmyadmin", "/var/www/html/phpmyadmin"]:
        if os.path.isdir(d):
            found.append(f"{d} - phpMyAdmin 설치됨")
    for path in file_list:
        name = os.path.basename(path).lower()
        if in_web_root(path) and (name.startswith("adminer") and name.endswith(".php")):
            found.append(f"{path} - Adminer (DB 관리 도구)")
    if isinstance(docker, list):
        for c in docker:
            if any(t in c["image"].lower() for t in ADMIN_TOOL_IMAGES) and any(p["public"] for p in c["ports"]):
                found.append(f"Docker {c['name']} ({c['image']}) - 관리 도구가 외부에 공개됨")
    if found:
        return result("admin_pages", "warn", "high",
                      "외부에서 접속 가능한 관리 도구가 있을 수 있습니다. "
                      "관리 페이지는 외부 접근을 막고 기본 계정을 쓰지 마세요.", found)
    return result("admin_pages", "pass", "medium", "외부에 노출된 관리 도구를 찾지 못했습니다.")


# ---------------------------------------------------------------------------
# [권장] 11. 웹쉘 의심 파일
# ---------------------------------------------------------------------------

WEBSHELL_EXT = (".php", ".phtml", ".php5", ".jsp", ".jspx", ".asp", ".aspx")
WEBSHELL_PATTERNS = [
    re.compile(r"eval\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(", re.I),
    re.compile(r"(system|shell_exec|passthru|exec|popen|proc_open|assert)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)", re.I),
    re.compile(r"eval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)", re.I),
    re.compile(r"Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter", re.I),
]


def check_webshells(file_list):
    found = []
    for path in file_list:
        if not path.lower().endswith(WEBSHELL_EXT):
            continue
        text = read_text(path)
        if not text:
            continue
        for pat in WEBSHELL_PATTERNS:
            lines = find_lines(text, pat)
            if lines:
                found.append(f"{path} (줄 {', '.join(map(str, lines[:5]))})")
                break
    if found:
        return result("webshell", "fail", "high",
                      "웹쉘(원격 조종용 악성 파일)로 의심되는 파일이 있습니다. "
                      "직접 만든 파일이 아니라면 이미 침투당했을 수 있습니다.", found)
    return result("webshell", "pass", "medium", "웹쉘 의심 파일을 찾지 못했습니다.")


# ---------------------------------------------------------------------------
# [권장] 12. 예시·약한 비밀번호
# ---------------------------------------------------------------------------

WEAK_PW = r"(changeme|change_me|password|passw0rd|123456|12345678|1234|admin|root|secret|example|test|qwerty|postgres|mysql)"
WEAK_PW_PATTERN = re.compile(
    r"(PASSWORD|PASSWD|PWD|PASS|SECRET)[A-Z0-9_]*\s*[:=]\s*['\"]?" + WEAK_PW + r"['\"]?\s*$", re.I)


def is_config_file(path):
    name = os.path.basename(path).lower()
    if name == ".env" or name.startswith(".env.") or name.endswith(".env"):
        return True
    if name.startswith(("docker-compose", "compose")) and name.endswith((".yml", ".yaml")):
        return True
    return name.endswith((".ini", ".conf", ".cfg", ".toml")) or \
        (name.startswith(("config", "settings", "application")) and name.endswith((".yml", ".yaml", ".json", ".py")))


def check_weak_passwords(file_list):
    found = []
    for path in file_list:
        if not is_config_file(path) or path.startswith("/etc/") or path.endswith(ENV_SAFE_SUFFIXES):
            continue  # .env.example 같은 예시 파일은 실제 비밀번호가 아님
        text = read_text(path)
        if not text:
            continue
        lines = find_lines(text, WEAK_PW_PATTERN)
        if lines:
            found.append(f"{path} (줄 {', '.join(map(str, lines[:5]))})")
    if found:
        return result("weak_passwords", "fail", "high",
                      "튜토리얼 예시처럼 쉬운 비밀번호가 설정 파일에 있습니다. 실제 서비스 전에 꼭 바꾸세요.", found)
    return result("weak_passwords", "pass", "medium", "설정 파일에서 예시·약한 비밀번호를 찾지 못했습니다.")


# ---------------------------------------------------------------------------
# [권장] 13. 프론트엔드 코드에 비밀 키 노출
# ---------------------------------------------------------------------------

FRONT_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte", ".html")
SECRET_PATTERNS = [
    (re.compile(r"sk_live_[0-9a-zA-Z]{10,}"), "Stripe 실결제 비밀 키"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS 액세스 키"),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "개인 키"),
    (re.compile(r"sk-(proj-|ant-)?[A-Za-z0-9_-]{20,}"), "AI 서비스 API 키"),
    (re.compile(r"service_role", re.I), "Supabase service_role 키 (DB 전체 권한)"),
]
PUBLIC_ENV_SECRET = re.compile(
    r"^\s*(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*(SECRET|SERVICE_ROLE|PRIVATE|PASSWORD)[A-Z0-9_]*\s*=",
    re.I)


def check_frontend_secrets(file_list):
    found = []
    for path in file_list:
        name = os.path.basename(path)
        is_env = name == ".env" or name.startswith(".env")
        if not (path.endswith(FRONT_EXT) or is_env):
            continue
        text = read_text(path)
        if not text:
            continue
        if is_env:
            lines = find_lines(text, PUBLIC_ENV_SECRET)
            if lines:
                found.append(f"{path} (줄 {', '.join(map(str, lines[:5]))}) - 브라우저로 공개되는 변수 이름에 비밀 값")
            continue
        for pat, label in SECRET_PATTERNS:
            lines = find_lines(text, pat)
            if lines:
                found.append(f"{path} (줄 {', '.join(map(str, lines[:5]))}) - {label}")
                break
    if found:
        return result("frontend_secrets", "fail", "high",
                      "브라우저에서 누구나 볼 수 있는 코드에 비밀 키가 들어 있을 수 있습니다. "
                      "키를 서버 쪽으로 옮기고, 노출된 키는 즉시 재발급하세요.", found)
    return result("frontend_secrets", "pass", "medium", "프론트엔드 코드에서 비밀 키를 찾지 못했습니다.")


# ---------------------------------------------------------------------------
# 보기 좋은 결과 파일(scan_report.html) 만들기
# ---------------------------------------------------------------------------

REPORT_TEMPLATE_URL = "https://raw.githubusercontent.com/yuhawsu/elementary_server_check/main/index.html"


def load_template(source):
    """결과 페이지(index.html)를 깃허브 주소 또는 파일 경로에서 읽어옵니다."""
    if source.startswith(("http://", "https://")):
        with urllib.request.urlopen(source, timeout=15) as r:
            return r.read().decode("utf-8")
    with open(source, "r", encoding="utf-8") as f:
        return f.read()


def write_report(report, path, template_source):
    """결과를 페이지 안에 넣어, 더블클릭하면 바로 열리는 HTML을 만듭니다."""
    html = load_template(template_source)
    if "</head>" not in html or "EMBEDDED_RESULT" not in html:
        raise ValueError("결과 페이지 형식이 예상과 다릅니다.")
    # '<'를 이스케이프해서 결과 내용이 </script>로 페이지를 깨뜨리지 못하게 함
    data = json.dumps(report, ensure_ascii=False).replace("<", "\\u003c")
    tag = "<script>window.EMBEDDED_RESULT = " + data + ";</script>\n"
    html = html.replace("</head>", tag + "</head>", 1)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)


# ---------------------------------------------------------------------------
# 실행
# ---------------------------------------------------------------------------

def get_os_name():
    text = read_text("/etc/os-release") or ""
    m = re.search(r'^PRETTY_NAME="?([^"\n]+)', text, re.M)
    return m.group(1) if m else platform.platform()


def main():
    parser = argparse.ArgumentParser(description="초보자용 서버 보안 점검 (읽기 전용)")
    parser.add_argument("-o", "--output", default="scan_result.json", help="결과 파일 이름")
    parser.add_argument("--scan-dir", action="append",
                        help="프로젝트 파일을 검사할 폴더 (여러 번 지정 가능, 기본: /home /var/www 등)")
    parser.add_argument("--report", default="scan_report.html", help="보기 좋은 결과 파일 이름")
    parser.add_argument("--report-template", default=REPORT_TEMPLATE_URL,
                        help="결과 페이지(index.html)의 주소 또는 파일 경로")
    args = parser.parse_args()

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if not is_root:
        print("⚠️  sudo 없이 실행 중입니다. 일부 항목은 '확인 불가'로 나올 수 있습니다.")
        print("    권장 실행 방법: sudo python3 server_check.py\n")

    scan_dirs = args.scan_dir or DEFAULT_SCAN_DIRS
    print("🔍 서버 정보를 모으는 중...")
    ports = get_listening_ports()
    docker = get_docker_containers()
    ssh_conf, ssh_source = get_ssh_config()
    cloud = detect_cloud()
    if cloud:
        print(f"☁️  {cloud} 서버로 확인되었습니다.")

    print("📂 프로젝트 파일을 살펴보는 중... (파일이 많으면 1~2분 걸릴 수 있습니다)")
    file_list = list(walk_files(scan_dirs))

    checks = [
        # 필수
        *check_ssh(ssh_conf, ssh_source),
        check_firewall(docker, cloud),
        *check_open_ports(ports, docker),
        check_exposed_db(ports, docker),
        check_sensitive_files(file_list),
        check_updates(),
        check_accounts(),
        check_debug_mode(file_list),
        # 권장
        check_admin_pages(file_list, docker),
        check_webshells(file_list),
        check_weak_passwords(file_list),
        check_frontend_secrets(file_list),
    ]

    summary = {s: sum(1 for c in checks if c["status"] == s)
               for s in ("pass", "fail", "warn", "skip", "unknown")}
    report = {
        "tool": "beginner-server-check",
        "version": VERSION,
        "scanned_at": datetime.datetime.now().isoformat(timespec="seconds"),
        "os": get_os_name(),
        "cloud": cloud,
        "run_as_root": is_root,
        "scanned_files": len(file_list),
        "summary": summary,
        "results": checks,
    }

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    icon = {"pass": "✅", "fail": "❌", "warn": "⚠️ ", "skip": "➖", "unknown": "❔"}
    print()
    for c in checks:
        print(f"{icon[c['status']]} [{c['id']}] {c['detail']}")
    print(f"\n결과: 위험 {summary['fail']} / 주의 {summary['warn']} / 안전 {summary['pass']}")
    try:
        write_report(report, args.report, args.report_template)
        home = os.path.abspath(args.report)
        print(f"📊 결과 화면: '{home}'")
        print("   SSH 창의 [파일 다운로드]에 위 경로를 넣어 받은 뒤, 더블클릭하면 브라우저에서 바로 열립니다.")
    except Exception:  # noqa: BLE001
        print(f"📄 결과 화면 파일은 만들지 못했습니다(인터넷 연결 확인). '{args.output}'을 결과 페이지에 직접 올려 주세요.")


if __name__ == "__main__":
    if sys.version_info < (3, 6):
        sys.exit("Python 3.6 이상이 필요합니다.")
    main()
