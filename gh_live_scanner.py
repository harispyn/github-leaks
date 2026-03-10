#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║         GitHub Secret & Credential Scanner                   ║
║         Deteksi API Keys, Tokens, Passwords & lebih          ║
║         Author  : Security Research Tool                     ║
║         Version : 2.0                                        ║
╚══════════════════════════════════════════════════════════════╝

DISCLAIMER:
Script ini dibuat untuk tujuan EDUKASI dan KEAMANAN.
Gunakan HANYA pada repositori milik sendiri atau yang telah
mendapat izin resmi. Penyalahgunaan untuk akses tidak sah
adalah ILEGAL.
"""

import re
import os
import sys
import json
import math
import argparse
import requests
import base64
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse
from collections import defaultdict

# ─────────────────────────────────────────────
# WARNA TERMINAL (ANSI)
# ─────────────────────────────────────────────
class Color:
    RED     = '\033[91m'
    GREEN   = '\033[92m'
    YELLOW  = '\033[93m'
    BLUE    = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN    = '\033[96m'
    WHITE   = '\033[97m'
    BOLD    = '\033[1m'
    DIM     = '\033[2m'
    RESET   = '\033[0m'

def c(text, color):
    return f"{color}{text}{Color.RESET}"

# ─────────────────────────────────────────────
# POLA REGEX DETEKSI SECRETS
# ─────────────────────────────────────────────
SECRET_PATTERNS = {
    # ── GitHub ──────────────────────────────────────
    "GitHub Personal Access Token (Classic)": {
        "pattern": r"ghp_[0-9a-zA-Z]{36}",
        "severity": "CRITICAL",
        "description": "GitHub Personal Access Token (Classic)"
    },
    "GitHub OAuth Token": {
        "pattern": r"gho_[0-9a-zA-Z]{36}",
        "severity": "CRITICAL",
        "description": "GitHub OAuth Access Token"
    },
    "GitHub App Token": {
        "pattern": r"(ghu|ghs|ghr)_[0-9a-zA-Z]{36}",
        "severity": "CRITICAL",
        "description": "GitHub App Token (user/server/refresh)"
    },
    "GitHub Fine-grained Token": {
        "pattern": r"github_pat_[0-9a-zA-Z_]{82}",
        "severity": "CRITICAL",
        "description": "GitHub Fine-grained Personal Access Token"
    },

    # ── AWS ─────────────────────────────────────────
    "AWS Access Key ID": {
        "pattern": r"(?<![A-Z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])",
        "severity": "CRITICAL",
        "description": "Amazon Web Services Access Key ID"
    },
    "AWS Secret Access Key": {
        "pattern": r"(?i)(aws_secret_access_key|aws_secret_key)\s*[=:]\s*['\"]?([A-Za-z0-9/+]{40})['\"]?",
        "severity": "CRITICAL",
        "description": "AWS Secret Access Key"
    },
    "AWS Session Token": {
        "pattern": r"(?i)aws_session_token\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{100,})['\"]?",
        "severity": "HIGH",
        "description": "AWS Temporary Session Token"
    },

    # ── Google ───────────────────────────────────────
    "Google API Key": {
        "pattern": r"AIza[0-9A-Za-z\-_]{35}",
        "severity": "HIGH",
        "description": "Google API Key"
    },
    "Google OAuth Client ID": {
        "pattern": r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",
        "severity": "MEDIUM",
        "description": "Google OAuth 2.0 Client ID"
    },
    "Google OAuth Client Secret": {
        "pattern": r"(?i)client_secret\s*[=:]\s*['\"]?(GOCSPX-[A-Za-z0-9_-]{28})['\"]?",
        "severity": "CRITICAL",
        "description": "Google OAuth Client Secret"
    },
    "Firebase API Key": {
        "pattern": r"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}",
        "severity": "HIGH",
        "description": "Firebase / FCM Server Key"
    },

    # ── Azure ────────────────────────────────────────
    "Azure Storage Key": {
        "pattern": r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}",
        "severity": "CRITICAL",
        "description": "Azure Storage Connection String"
    },
    "Azure Client Secret": {
        "pattern": r"(?i)(azure|az)_(client_secret|tenant_id|subscription_id)\s*[=:]\s*['\"]?[0-9a-f-]{36}['\"]?",
        "severity": "HIGH",
        "description": "Azure Service Principal Credentials"
    },

    # ── Stripe ───────────────────────────────────────
    "Stripe Secret Key": {
        "pattern": r"sk_(live|test)_[0-9a-zA-Z]{24,}",
        "severity": "CRITICAL",
        "description": "Stripe Secret API Key"
    },
    "Stripe Publishable Key": {
        "pattern": r"pk_(live|test)_[0-9a-zA-Z]{24,}",
        "severity": "MEDIUM",
        "description": "Stripe Publishable Key"
    },

    # ── Slack ────────────────────────────────────────
    "Slack Bot Token": {
        "pattern": r"xoxb-[0-9]{11}-[0-9]{11}-[0-9a-zA-Z]{24}",
        "severity": "CRITICAL",
        "description": "Slack Bot OAuth Token"
    },
    "Slack User Token": {
        "pattern": r"xoxp-[0-9]{11}-[0-9]{11}-[0-9a-zA-Z]{24}",
        "severity": "CRITICAL",
        "description": "Slack User OAuth Token"
    },
    "Slack Webhook": {
        "pattern": r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
        "severity": "HIGH",
        "description": "Slack Incoming Webhook URL"
    },

    # ── Database ─────────────────────────────────────
    "Generic Database URI": {
        "pattern": r"(?i)(mysql|postgresql|postgres|mongodb|redis|mssql):\/\/[^:]+:[^@]+@[^\s'\"]+",
        "severity": "CRITICAL",
        "description": "Database connection URI with credentials"
    },
    "MongoDB URI": {
        "pattern": r"mongodb(\+srv)?:\/\/[^:]+:[^@]+@[a-z0-9.-]+",
        "severity": "CRITICAL",
        "description": "MongoDB Connection String with credentials"
    },

    # ── JWT ──────────────────────────────────────────
    "JSON Web Token": {
        "pattern": r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        "severity": "HIGH",
        "description": "JSON Web Token (JWT)"
    },

    # ── Private Keys / Certificates ──────────────────
    "RSA Private Key": {
        "pattern": r"-----BEGIN RSA PRIVATE KEY-----",
        "severity": "CRITICAL",
        "description": "RSA Private Key (PEM)"
    },
    "Generic Private Key": {
        "pattern": r"-----BEGIN (EC|DSA|OPENSSH|PGP|) ?PRIVATE KEY-----",
        "severity": "CRITICAL",
        "description": "Private Key (EC/DSA/OpenSSH/PGP)"
    },
    "Certificate": {
        "pattern": r"-----BEGIN CERTIFICATE-----",
        "severity": "MEDIUM",
        "description": "SSL/TLS Certificate"
    },

    # ── Password dalam kode ──────────────────────────
    "Hardcoded Password": {
        "pattern": r"(?i)(password|passwd|pwd|pass)\s*[=:]\s*['\"]([^'\"]{8,})['\"]",
        "severity": "HIGH",
        "description": "Hardcoded password in source code"
    },
    "Hardcoded Secret": {
        "pattern": r"(?i)(secret|secret_key|app_secret)\s*[=:]\s*['\"]([^'\"]{8,})['\"]",
        "severity": "HIGH",
        "description": "Hardcoded secret/secret_key variable"
    },
    "Hardcoded API Key Variable": {
        "pattern": r"(?i)(api_key|apikey|api_secret|access_key|access_token)\s*[=:]\s*['\"]([^'\"]{8,})['\"]",
        "severity": "HIGH",
        "description": "Hardcoded API key or token variable"
    },

    # ── Social / Messaging ──────────────────────────
    "Telegram Bot Token": {
        "pattern": r"[0-9]{8,10}:[A-Za-z0-9_-]{35}",
        "severity": "HIGH",
        "description": "Telegram Bot API Token"
    },
    "Discord Bot Token": {
        "pattern": r"(Bot|Bearer)\s+[MNO][A-Za-z0-9]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}",
        "severity": "CRITICAL",
        "description": "Discord Bot Token"
    },
    "Discord Webhook": {
        "pattern": r"https://discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+",
        "severity": "HIGH",
        "description": "Discord Webhook URL"
    },

    # ── SendGrid / Mailgun / Twilio ──────────────────
    "SendGrid API Key": {
        "pattern": r"SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}",
        "severity": "HIGH",
        "description": "SendGrid API Key"
    },
    "Mailgun API Key": {
        "pattern": r"key-[0-9a-f]{32}",
        "severity": "HIGH",
        "description": "Mailgun API Key"
    },
    "Twilio Account SID": {
        "pattern": r"AC[0-9a-f]{32}",
        "severity": "MEDIUM",
        "description": "Twilio Account SID"
    },
    "Twilio Auth Token": {
        "pattern": r"(?i)twilio.*auth.*token.*['\"]([0-9a-f]{32})['\"]",
        "severity": "CRITICAL",
        "description": "Twilio Auth Token"
    },

    # ── NPM / PyPI ───────────────────────────────────
    "NPM Auth Token": {
        "pattern": r"(?i)//registry\.npmjs\.org/:_authToken\s*=\s*['\"]?([A-Za-z0-9_-]+)['\"]?",
        "severity": "HIGH",
        "description": "NPM Authentication Token (.npmrc)"
    },

    # ── SSH ──────────────────────────────────────────
    "SSH Private Key": {
        "pattern": r"-----BEGIN OPENSSH PRIVATE KEY-----",
        "severity": "CRITICAL",
        "description": "OpenSSH Private Key"
    },

    # ── Generic High-Entropy ─────────────────────────
    "Generic Bearer Token": {
        "pattern": r"(?i)Authorization:\s*Bearer\s+([A-Za-z0-9_\-\.=]{20,})",
        "severity": "HIGH",
        "description": "HTTP Authorization Bearer Token"
    },
    "Base64 Encoded Credential": {
        "pattern": r"(?i)Authorization:\s*Basic\s+([A-Za-z0-9+/=]{20,})",
        "severity": "HIGH",
        "description": "HTTP Basic Auth (Base64)"
    },
}

# File/ekstensi yang diabaikan
IGNORED_EXTENSIONS = {
    '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.svg',
    '.mp4', '.mp3', '.avi', '.mov', '.wav',
    '.zip', '.tar', '.gz', '.rar', '.7z',
    '.pdf', '.docx', '.xlsx', '.pptx',
    '.lock', '.sum', '.woff', '.woff2', '.ttf', '.eot',
    '.min.js', '.min.css', '.map'
}

# File tertentu yang diabaikan
IGNORED_FILES = {
    'package-lock.json', 'yarn.lock', 'Cargo.lock', 'Gemfile.lock',
    'composer.lock', 'poetry.lock', 'pipfile.lock', '.gitignore',
    'CHANGELOG.md', 'LICENSE', 'README.md'
}

# ─────────────────────────────────────────────
# KALKULASI ENTROPI SHANNON
# ─────────────────────────────────────────────
def shannon_entropy(data: str) -> float:
    """Hitung entropi Shannon untuk deteksi string acak tinggi."""
    if not data:
        return 0.0
    freq = defaultdict(int)
    for c in data:
        freq[c] += 1
    entropy = 0.0
    n = len(data)
    for count in freq.values():
        p = count / n
        entropy -= p * math.log2(p)
    return entropy

def is_high_entropy(value: str, threshold: float = 3.5) -> bool:
    """Cek apakah string memiliki entropi tinggi (kemungkinan secret)."""
    return shannon_entropy(value) > threshold and len(value) >= 20

# ─────────────────────────────────────────────
# KELAS UTAMA SCANNER
# ─────────────────────────────────────────────
class GitHubSecretScanner:
    def __init__(self, token: Optional[str] = None, verbose: bool = False):
        self.token = token or os.environ.get("GITHUB_TOKEN", "")
        self.verbose = verbose
        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "GitHubSecretScanner/2.0"
        })
        if self.token:
            self.session.headers["Authorization"] = f"token {self.token}"

        self.findings = []
        self.scanned_files = 0
        self.total_secrets = 0

    def _api_get(self, url: str, params: dict = None) -> Optional[dict]:
        """Lakukan GET request ke GitHub API."""
        try:
            resp = self.session.get(url, params=params, timeout=15)
            if resp.status_code == 403:
                print(c("[!] Rate limit tercapai. Tambahkan GITHUB_TOKEN untuk limit lebih tinggi.", Color.YELLOW))
                return None
            if resp.status_code == 404:
                print(c("[!] Resource tidak ditemukan.", Color.RED))
                return None
            resp.raise_for_status()
            return resp.json()
        except requests.exceptions.RequestException as e:
            print(c(f"[ERROR] Request gagal: {e}", Color.RED))
            return None

    def _get_file_content(self, url: str) -> Optional[str]:
        """Ambil konten file dari GitHub API."""
        data = self._api_get(url)
        if not data:
            return None
        if data.get("encoding") == "base64":
            try:
                content = base64.b64decode(data["content"]).decode("utf-8", errors="replace")
                return content
            except Exception:
                return None
        return data.get("content", "")

    def _should_skip_file(self, filename: str) -> bool:
        """Cek apakah file harus diabaikan."""
        fname = Path(filename).name
        if fname in IGNORED_FILES:
            return True
        ext = Path(filename).suffix.lower()
        if ext in IGNORED_EXTENSIONS:
            return True
        return False

    def scan_content(self, content: str, filename: str) -> list:
        """Scan konten file untuk secrets."""
        results = []
        lines = content.splitlines()

        for line_num, line in enumerate(lines, 1):
            # Skip baris komentar dan baris kosong
            stripped = line.strip()
            if not stripped or stripped.startswith(('#', '//', '/*', '*', '<!--')):
                continue

            for secret_type, config in SECRET_PATTERNS.items():
                matches = re.finditer(config["pattern"], line)
                for match in matches:
                    matched_value = match.group(0)

                    # Filter false positive sederhana
                    if len(matched_value) < 8:
                        continue
                    if matched_value.lower() in ('password', 'secret', 'api_key', 'your_key_here'):
                        continue
                    if 'example' in matched_value.lower() or 'placeholder' in matched_value.lower():
                        continue

                    finding = {
                        "type": secret_type,
                        "severity": config["severity"],
                        "description": config["description"],
                        "file": filename,
                        "line": line_num,
                        "match": matched_value[:80] + ("..." if len(matched_value) > 80 else ""),
                        "context": stripped[:120],
                        "entropy": round(shannon_entropy(matched_value), 2)
                    }
                    results.append(finding)

        # Deteksi berdasarkan entropi tinggi (variabel tidak dikenal)
        high_entropy_pattern = re.compile(
            r"""(?i)(?:key|token|secret|password|api|auth|credential)\s*[=:]\s*['"]([A-Za-z0-9+/=_\-]{20,})['"]"""
        )
        for line_num, line in enumerate(lines, 1):
            for m in high_entropy_pattern.finditer(line):
                val = m.group(1)
                if is_high_entropy(val, threshold=4.0):
                    finding = {
                        "type": "High-Entropy String (Possible Secret)",
                        "severity": "MEDIUM",
                        "description": f"String entropi tinggi ({shannon_entropy(val):.2f} bit) terdeteksi",
                        "file": filename,
                        "line": line_num,
                        "match": val[:80] + ("..." if len(val) > 80 else ""),
                        "context": line.strip()[:120],
                        "entropy": round(shannon_entropy(val), 2)
                    }
                    # Hindari duplikat
                    if not any(f["file"] == filename and f["line"] == line_num 
                               and f["match"] == finding["match"] for f in results):
                        results.append(finding)

        return results

    def scan_local_directory(self, path: str) -> list:
        """Scan direktori lokal (git repo yang sudah di-clone)."""
        path = Path(path)
        if not path.exists():
            print(c(f"[ERROR] Path tidak ditemukan: {path}", Color.RED))
            return []

        print(c(f"\n[*] Scanning direktori lokal: {path}", Color.CYAN))
        all_findings = []

        for file_path in path.rglob("*"):
            # Skip direktori .git, node_modules, venv, dll
            parts = file_path.parts
            if any(skip in parts for skip in ('.git', 'node_modules', 'venv', 'env', '.venv',
                                               '__pycache__', 'dist', 'build', '.terraform')):
                continue
            if not file_path.is_file():
                continue
            if self._should_skip_file(file_path.name):
                continue

            try:
                with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
                    content = f.read()
                self.scanned_files += 1
                findings = self.scan_content(content, str(file_path.relative_to(path)))
                all_findings.extend(findings)
                if self.verbose and findings:
                    print(c(f"  [!] {len(findings)} temuan di {file_path.relative_to(path)}", Color.YELLOW))
            except Exception as e:
                if self.verbose:
                    print(c(f"  [SKIP] {file_path.name}: {e}", Color.DIM))

        return all_findings

    def scan_github_repo(self, owner: str, repo: str, branch: str = "main") -> list:
        """Scan GitHub repositori melalui API."""
        print(c(f"\n[*] Scanning GitHub Repo: {owner}/{repo} (branch: {branch})", Color.CYAN))

        # Coba dapatkan tree rekursif
        url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}"
        data = self._api_get(url, params={"recursive": "1"})
        if not data:
            # Coba branch default
            print(c("[*] Mencoba branch 'master'...", Color.YELLOW))
            data = self._api_get(
                f"https://api.github.com/repos/{owner}/{repo}/git/trees/master",
                params={"recursive": "1"}
            )
        if not data:
            print(c("[ERROR] Tidak bisa mengambil tree repositori.", Color.RED))
            return []

        tree = data.get("tree", [])
        blob_files = [item for item in tree if item.get("type") == "blob"]
        print(c(f"[*] Total file ditemukan: {len(blob_files)}", Color.BLUE))

        all_findings = []
        for item in blob_files:
            fname = item.get("path", "")
            if self._should_skip_file(fname):
                continue

            # Batasi ukuran file (maks 1MB)
            if item.get("size", 0) > 1_000_000:
                continue

            content_url = f"https://api.github.com/repos/{owner}/{repo}/contents/{fname}"
            content = self._get_file_content(content_url)
            if not content:
                continue

            self.scanned_files += 1
            findings = self.scan_content(content, fname)
            all_findings.extend(findings)

            if self.verbose and findings:
                print(c(f"  [!] {len(findings)} temuan di {fname}", Color.YELLOW))
            elif not self.verbose:
                sys.stdout.write(f"\r[*] Memproses {self.scanned_files} file...")
                sys.stdout.flush()

        if not self.verbose:
            print()

        return all_findings

    def scan_github_search(self, query: str, max_results: int = 100) -> list:
        """
        Cari secrets di GitHub menggunakan Code Search API.
        Memerlukan GITHUB_TOKEN.
        """
        if not self.token:
            print(c("[!] GitHub Token diperlukan untuk fitur Code Search.", Color.YELLOW))
            return []

        print(c(f"\n[*] Pencarian GitHub Code Search: '{query}'", Color.CYAN))
        url = "https://api.github.com/search/code"
        params = {"q": query, "per_page": min(max_results, 30)}
        data = self._api_get(url, params=params)

        if not data:
            return []

        items = data.get("items", [])
        print(c(f"[*] Ditemukan {data.get('total_count', 0)} hasil (menampilkan {len(items)})", Color.BLUE))

        all_findings = []
        for item in items:
            fname = item.get("name", "")
            repo_name = item.get("repository", {}).get("full_name", "")
            html_url = item.get("html_url", "")
            content_url = item.get("url", "")

            content = self._get_file_content(content_url)
            if not content:
                continue

            self.scanned_files += 1
            findings = self.scan_content(content, f"{repo_name}/{fname}")
            for f in findings:
                f["repo"] = repo_name
                f["url"] = html_url
            all_findings.extend(findings)

        return all_findings

    def print_report(self, findings: list, output_file: Optional[str] = None):
        """Cetak laporan hasil scan."""
        self.total_secrets = len(findings)

        # Hitung statistik
        severity_count = defaultdict(int)
        type_count = defaultdict(int)
        for f in findings:
            severity_count[f["severity"]] += 1
            type_count[f["type"]] += 1

        # ── HEADER ────────────────────────────────────
        print("\n" + "═" * 70)
        print(c("           📊  LAPORAN HASIL SCAN SECRETS", Color.BOLD + Color.WHITE))
        print("═" * 70)
        print(f"  Waktu Scan   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"  File Diproses: {c(str(self.scanned_files), Color.CYAN)}")
        print(f"  Total Temuan : {c(str(self.total_secrets), Color.RED if self.total_secrets > 0 else Color.GREEN)}")
        print("═" * 70)

        if not findings:
            print(c("\n  ✅  Tidak ada secret yang terdeteksi!\n", Color.GREEN))
            return

        # ── STATISTIK SEVERITY ────────────────────────
        print(c("\n  📈  RINGKASAN SEVERITY:", Color.BOLD))
        severity_colors = {
            "CRITICAL": Color.RED + Color.BOLD,
            "HIGH":     Color.MAGENTA,
            "MEDIUM":   Color.YELLOW,
            "LOW":      Color.CYAN
        }
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            cnt = severity_count.get(sev, 0)
            if cnt > 0:
                bar = "█" * min(cnt, 30)
                print(f"  {c(f'{sev:<10}', severity_colors[sev])} {c(bar, severity_colors[sev])} {cnt}")

        # ── STATISTIK TIPE ────────────────────────────
        print(c("\n  🔑  TIPE SECRET TERDETEKSI:", Color.BOLD))
        for stype, count in sorted(type_count.items(), key=lambda x: -x[1]):
            print(f"  {'•'} {stype:<45} {c(str(count), Color.YELLOW)}")

        # ── DETAIL TEMUAN ─────────────────────────────
        print(c("\n" + "─" * 70, Color.DIM))
        print(c("  🔍  DETAIL TEMUAN:", Color.BOLD))
        print(c("─" * 70, Color.DIM))

        sorted_findings = sorted(findings,
                                 key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW"].index(x["severity"]))

        for i, finding in enumerate(sorted_findings, 1):
            sev = finding["severity"]
            col = severity_colors.get(sev, Color.WHITE)

            print(f"\n  [{c(str(i).zfill(3), Color.DIM)}] {c(f'[{sev}]', col)} {c(finding['type'], Color.BOLD)}")
            print(f"       📁  File    : {c(finding['file'], Color.CYAN)}")
            print(f"       📍  Baris   : {c(str(finding['line']), Color.YELLOW)}")
            print(f"       🔑  Match   : {c(finding['match'], Color.RED)}")
            print(f"       📊  Entropi : {c(str(finding['entropy']), Color.MAGENTA)}")
            print(f"       📝  Konteks : {c(finding['context'], Color.DIM)}")
            if finding.get("url"):
                print(f"       🔗  URL     : {c(finding['url'], Color.BLUE)}")

        print("\n" + "═" * 70)
        print(c("  ⚠️   REKOMENDASI:", Color.BOLD + Color.YELLOW))
        print("  1. Segera REVOKE semua credentials yang terdeteksi")
        print("  2. Ganti credentials dengan nilai baru yang aman")
        print("  3. Gunakan environment variables atau secret manager")
        print("  4. Tambahkan .gitignore untuk file konfigurasi sensitif")
        print("  5. Aktifkan GitHub Secret Scanning di repository Anda")
        print("═" * 70 + "\n")

        # ── SIMPAN KE FILE ─────────────────────────────
        if output_file:
            report = {
                "scan_time": datetime.now().isoformat(),
                "scanned_files": self.scanned_files,
                "total_findings": self.total_secrets,
                "severity_summary": dict(severity_count),
                "findings": sorted_findings
            }
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            print(c(f"  💾  Laporan JSON disimpan ke: {output_file}\n", Color.GREEN))


# ─────────────────────────────────────────────
# ARGPARSE & MAIN
# ─────────────────────────────────────────────
def print_banner():
    banner = r"""
  ██████╗ ██╗  ██╗    ███████╗ ██████╗ █████╗ ███╗   ██╗
 ██╔════╝ ██║  ██║    ██╔════╝██╔════╝██╔══██╗████╗  ██║
 ██║  ███╗███████║    ███████╗██║     ███████║██╔██╗ ██║
 ██║   ██║██╔══██║    ╚════██║██║     ██╔══██║██║╚██╗██║
 ╚██████╔╝██║  ██║    ███████║╚██████╗██║  ██║██║ ╚████║
  ╚═════╝ ╚═╝  ╚═╝    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
    """
    print(c(banner, Color.CYAN))
    print(c("  GitHub Secret & Credential Scanner v2.0", Color.BOLD))
    print(c("  Untuk keamanan repositori Anda\n", Color.DIM))


def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description="🔍 GitHub Secret & Credential Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
CONTOH PENGGUNAAN:
  # Scan repositori GitHub:
  python github_secret_scanner.py --repo owner/reponame

  # Scan direktori lokal:
  python github_secret_scanner.py --local /path/to/repo

  # Scan dengan GitHub Token (higher rate limit):
  python github_secret_scanner.py --repo owner/repo --token ghp_xxxxx

  # Simpan hasil ke JSON:
  python github_secret_scanner.py --local ./myproject --output report.json

  # Mode verbose:
  python github_secret_scanner.py --repo owner/repo --verbose
        """
    )

    parser.add_argument("--repo",    type=str, help="GitHub repo (format: owner/repo)")
    parser.add_argument("--local",   type=str, help="Path direktori lokal")
    parser.add_argument("--branch",  type=str, default="main", help="Branch GitHub (default: main)")
    parser.add_argument("--token",   type=str, help="GitHub Personal Access Token")
    parser.add_argument("--output",  type=str, help="Simpan laporan ke file JSON")
    parser.add_argument("--verbose", action="store_true", help="Tampilkan detail setiap file")
    parser.add_argument("--search",  type=str, help="Cari secrets via GitHub Code Search API")
    parser.add_argument("--list-patterns", action="store_true", help="Tampilkan semua pola deteksi")

    args = parser.parse_args()

    # Tampilkan daftar pattern
    if args.list_patterns:
        print(c("  📋  DAFTAR POLA DETEKSI:", Color.BOLD))
        print(c("─" * 60, Color.DIM))
        for name, cfg in sorted(SECRET_PATTERNS.items(), key=lambda x: x[1]['severity']):
            sev_color = {
                "CRITICAL": Color.RED, "HIGH": Color.MAGENTA,
                "MEDIUM": Color.YELLOW, "LOW": Color.CYAN
            }.get(cfg['severity'], Color.WHITE)
            sev_label = f'[{cfg["severity"]}]'
            print(f"  {c(sev_label, sev_color):<25} {name}")
        print()
        return

    if not args.repo and not args.local and not args.search:
        parser.print_help()
        print(c("\n[ERROR] Tentukan --repo, --local, atau --search\n", Color.RED))
        return

    scanner = GitHubSecretScanner(token=args.token, verbose=args.verbose)
    findings = []

    if args.repo:
        parts = args.repo.split("/")
        if len(parts) != 2:
            print(c("[ERROR] Format repo harus 'owner/reponame'", Color.RED))
            return
        findings = scanner.scan_github_repo(parts[0], parts[1], args.branch)

    elif args.local:
        findings = scanner.scan_local_directory(args.local)

    elif args.search:
        findings = scanner.scan_github_search(args.search)

    scanner.print_report(findings, output_file=args.output)


if __name__ == "__main__":
    main()

