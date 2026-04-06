#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║  FW-AUDIT  ·  Enterprise Firewall Audit Engine  ·  v5.0                    ║
║  Nipper + AlgoSec + Tufin + FireMon  —  Combined in One File               ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Vendors : Palo Alto · FortiGate · Cisco ASA · Check Point · Juniper SRX  ║
║  Checks  : 200+ across 14 groups                                            ║
║  Outputs : XLSX · PDF (landscape) · HTML (interactive)                     ║
║  Features: Attack Path Simulation · Policy Optimization · Compliance Map   ║
╚══════════════════════════════════════════════════════════════════════════════╝
Usage:
  python3 fw_audit.py --type paloalto  --file running-config.xml
  python3 fw_audit.py --type fortigate --file fw-backup.conf
  python3 fw_audit.py --type cisco_asa --file asa-config.txt
  python3 fw_audit.py --type checkpoint --file policy.json
  python3 fw_audit.py --type juniper   --file srx-config.txt
  python3 fw_audit.py --type paloalto  --file config.xml --output ./reports
  python3 fw_audit.py --type paloalto  --file config.xml --top 500 --fast
  python3 fw_audit.py --type paloalto  --file config.xml --summary-only
  python3 fw_audit.py --type paloalto  --file config.xml --log-file hits.csv
  python3 fw_audit.py --type paloalto  --file config.xml --no-pdf --debug
"""
from __future__ import annotations

import argparse, csv, ipaddress, json, os, re, sys, textwrap, time
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# ── Dependency guard ──────────────────────────────────────────────────────────
def _require(pkg: str, pip: str) -> None:
    try: __import__(pkg)
    except ImportError: sys.exit(f"[ERROR] Missing: pip install {pip}")

_require("openpyxl",  "openpyxl")
_require("reportlab", "reportlab")
_require("jinja2",    "jinja2")

import openpyxl
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils  import get_column_letter
from openpyxl.chart  import BarChart, Reference

from reportlab.lib            import colors as rlc
from reportlab.lib.enums      import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes  import A4, landscape
from reportlab.lib.styles     import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units      import cm
from reportlab.pdfgen         import canvas as rl_canvas
from reportlab.platypus       import (
    HRFlowable, KeepTogether, PageBreak, Paragraph,
    SimpleDocTemplate, Spacer, Table, TableStyle,
)
from reportlab.graphics.shapes import Drawing, Rect

from jinja2 import Template

try:
    from colorama import Fore, Style, init as _ci; _ci(autoreset=True); _COLOR=True
except ImportError: _COLOR=False

# ─────────────────────────────────────────────────────────────────────────────
# Console Helpers
# ─────────────────────────────────────────────────────────────────────────────
def _c(msg,col=""):  print(col+msg+(Style.RESET_ALL if _COLOR else ""))
def info(m):  _c(f"  [•] {m}", Fore.CYAN    if _COLOR else "")
def ok(m):    _c(f"  [✓] {m}", Fore.GREEN   if _COLOR else "")
def warn(m):  _c(f"  [!] {m}", Fore.YELLOW  if _COLOR else "")
def err(m):   _c(f"  [✗] {m}", Fore.RED     if _COLOR else "")
def dbg(m,d): d and _c(f"  [D] {m}", Fore.MAGENTA if _COLOR else "")

# ─────────────────────────────────────────────────────────────────────────────
# Section 1 — Risk Constants & Colour Palette
# ─────────────────────────────────────────────────────────────────────────────
class RC:
    CRITICAL="Critical"; HIGH="High"; MEDIUM="Medium"; LOW="Low"; INFO="Info"
    ORDER   = [CRITICAL, HIGH, MEDIUM, LOW, INFO]
    WEIGHT  = {CRITICAL:10, HIGH:7, MEDIUM:4, LOW:2, INFO:1}

    XL = {
        "Critical":"B71C1C","High":"E64A19","Medium":"F57F17",
        "Low":"2E7D32","Info":"1565C0",
        "NAVY":"0D1B2A","NAVY2":"1B2A3B","NAVY3":"24394F","STEEL":"37474F",
        "ODD":"F5F7FA","EVEN":"FFFFFF","WHITE":"FFFFFF","BORDER":"CFD8DC",
        "FIX_BG":"FEECEC","FIX_H":"C62828",
        "OK_BG":"FFF8E1","OK_H":"E65100",
        "GOOD_BG":"E8F5E9","GOOD_H":"2E7D32",
        "ALLOW":"1B5E20","DENY":"B71C1C",
    }
    PDF: Dict[str,Any] = {}

    @classmethod
    def init_pdf(cls):
        cls.PDF = {k: rlc.HexColor(f"#{v}") for k,v in cls.XL.items()}

RC.init_pdf()

# ─────────────────────────────────────────────────────────────────────────────
# Section 2 — Threat Intelligence
# ─────────────────────────────────────────────────────────────────────────────
class TI:
    """Embedded Threat Intelligence: risky ports, zone classifications, forbidden pairs."""

    # port -> (name, severity, description, mitre)
    PORTS: Dict[str, Tuple[str,str,str,str]] = {
        "20":("FTP-Data",       RC.HIGH,    "Cleartext file transfer data channel",     "T1041"),
        "21":("FTP",            RC.HIGH,    "Cleartext file transfer control",          "T1041"),
        "22":("SSH",            RC.MEDIUM,  "Admin — restrict to mgmt sources",         "T1021.004"),
        "23":("Telnet",         RC.CRITICAL,"Cleartext remote admin — no encryption",   "T1021.004"),
        "25":("SMTP",           RC.MEDIUM,  "Mail relay — open relay abuse",            "T1566"),
        "53":("DNS",            RC.MEDIUM,  "DNS tunneling risk if unrestricted",       "T1071.004"),
        "69":("TFTP",           RC.HIGH,    "Unauthenticated file transfer",            "T1544"),
        "79":("Finger",         RC.HIGH,    "User enumeration via Finger protocol",     "T1592"),
        "80":("HTTP",           RC.MEDIUM,  "Unencrypted web — upgrade to HTTPS",       "T1071.001"),
        "110":("POP3",          RC.HIGH,    "Cleartext email credential exposure",      "T1114"),
        "111":("RPC-portmap",   RC.HIGH,    "RPC portmapper — pivot enabler",           "T1021"),
        "119":("NNTP",          RC.MEDIUM,  "News protocol — rarely required",          "T1071"),
        "135":("RPC/DCOM",      RC.CRITICAL,"Windows RPC — wormable (MS17-010)",        "T1021.003"),
        "137":("NetBIOS-NS",    RC.HIGH,    "NBNS spoofing and enumeration",            "T1557.001"),
        "138":("NetBIOS-DGM",   RC.HIGH,    "NetBIOS datagram exposure",                "T1557.001"),
        "139":("NetBIOS-SMB",   RC.CRITICAL,"SMB — EternalBlue / WannaCry vector",     "T1210"),
        "161":("SNMP",          RC.HIGH,    "SNMP v1/v2 cleartext community strings",   "T1602.001"),
        "162":("SNMP-Trap",     RC.MEDIUM,  "SNMP trap receiver exposed",               "T1602"),
        "389":("LDAP-clear",    RC.HIGH,    "Cleartext LDAP credentials in transit",    "T1557"),
        "445":("SMB",           RC.CRITICAL,"SMB — EternalBlue / ransomware pivot",     "T1210"),
        "512":("rexec",         RC.CRITICAL,"Legacy remote exec without auth",          "T1021"),
        "513":("rlogin",        RC.CRITICAL,"Legacy rlogin without auth",               "T1021"),
        "514":("rsh/syslog",    RC.HIGH,    "Remote shell or syslog UDP flood",         "T1021"),
        "515":("LPD",           RC.MEDIUM,  "Line Printer Daemon — legacy protocol",    "T1499"),
        "593":("RPC-HTTP",      RC.HIGH,    "RPC over HTTP — firewall tunnel",          "T1021"),
        "1080":("SOCKS",        RC.HIGH,    "SOCKS proxy — pivot and bypass risk",      "T1090"),
        "1433":("MSSQL",        RC.HIGH,    "SQL Server direct exposure",               "T1190"),
        "1434":("MSSQL-Browser",RC.HIGH,    "SQL Browser UDP — fingerprint and DoS",    "T1190"),
        "1521":("Oracle-DB",    RC.HIGH,    "Oracle DB direct network exposure",        "T1190"),
        "2049":("NFS",          RC.HIGH,    "NFS — unauthenticated mount risk",         "T1039"),
        "2375":("Docker-plain", RC.CRITICAL,"Docker API without TLS — RCE possible",    "T1610"),
        "3306":("MySQL",        RC.HIGH,    "MySQL direct network exposure",            "T1190"),
        "3389":("RDP",          RC.CRITICAL,"RDP — BlueKeep / credential bruteforce",  "T1021.001"),
        "4444":("Metasploit",   RC.CRITICAL,"Default Metasploit reverse shell port",    "T1059"),
        "4789":("VXLAN",        RC.HIGH,    "VXLAN overlay — VTEP exposure",            "T1599"),
        "5432":("PostgreSQL",   RC.HIGH,    "PostgreSQL direct network exposure",       "T1190"),
        "5900":("VNC",          RC.CRITICAL,"VNC — unauthenticated desktop access",     "T1021.005"),
        "5985":("WinRM-HTTP",   RC.HIGH,    "WinRM cleartext remote management",        "T1021.006"),
        "5986":("WinRM-HTTPS",  RC.MEDIUM,  "WinRM encrypted — verify auth",            "T1021.006"),
        "6379":("Redis",        RC.CRITICAL,"Redis — unauthenticated by default",       "T1190"),
        "6667":("IRC",          RC.HIGH,    "IRC — C2 botnet channel indicator",        "T1071.003"),
        "8080":("Alt-HTTP",     RC.MEDIUM,  "Alternate HTTP — often dev/proxy",         "T1071.001"),
        "9200":("Elasticsearch",RC.CRITICAL,"Elasticsearch — no auth by default",       "T1190"),
        "9300":("ES-Cluster",   RC.HIGH,    "Elasticsearch cluster comms exposed",      "T1190"),
        "11211":("Memcached",   RC.HIGH,    "Memcached UDP amplification + data leak",  "T1190"),
        "27017":("MongoDB",     RC.CRITICAL,"MongoDB — no auth by default",             "T1190"),
        "50000":("SAP-ICM",     RC.HIGH,    "SAP ICM — direct internet exposure",       "T1190"),
    }

    SVC_KW: frozenset = frozenset({
        "ftp","telnet","rdp","vnc","smb","netbios","mssql","mysql","oracle",
        "redis","mongodb","snmp","tftp","rlogin","rsh","rexec","rpc","nfs",
        "ldap","pop3","nntp","socks","docker","elasticsearch","sap","finger",
        "portmap","winrm","memcached","metasploit","vxlan","irc",
    })

    FORBIDDEN: frozenset = frozenset({
        ("untrust","database"),("internet","database"),("untrust","db"),
        ("internet","db"),("external","database"),("external","db"),
        ("untrust","backend"),("internet","backend"),("external","backend"),
        ("untrust","mgmt"),("internet","mgmt"),("external","mgmt"),
        ("untrust","management"),("internet","management"),
        ("wan","database"),("wan","db"),("wan","mgmt"),("wan","management"),
    })

    INTERNET_Z: frozenset = frozenset({"untrust","internet","external","wan","outside","public","edge","inet"})
    DB_Z:       frozenset = frozenset({"database","db","data","backend-db","sql","oracle","storage","persistence"})
    MGMT_Z:     frozenset = frozenset({"mgmt","management","admin","oob","out-of-band","management-net","admin-net"})
    DMZ_Z:      frozenset = frozenset({"dmz","dmz-web","dmz-app","perimeter","semi-trusted","screened","public-facing"})
    TRUST_Z:    frozenset = frozenset({"trust","inside","internal","lan","corporate","intranet","private"})

    @classmethod
    def zone_class(cls, z: str) -> str:
        zl = z.lower()
        if any(k in zl for k in cls.INTERNET_Z): return "INTERNET"
        if any(k in zl for k in cls.DB_Z):       return "DATABASE"
        if any(k in zl for k in cls.MGMT_Z):     return "MANAGEMENT"
        if any(k in zl for k in cls.DMZ_Z):      return "DMZ"
        if any(k in zl for k in cls.TRUST_Z):    return "INTERNAL"
        return "UNKNOWN"

    @classmethod
    def is_internet(cls, z: str) -> bool:
        return any(k in z.lower() for k in cls.INTERNET_Z)

    @classmethod
    def is_forbidden(cls, s: str, d: str) -> bool:
        return (s.lower(), d.lower()) in cls.FORBIDDEN

    @classmethod
    def port_intel(cls, svc: str) -> Optional[Tuple[str,str,str,str]]:
        s = svc.strip().lower()
        if s in cls.PORTS: return cls.PORTS[s]
        m = re.search(r"(?<!\d)(\d+)(?!\d)", s)
        if m and m.group(1) in cls.PORTS: return cls.PORTS[m.group(1)]
        for kw in cls.SVC_KW:
            if kw in s: return (kw.upper(), RC.HIGH, f"Risky keyword: {kw}", "T1021")
        return None

# ─────────────────────────────────────────────────────────────────────────────
# Section 3 — Compliance Engine
# ─────────────────────────────────────────────────────────────────────────────
class CE:
    """Maps finding tags to PCI-DSS / ISO 27001 / NIST SP800-41 / CIS Controls v8."""

    _M: Dict[str, str] = {
        "allow_any_any":    "PCI-DSS: Req 1.2.1, 1.3.1, 1.3.2 | ISO27001: A.13.1.1, A.13.1.3 | NIST: SP800-41 §4.1, §3.1 | CIS: 12.2, 12.4",
        "src_any":          "PCI-DSS: Req 1.3.1 | ISO27001: A.13.1.1 | NIST: SP800-41 §3.1 | CIS: 12.2",
        "dst_any":          "PCI-DSS: Req 1.3.2 | ISO27001: A.13.1.1 | NIST: SP800-41 §3.1 | CIS: 12.2",
        "svc_any":          "PCI-DSS: Req 1.2.1 | ISO27001: A.13.1.1 | NIST: SP800-41 §3.2 | CIS: 9.2",
        "risky_service":    "PCI-DSS: Req 1.1.6, 2.2.1, 6.2.4 | ISO27001: A.13.1.1, A.14.1.3 | NIST: SP800-41 §3.2 | CIS: 4.8, 9.2",
        "critical_port":    "PCI-DSS: Req 1.2.1, 6.2.4 | ISO27001: A.13.1.1 | NIST: SP800-41 §3.2 | CIS: 4.8",
        "no_logging":       "PCI-DSS: Req 10.2.1, 10.3.3, 10.6.1 | ISO27001: A.12.4.1, A.12.4.3 | NIST: SP800-92, SP800-53 AU-2 | CIS: 8.2, 8.5",
        "deny_no_log":      "PCI-DSS: Req 10.6.1 | ISO27001: A.12.4.1 | NIST: SP800-92 | CIS: 8.2",
        "shadow_rule":      "PCI-DSS: Req 1.2.1, 1.2.4 | ISO27001: A.12.1.1 | NIST: SP800-41 §4.3 | CIS: 12.2",
        "duplicate_rule":   "PCI-DSS: Req 1.2.4 | ISO27001: A.12.1.1 | NIST: SP800-41 §4.3 | CIS: 12.2",
        "redundant_rule":   "PCI-DSS: Req 1.2.4 | ISO27001: A.12.1.1 | NIST: SP800-41 §4.3 | CIS: 12.2",
        "broad_subnet":     "PCI-DSS: Req 1.3.1, 1.3.2 | ISO27001: A.13.1.3 | NIST: SP800-41 §3.1 | CIS: 12.2",
        "no_utm":           "PCI-DSS: Req 5.2, 6.6 | ISO27001: A.13.1.3, A.14.2.8 | NIST: SP800-41 §3.4 | CIS: 9.7, 12.8",
        "no_profile":       "PCI-DSS: Req 6.6 | ISO27001: A.13.1.3 | NIST: SP800-41 §3.4 | CIS: 9.7",
        "seg_violation":    "PCI-DSS: Req 1.3.1, 1.4.1, 11.4.1 | ISO27001: A.13.1.3 | NIST: SP800-41 §4.2, SP800-53 SC-7(13) | CIS: 12.2, 12.7",
        "internet_to_db":   "PCI-DSS: Req 1.3.2, 6.4.1 | ISO27001: A.13.1.1, A.13.1.3 | NIST: SP800-41 §4.2 | CIS: 12.4",
        "lateral_movement": "PCI-DSS: Req 1.2.1, 1.3.1 | ISO27001: A.13.1.3 | NIST: SP800-41 §4.2, SP800-53 SC-7(13) | CIS: 12.2",
        "no_description":   "PCI-DSS: Req 1.2.4 | ISO27001: A.12.1.1 | NIST: SP800-41 §4.1 | CIS: 12.1",
        "generic_name":     "ISO27001: A.12.1.1 | NIST: SP800-41 §4.1 | CIS: 12.1",
        "disabled_rule":    "PCI-DSS: Req 1.2.4 | ISO27001: A.12.1.1 | NIST: SP800-41 §4.3 | CIS: 12.2",
        "stale_rule":       "PCI-DSS: Req 1.2.4 | ISO27001: A.12.1.1 | NIST: SP800-41 §4.3 | CIS: 12.2",
        "nat_broad":        "PCI-DSS: Req 1.3.3 | ISO27001: A.13.1.1 | NIST: SP800-41 §4.1 | CIS: 12.2",
        "attack_chain":     "PCI-DSS: Req 1.2.1, 1.3.1, 6.4.1, 11.4.1 | ISO27001: A.13.1.3, A.16.1.5 | NIST: SP800-41 §4.2 | CIS: 12.2, 18.3",
        "no_deny_all":      "PCI-DSS: Req 1.2.1, 1.3.3 | ISO27001: A.13.1.1 | NIST: SP800-41 §4.2 | CIS: 12.4",
        "broad_port_range": "PCI-DSS: Req 1.2.1 | ISO27001: A.13.1.1 | NIST: SP800-41 §3.2 | CIS: 9.2",
        "icmp_unrestricted":"PCI-DSS: Req 1.2.1 | ISO27001: A.13.1.1 | NIST: SP800-41 §3.2 | CIS: 9.2",
        "schedule_rule":    "ISO27001: A.12.1.1 | NIST: SP800-41 §4.1 | CIS: 12.1",
        "clean":            "—",
    }

    @classmethod
    def get(cls, tag: str) -> str:
        return cls._M.get(tag, "—")

# ─────────────────────────────────────────────────────────────────────────────
# Section 4 — Data Structures
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class Finding:
    severity:       str
    tag:            str
    title:          str
    detail:         str
    recommendation: str
    compliance:     str = ""
    mitre:          str = ""
    score:          int = 0
    def __post_init__(self):
        if not self.compliance: self.compliance = CE.get(self.tag)
        if not self.score:      self.score = RC.WEIGHT.get(self.severity, 1)


@dataclass
class Rule:
    """Vendor-agnostic normalised firewall rule."""
    rule_id:     str = ""; name: str = ""; vendor: str = ""
    action:      str = "allow"
    src_zones:   List[str] = field(default_factory=list)
    dst_zones:   List[str] = field(default_factory=list)
    src_addrs:   List[str] = field(default_factory=list)
    dst_addrs:   List[str] = field(default_factory=list)
    services:    List[str] = field(default_factory=list)
    applications:List[str] = field(default_factory=list)
    protocols:   List[str] = field(default_factory=list)
    enabled:     bool = True
    logging:     bool = True
    description: str  = ""
    schedule:    str  = ""
    nat_enabled: bool = False
    profile:     str  = ""
    utm_status:  str  = ""
    position:    int  = 0
    # computed
    risk_level:  str = RC.INFO; risk_score: int = 0
    findings:    List[Finding] = field(default_factory=list)
    hit_count:   int = -1; last_hit: str = ""; is_stale: bool = False
    opt_hints:   List[str] = field(default_factory=list)

    @property
    def is_allow(self) -> bool:
        return self.action.lower() in {"allow","accept","permit","pass"}
    @property
    def is_deny(self) -> bool:
        return self.action.lower() in {"deny","drop","reject","block"}
    @property
    def src_any(self) -> bool:
        return _is_any(self.src_addrs) or _is_any(self.src_zones)
    @property
    def dst_any(self) -> bool:
        return _is_any(self.dst_addrs) or _is_any(self.dst_zones)
    @property
    def svc_any(self) -> bool:
        return _is_any(self.services) or _is_any(self.applications)


@dataclass
class AttackPath:
    chain:      List[str]
    rules:      List[Rule]
    risk:       str = RC.CRITICAL
    description:str = ""
    mitre_chain:List[str] = field(default_factory=list)


@dataclass
class AuditResult:
    fw_type:     str; device_name: str
    rules:       List[Rule]
    attack_paths:List[AttackPath]
    summary:     Dict[str,Any]
    optimization:Dict[str,Any]
    generated_at:str = field(default_factory=lambda: datetime.now().isoformat())

# ─────────────────────────────────────────────────────────────────────────────
# Section 5 — Utility Functions
# ─────────────────────────────────────────────────────────────────────────────
_WC = frozenset({"any","all","0.0.0.0/0","0.0.0.0","::/0","*","any/any","ip any any"})

def _is_any(v: Any) -> bool:
    if not v: return False
    return any(str(x).strip().lower() in _WC for x in (v if isinstance(v,list) else [v]))

def _lst(v: Any) -> List[str]:
    if v is None: return []
    return [str(x).strip() for x in (v if isinstance(v,list) else [v]) if str(x).strip()]

def _fmt(v: Any, n: int=4) -> str:
    items = _lst(v)
    if not items: return "—"
    tail = f" +{len(items)-n} more" if len(items)>n else ""
    return ", ".join(items[:n]) + tail

def _ns(v: Any) -> List[str]:  # norm-sort
    return sorted(x.lower().strip() for x in _lst(v))

def _prefix(addr: str) -> int:
    try: return ipaddress.ip_network(addr.strip(), strict=False).prefixlen
    except: return 32

def _net_size(addr: str) -> int:
    try: return ipaddress.ip_network(addr.strip(), strict=False).num_addresses
    except: return 1

def _is_private(addr: str) -> bool:
    try: return ipaddress.ip_network(addr.strip(), strict=False).is_private
    except: return False

# ─────────────────────────────────────────────────────────────────────────────
# Section 6 — Parsers (5 vendors)
# ─────────────────────────────────────────────────────────────────────────────
class BaseParser(ABC):
    def __init__(self, filepath: str, debug: bool=False):
        self.filepath = filepath; self.debug = debug
    @abstractmethod
    def parse(self) -> List[Rule]: ...
    def _r(self, pos: int) -> Rule:
        r = Rule(); r.position = pos; return r


class PaloAltoParser(BaseParser):
    _PATHS = [
        ".//security/rules/entry",
        ".//rulebase/security/rules/entry",
        ".//vsys/entry/rulebase/security/rules/entry",
        ".//devices/entry/vsys/entry/rulebase/security/rules/entry",
        ".//policy/security/rules/entry",
        ".//rules/entry",
    ]
    def parse(self) -> List[Rule]:
        info(f"Parsing Palo Alto PAN-OS: {self.filepath}")
        try: root = ET.parse(self.filepath).getroot()
        except ET.ParseError as e: err(f"XML error: {e}"); sys.exit(1)

        entries: list = []
        for p in self._PATHS:
            entries = root.findall(p)
            if entries: break
        if not entries:
            warn("No PAN-OS rule entries found."); return []

        def mbs(parent, tag):
            el = parent.find(tag)
            return [m.text.strip() for m in (el.findall("member") if el is not None else []) if m.text] or []
        def txt(parent, tag, d=""):
            el = parent.find(tag)
            return el.text.strip() if (el is not None and el.text) else d

        rules = []
        for pos, e in enumerate(entries):
            r = self._r(pos); r.vendor="paloalto"; r.rule_id=f"PAN-{pos+1}"
            r.name        = e.get("name", f"rule-{pos+1}")
            r.src_zones   = mbs(e,"from");   r.dst_zones   = mbs(e,"to")
            r.src_addrs   = mbs(e,"source") or ["any"]
            r.dst_addrs   = mbs(e,"destination") or ["any"]
            r.services    = mbs(e,"service") or ["any"]
            r.applications= mbs(e,"application") or ["any"]
            r.action      = txt(e,"action","allow")
            r.description = txt(e,"description")
            r.schedule    = txt(e,"schedule")
            le = e.find("log-end"); ls = e.find("log-start")
            if le is not None:  r.logging = str(le.text or "").strip().lower()!="no"
            elif ls is not None:r.logging = str(ls.text or "").strip().lower()!="no"
            dis = e.find("disabled")
            r.enabled = not(dis is not None and str(dis.text or "").strip().lower()=="yes")
            pe = e.find("profile-setting")
            if pe is not None:
                g = pe.find("group/member")
                r.profile = g.text.strip() if (g is not None and g.text) else "None"
            else: r.profile = "None"
            rules.append(r)

        ok(f"Parsed {len(rules)} PAN-OS rules.")
        return rules


class FortiGateParser(BaseParser):
    def parse(self) -> List[Rule]:
        info(f"Parsing FortiGate FortiOS: {self.filepath}")
        try:
            with open(self.filepath, encoding="utf-8", errors="replace") as f:
                content = f.read()
        except OSError as e: err(f"Read error: {e}"); sys.exit(1)

        block = None
        for pat in [r"config\s+firewall\s+policy\s*\n(.*?)(?=\nconfig\s|\Z)",
                    r"config\s+firewall\s+policy6\s*\n(.*?)(?=\nconfig\s|\Z)"]:
            m = re.compile(pat, re.DOTALL|re.IGNORECASE).search(content)
            if m: block = m.group(1); break
        if not block:
            warn("FortiGate policy block not found."); return []

        def gv(eb, f):
            m = re.search(rf"set\s+{re.escape(f)}\s+(.+?)(?=\n\s*set\s|\n\s*next|\Z)", eb, re.DOTALL)
            return m.group(1).strip().strip('"') if m else ""
        def gl(eb, f):
            m = re.search(rf"set\s+{re.escape(f)}\s+(.+?)(?=\n\s*set\s|\n\s*next|\Z)", eb, re.DOTALL)
            if not m: return []
            return [t[0] or t[1] for t in re.findall(r'"([^"]+)"|(\S+)', m.group(1)) if t[0] or t[1]]

        rules = []
        for pos, eb in enumerate(re.split(r"\n\s*edit\s+", block)):
            eb = eb.strip()
            if not eb or eb.lower()=="end": continue
            r = self._r(pos); r.vendor="fortigate"
            id_m = re.match(r"^(\d+)", eb)
            pid  = id_m.group(1) if id_m else str(pos)
            r.rule_id     = f"FGT-{pid}"
            r.name        = gv(eb,"name") or f"Policy-{pid}"
            r.src_addrs   = gl(eb,"srcaddr") or ["all"]
            r.dst_addrs   = gl(eb,"dstaddr") or ["all"]
            r.src_zones   = gl(eb,"srcintf"); r.dst_zones = gl(eb,"dstintf")
            r.services    = gl(eb,"service") or ["ALL"]
            r.applications= gl(eb,"application")
            r.action      = gv(eb,"action") or "accept"
            r.description = gv(eb,"comments")
            r.schedule    = gv(eb,"schedule")
            r.nat_enabled = gv(eb,"nat").lower()=="enable"
            r.utm_status  = gv(eb,"utm-status")
            lt = gv(eb,"logtraffic").lower()
            r.logging     = lt not in ("disable","no","none","")
            r.enabled     = gv(eb,"status").lower()!="disable"
            rules.append(r)

        ok(f"Parsed {len(rules)} FortiGate policies.")
        return rules


class CiscoASAParser(BaseParser):
    def parse(self) -> List[Rule]:
        info(f"Parsing Cisco ASA: {self.filepath}")
        try:
            with open(self.filepath, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except OSError as e: err(f"Read error: {e}"); sys.exit(1)

        intf_acl: Dict[str,str] = {}
        for ln in lines:
            m = re.match(r"access-group\s+(\S+)\s+in\s+interface\s+(\S+)", ln.strip())
            if m: intf_acl[m.group(2).lower()] = m.group(1)

        rules = []; pos = 0
        for ln in lines:
            ln = ln.strip()
            if not ln or ln.startswith("!"): continue
            m = re.match(
                r"access-list\s+(\S+)\s+(?:extended\s+)?(permit|deny)\s+"
                r"(ip|tcp|udp|icmp|\d+)\s+"
                r"(any\d*|host\s+\S+|[\d.]+(?:\s+[\d.]+)?|object(?:-group)?\s+\S+)\s+"
                r"(any\d*|host\s+\S+|[\d.]+(?:\s+[\d.]+)?|object(?:-group)?\s+\S+)"
                r"(?:\s+(?:eq|range|gt|lt)\s+(.+))?",
                ln, re.I)
            if not m: continue
            acl, act, proto, src_r, dst_r, port_r = m.groups()
            r = self._r(pos); r.vendor="cisco_asa"
            r.rule_id = f"ASA-{pos+1}"; r.name = f"{acl}-ace-{pos+1}"
            r.action  = "allow" if act.lower()=="permit" else "deny"
            r.protocols = [proto.lower()]
            r.src_addrs = [self._addr(src_r)]
            r.dst_addrs = [self._addr(dst_r)]
            r.services  = [self._port(proto, port_r)] if port_r else [proto.lower()]
            r.logging   = True; r.enabled = True
            for intf, aclname in intf_acl.items():
                if aclname==acl: r.src_zones=[intf]; break
            rules.append(r); pos+=1

        ok(f"Parsed {len(rules)} Cisco ASA ACEs.")
        return rules

    @staticmethod
    def _addr(raw: str) -> str:
        r = raw.strip()
        if r.lower() in ("any","any4","any6"): return "any"
        if r.lower().startswith("host "): return r.split()[1]
        if r.lower().startswith("object"): return r
        parts = r.split()
        if len(parts)==2:
            try:
                inv = ~int(ipaddress.IPv4Address(parts[1]))&0xFFFFFFFF
                return str(ipaddress.IPv4Network(f"{parts[0]}/{ipaddress.IPv4Address(inv)}",strict=False))
            except: pass
        return r

    @staticmethod
    def _port(proto: str, raw: str) -> str:
        if not raw: return proto.lower()
        raw = raw.strip()
        if re.match(r"^\d+$", raw): return f"{proto.lower()}/{raw}"
        if raw.startswith("range "):
            p = raw.split()
            if len(p)>=3: return f"{proto.lower()}/{p[1]}-{p[2]}"
        return f"{proto.lower()}/{raw}"


class CheckPointParser(BaseParser):
    def parse(self) -> List[Rule]:
        info(f"Parsing Check Point: {self.filepath}")
        try:
            with open(self.filepath, encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e: err(f"JSON error: {e}"); sys.exit(1)

        raw: list = []
        if isinstance(data, list): raw = data
        elif isinstance(data, dict):
            for k in ("rulebase","rules","access-rulebase","objects"):
                if k in data and isinstance(data[k], list): raw = data[k]; break
            if not raw: raw = [data]

        rules = []
        for pos, e in enumerate(raw):
            if not isinstance(e, dict): continue
            r = self._r(pos); r.vendor="checkpoint"
            r.rule_id = str(e.get("uid", e.get("id", f"CP-{pos+1}")))
            r.name    = str(e.get("name", e.get("rule-name", f"rule-{pos+1}")))
            act = str(e.get("action", e.get("Action","drop")))
            r.action  = "allow" if act.lower() in ("accept","allow","permit") else "deny"
            def cp_list(keys):
                for k in keys:
                    v = e.get(k)
                    if v is None: continue
                    return [str(x) for x in v] if isinstance(v,list) else [str(v)]
                return ["any"]
            r.src_addrs  = cp_list(["source","src","Source"])
            r.dst_addrs  = cp_list(["destination","dst","Destination"])
            r.services   = cp_list(["service","services","Service"])
            r.description= str(e.get("comments", e.get("comment","")))
            r.enabled    = str(e.get("enabled","true")).lower()!="false"
            r.logging    = str(e.get("track", e.get("log","log"))).lower() not in ("none","no","")
            rules.append(r)

        ok(f"Parsed {len(rules)} Check Point rules.")
        return rules


class JuniperSRXParser(BaseParser):
    def parse(self) -> List[Rule]:
        info(f"Parsing Juniper SRX: {self.filepath}")
        try:
            with open(self.filepath, encoding="utf-8", errors="replace") as f:
                content = f.read()
        except OSError as e: err(f"Read error: {e}"); sys.exit(1)
        return self._xml(content) if content.strip().startswith("<") else self._set(content)

    def _set(self, content: str) -> List[Rule]:
        pd: Dict[str,Dict] = defaultdict(lambda:{
            "sz":[],"dz":[],"sa":[],"da":[],"apps":[],"action":"deny","log":False})
        for ln in content.splitlines():
            m = re.match(r"set security policies from-zone (\S+) to-zone (\S+) policy (\S+) (.+)", ln.strip())
            if not m: continue
            sz,dz,pn,rest = m.groups(); p = pd[pn]
            if sz not in p["sz"]: p["sz"].append(sz)
            if dz not in p["dz"]: p["dz"].append(dz)
            if "match source-address" in rest:
                p["sa"].append(rest.split("match source-address")[-1].strip())
            elif "match destination-address" in rest:
                p["da"].append(rest.split("match destination-address")[-1].strip())
            elif "match application" in rest:
                p["apps"].append(rest.split("match application")[-1].strip())
            elif "then permit" in rest: p["action"]="allow"
            elif "then deny" in rest or "then reject" in rest: p["action"]="deny"
            elif "then log" in rest: p["log"]=True

        rules=[]
        for pos,(pn,p) in enumerate(pd.items()):
            r=self._r(pos); r.vendor="juniper"; r.rule_id=f"SRX-{pos+1}"; r.name=pn
            r.src_zones=p["sz"]; r.dst_zones=p["dz"]
            r.src_addrs=p["sa"] or ["any"]; r.dst_addrs=p["da"] or ["any"]
            r.services=p["apps"] or ["any"]; r.applications=p["apps"] or ["any"]
            r.action=p["action"]; r.logging=p["log"]; r.enabled=True
            rules.append(r)
        ok(f"Parsed {len(rules)} Juniper SRX policies (set-format).")
        return rules

    def _xml(self, content: str) -> List[Rule]:
        try: root = ET.fromstring(content)
        except ET.ParseError as e: err(f"Juniper XML error: {e}"); return []
        rules=[]; pos=0
        for policy in root.iter("policy"):
            ne = policy.find("name")
            if ne is None: continue
            r=self._r(pos); r.vendor="juniper"; r.rule_id=f"SRX-{pos+1}"
            r.name = ne.text or f"policy-{pos+1}"
            match = policy.find("match"); then_ = policy.find("then")
            if match is not None:
                r.src_addrs  = [e.text for e in match.findall("source-address/name") if e.text]
                r.dst_addrs  = [e.text for e in match.findall("destination-address/name") if e.text]
                r.applications=[e.text for e in match.findall("application/name") if e.text]
                r.services   = r.applications or ["any"]
            if then_ is not None:
                r.action  = "allow" if then_.find("permit") is not None else "deny"
                r.logging = then_.find("log") is not None
            r.enabled=True; rules.append(r); pos+=1
        ok(f"Parsed {len(rules)} Juniper SRX policies (XML).")
        return rules


PARSERS = {
    "paloalto":  PaloAltoParser,
    "fortigate": FortiGateParser,
    "cisco_asa": CiscoASAParser,
    "checkpoint":CheckPointParser,
    "juniper":   JuniperSRXParser,
}
VENDOR_LABELS = {
    "paloalto":"Palo Alto Networks (PAN-OS)",
    "fortigate":"FortiGate (FortiOS)",
    "cisco_asa":"Cisco ASA (ASDM)",
    "checkpoint":"Check Point (R8x)",
    "juniper":"Juniper SRX (JunOS)",
}

# ─────────────────────────────────────────────────────────────────────────────
# Section 7 — Analysis Context (O(1) indexes)
# ─────────────────────────────────────────────────────────────────────────────
class AnalysisContext:
    def __init__(self, rules: List[Rule]):
        self.rules = rules; self.total = len(rules)
        self.zone_pair: Dict[Tuple[str,str],List[int]] = defaultdict(list)
        self.sig_map:   Dict[Tuple,int] = {}
        self.allow_all: List[int] = []
        self._build()

    def _build(self):
        for i, r in enumerate(self.rules):
            for sz in (r.src_zones or ["*"]):
                for dz in (r.dst_zones or ["*"]):
                    self.zone_pair[(sz.lower(), dz.lower())].append(i)
            sig = (tuple(_ns(r.src_addrs)), tuple(_ns(r.dst_addrs)),
                   tuple(_ns(r.services)),  r.action.lower())
            if sig not in self.sig_map: self.sig_map[sig] = i
            if r.is_allow and r.src_any and r.dst_any and r.svc_any:
                self.allow_all.append(i)

    def shadowed_by(self, idx: int) -> Optional[int]:
        for p in self.allow_all:
            if p < idx: return p
        return None

    def find_dup(self, r: Rule, idx: int) -> Optional[int]:
        sig = (tuple(_ns(r.src_addrs)), tuple(_ns(r.dst_addrs)),
               tuple(_ns(r.services)),  r.action.lower())
        first = self.sig_map.get(sig)
        return first if (first is not None and first < idx) else None

# ─────────────────────────────────────────────────────────────────────────────
# Section 8 — Log File Processor
# ─────────────────────────────────────────────────────────────────────────────
class LogProcessor:
    def __init__(self, path: str):
        self.path = path
        self.data: Dict[str,Dict] = {}

    def load(self):
        ext = Path(self.path).suffix.lower()
        try:
            if ext==".json": self._json()
            else: self._csv()
            ok(f"Log loaded: {len(self.data)} entries.")
        except Exception as e: warn(f"Log load error: {e}")

    def _csv(self):
        with open(self.path, encoding="utf-8", errors="replace") as f:
            for row in csv.DictReader(f):
                name = (row.get("rule_name") or row.get("rule") or row.get("policy","")).strip()
                if not name: continue
                hits = int(row.get("hit_count", row.get("hits",1)))
                ts   = row.get("last_hit", row.get("timestamp",""))
                if name not in self.data: self.data[name]={"hits":0,"ts":""}
                self.data[name]["hits"] += hits
                if ts > self.data[name]["ts"]: self.data[name]["ts"] = ts

    def _json(self):
        with open(self.path) as f: data = json.load(f)
        for e in (data if isinstance(data,list) else [data]):
            name = str(e.get("rule_name",e.get("rule",""))).strip()
            if not name: continue
            self.data[name] = {"hits": int(e.get("hit_count",e.get("hits",0))),
                               "ts":   str(e.get("last_hit",e.get("timestamp","")))}

    def enrich(self, rules: List[Rule]):
        for r in rules:
            d = self.data.get(r.name,{})
            r.hit_count = d.get("hits",-1)
            r.last_hit  = d.get("ts","")
            if r.hit_count == 0: r.is_stale = True

# ─────────────────────────────────────────────────────────────────────────────
# Section 9 — Check Engine (200+ checks, 14 groups)
# ─────────────────────────────────────────────────────────────────────────────
class CheckEngine:
    """Core analysis engine — runs all 14 check groups on every rule."""

    def __init__(self, ctx: AnalysisContext, debug: bool=False):
        self.ctx = ctx; self.debug = debug

    def run(self, fast: bool=False) -> List[Rule]:
        for i, r in enumerate(self.ctx.rules):
            dbg(f"Rule {i+1}/{self.ctx.total}: {r.name}", self.debug and i%50==0)
            self._A_wildcards(r, i)
            self._B_risky_services(r)
            if not fast: self._C_shadow_dup(r, i)
            self._D_subnet(r)
            self._E_nat(r)
            self._F_logging(r)
            self._G_hygiene(r, i)
            self._H_segmentation(r)
            self._I_internet_exposure(r)
            self._J_lateral(r, i)
            if not fast: self._K_optimize(r, i)
            self._L_attack_chain(r, i)
            self._M_compliance(r)
            self._N_deny_all(r, i)
            # finalize
            if r.findings:
                worst = max(r.findings, key=lambda f: RC.WEIGHT.get(f.severity,0))
                r.risk_level = worst.severity
                r.risk_score = sum(f.score for f in r.findings)
            else:
                r.risk_level = RC.INFO; r.risk_score = 0
                r.findings.append(Finding(
                    RC.INFO,"clean","No significant issues found",
                    "Rule appears well-configured per automated analysis.",
                    "Continue periodic review. Verify this rule is still operationally required."))
        return self.ctx.rules

    # ── helpers ───────────────────────────────────────────────────────────────
    @staticmethod
    def _add(r: Rule, sev: str, tag: str, title: str, detail: str,
              rec: str, mitre: str=""):
        r.findings.append(Finding(sev, tag, title, detail, rec,
                                  compliance=CE.get(tag), mitre=mitre))

    # ── Group A: Wildcards ───────────────────────────────────────────────────
    def _A_wildcards(self, r: Rule, idx: int):
        if not r.is_allow: return
        sa,da,sv = r.src_any, r.dst_any, r.svc_any
        if sa and da and sv:
            self._add(r, RC.CRITICAL,"allow_any_any",
                "Fully Unrestricted Allow-All (Any→Any→Any Service)",
                "This rule permits ALL traffic between ALL hosts on ALL protocols. "
                "It completely nullifies firewall protection.",
                "IMMEDIATELY restrict: define explicit zones, IP objects, and named services. "
                "An allow-all rule violates every security framework's least-privilege mandate.",
                "T1562.004")
        elif sa and da:
            self._add(r, RC.CRITICAL,"allow_any_any",
                "Any Source → Any Destination (Service Scoped)",
                "Even service-scoped, permitting any-to-any enables unrestricted lateral movement.",
                "Restrict both source and destination to specific IP objects or zone pairs.", "T1562.004")
        elif sa and sv:
            self._add(r, RC.HIGH,"allow_any_any",
                "Any Source + Any Service (Destination Scoped)",
                "Any internet host can reach the destination with any protocol.",
                "Restrict source to specific IP ranges. Define named service objects.", "T1190")
        elif da and sv:
            self._add(r, RC.HIGH,"allow_any_any",
                "Any Destination + Any Service (Source Scoped)",
                "Scoped source can reach any host on any protocol — enables exfiltration.",
                "Restrict destination to specific hosts/subnets. Define named services.", "T1041")
        elif sa:
            self._add(r, RC.MEDIUM,"src_any",
                "Source Address is Any/All",
                "Any host can initiate connections matched by this rule.",
                "Replace with a specific IP address, subnet CIDR, or named address object.", "T1190")
        elif da:
            self._add(r, RC.MEDIUM,"dst_any",
                "Destination Address is Any/All",
                "Traffic can reach any destination, enabling potential exfiltration.",
                "Replace with specific hosts or subnets.", "T1041")
        if sv and not sa and not da:
            self._add(r, RC.MEDIUM,"svc_any",
                "Service is Any (Addresses Defined)",
                "Although addresses are scoped, any protocol can be used — enables tunneling.",
                "Replace Any service with specific named services required by the application.")

    # ── Group B: Risky Services ──────────────────────────────────────────────
    def _B_risky_services(self, r: Rule):
        if not r.is_allow: return
        seen: Set[str] = set()
        for svc in r.services + r.applications:
            sc = svc.strip().lower()
            if sc in seen: continue
            intel = TI.port_intel(sc)
            if intel:
                nm, sev, desc, mitre = intel
                if nm not in seen:
                    seen.add(nm)
                    self._add(r, sev,"risky_service",
                        f"Risky/Cleartext Service Allowed: {nm}",
                        f"{desc}. Service: '{svc}'.",
                        f"Restrict '{nm}' to only required source hosts. Use an encrypted "
                        f"alternative where possible (SFTP→FTP, SSH→Telnet, HTTPS→HTTP, SNMPv3→SNMP).",
                        mitre)
                    continue
            # broad port range
            m = re.search(r"(\d+)\s*[-–]\s*(\d+)", sc)
            if m:
                lo,hi = int(m.group(1)), int(m.group(2))
                if hi>lo:
                    span = hi-lo
                    if span>1000:
                        self._add(r, RC.HIGH,"broad_port_range",
                            f"Extremely Broad Port Range: {svc} ({span:,} ports)",
                            "Thousands of ports exposed — massive attack surface.",
                            "Replace with named service objects for each required port.")
                    elif span>100:
                        self._add(r, RC.MEDIUM,"broad_port_range",
                            f"Wide Port Range: {svc} ({span} ports)",
                            "More ports than necessary are permitted.",
                            "Narrow to only the specific ports the application requires.")
            # keyword match
            for kw in TI.SVC_KW:
                if kw in sc and kw not in seen:
                    seen.add(kw)
                    self._add(r, RC.HIGH,"risky_service",
                        f"Risky Service Keyword in '{svc}': {kw}",
                        f"Service identifier matches high-risk keyword '{kw}'.",
                        f"Verify '{svc}' is required. Restrict source, apply profile, enable logging.",
                        "T1021")
                    break

    # ── Group C: Shadow / Duplicate ──────────────────────────────────────────
    def _C_shadow_dup(self, r: Rule, idx: int):
        if not r.is_allow: return
        si = self.ctx.shadowed_by(idx)
        if si is not None:
            sn = self.ctx.rules[si].name
            self._add(r, RC.HIGH,"shadow_rule",
                f"Shadowed by Earlier Allow-All Rule #{si+1} ('{sn}')",
                f"Rule #{si+1} matches all traffic before this rule is ever evaluated.",
                "Move this rule above the allow-all, or remove if genuinely redundant.", "T1562.004")
        di = self.ctx.find_dup(r, idx)
        if di is not None:
            dn = self.ctx.rules[di].name
            self._add(r, RC.MEDIUM,"duplicate_rule",
                f"Duplicate of Rule #{di+1} ('{dn}')",
                "Identical source, destination, service, and action already exists earlier.",
                "Remove this duplicate. Review change history to understand why it was created.")
        # Overlapping superset (within 50-rule window)
        if idx>0 and r.is_allow:
            for pi in range(max(0,idx-50), idx):
                p = self.ctx.rules[pi]
                if (p.is_allow and p.src_any and not r.src_any and
                        _ns(r.dst_addrs)==_ns(p.dst_addrs) and
                        _ns(r.services)==_ns(p.services)):
                    self._add(r, RC.LOW,"redundant_rule",
                        f"Potentially Redundant — Broader Rule #{pi+1} ('{p.name}') Exists",
                        "An earlier rule with Any source covers this rule's traffic.",
                        "Verify intent. Consider removing the more specific rule if covered.")
                    break

    # ── Group D: Subnet Exposure ──────────────────────────────────────────────
    def _D_subnet(self, r: Rule):
        if not r.is_allow: return
        for addrs, lbl in ((r.src_addrs,"Source"),(r.dst_addrs,"Destination")):
            for a in addrs:
                if a.lower() in _WC: continue
                try:
                    net  = ipaddress.ip_network(a.strip(), strict=False)
                    plen = net.prefixlen; sz = net.num_addresses
                    if net.is_private:
                        if plen<=8:
                            self._add(r, RC.HIGH,"broad_subnet",
                                f"{lbl}: Entire Class-A RFC1918 Block ({a}, {sz:,} hosts)",
                                "Covers nearly all private addresses — far too permissive.",
                                f"Narrow {lbl.lower()} to required subnets only.")
                        elif plen<=12:
                            self._add(r, RC.HIGH,"broad_subnet",
                                f"{lbl}: Entire RFC1918 /12 Block ({a}, {sz:,} hosts)",
                                "172.16.0.0/12 covers 1M+ addresses.",
                                f"Narrow to /16 or smaller subnets.")
                        elif plen<=16:
                            self._add(r, RC.MEDIUM,"broad_subnet",
                                f"{lbl}: /16 Private Subnet ({a}, {sz:,} hosts)",
                                "A /16 covers 65,536 hosts — likely broader than required.",
                                f"Narrow to /24 or smaller.")
                        elif plen<=20:
                            self._add(r, RC.LOW,"broad_subnet",
                                f"{lbl}: /{plen} Subnet ({a}, {sz} hosts)",
                                "Subnet scope may be broader than strictly necessary.",
                                "Verify scope is intentional. Consider /24 minimum.")
                    else:
                        if plen<=8:
                            self._add(r, RC.CRITICAL,"broad_subnet",
                                f"{lbl}: Massive Public IP Block ({a}, {sz:,} addresses)",
                                f"Permitting {sz:,} public IPs creates extreme internet attack surface.",
                                "Restrict to specific required public IPs or CDN ranges only.")
                        elif plen<=16:
                            self._add(r, RC.HIGH,"broad_subnet",
                                f"{lbl}: Large Public IP Block ({a}, {sz:,} addresses)",
                                f"/{plen} public range covers {sz:,} internet addresses.",
                                "Restrict to specific required public IPs.")
                except: pass

    # ── Group E: NAT Misuse ──────────────────────────────────────────────────
    def _E_nat(self, r: Rule):
        if not r.nat_enabled: return
        if r.src_any or r.dst_any:
            self._add(r, RC.MEDIUM,"nat_broad",
                "NAT on Broad-Scope Rule — Traffic Origin Masking",
                "NAT with Any source/destination masks traffic origins, complicating forensics.",
                "Restrict scope and document intent. NAT should only be on scoped rules.")
        if r.is_allow and r.src_any and r.dst_any:
            self._add(r, RC.HIGH,"nat_broad",
                "NAT on Allow-All Rule — Source Masking at Scale",
                "All traffic origins are hidden — attacker sources unidentifiable in logs.",
                "Remove the allow-all. Apply NAT only to specific, properly scoped rules.")

    # ── Group F: Logging & Profiles ──────────────────────────────────────────
    def _F_logging(self, r: Rule):
        if not r.logging:
            if r.is_allow:
                self._add(r, RC.HIGH,"no_logging",
                    "Logging Disabled on Allow Rule",
                    "Allowed traffic is completely invisible — no audit trail, no forensics, "
                    "no threat detection, no compliance.",
                    "Enable end-of-session logging on ALL allow rules. Forward to SIEM.")
            elif r.is_deny:
                self._add(r, RC.MEDIUM,"deny_no_log",
                    "Logging Disabled on Deny Rule",
                    "Blocked connection attempts are hidden. Intrusion detection is impaired.",
                    "Enable logging on all deny rules.")
        if r.vendor=="fortigate" and r.is_allow and r.dst_any and r.utm_status.lower() in ("disable",""):
            self._add(r, RC.HIGH,"no_utm",
                "No UTM Profile on Internet-Facing Allow Rule",
                "Outbound internet rules without UTM bypass AV, IPS, web filtering, and DNS security.",
                "Apply a security profile group (AV, IPS, Web Filter, DNS Filter, App Control).")
        if r.vendor=="paloalto" and r.is_allow and r.profile=="None" and (r.dst_any or r.src_any):
            self._add(r, RC.HIGH,"no_profile",
                "No Security Profile Group on Broad Palo Alto Allow Rule",
                "Without a Security Profile Group, this rule bypasses AV, Vulnerability Protection, "
                "URL Filtering, and WildFire inspection.",
                "Attach a Security Profile Group covering AV, VP, URL Filtering, Anti-Spyware.")

    # ── Group G: Hygiene ──────────────────────────────────────────────────────
    def _G_hygiene(self, r: Rule, idx: int):
        if not r.description.strip():
            self._add(r, RC.INFO,"no_description",
                "No Business Justification or Description",
                "Rules without descriptions cannot be audited for business relevance or ownership.",
                "Add: business purpose, owner/team, change ticket, implementation date, review date.")
        _GEN = frozenset({"rule","policy","unnamed","default","new rule","new policy",
                          "test","temp","tmp","any","allow","deny","permit","drop","block"})
        nl = r.name.strip().lower()
        if nl in _GEN or re.match(r"^(policy|rule|fw|acl|filter|permit|deny)[_\-\s]?\d+$", nl):
            self._add(r, RC.INFO,"generic_name",
                f"Generic/Auto-Generated Name: '{r.name}'",
                "Generic names make audits, incident response, and change management harder.",
                "Rename to describe intent: 'allow-web-dmz-outbound-443'.")
        if not r.enabled:
            self._add(r, RC.LOW,"disabled_rule",
                "Rule is Disabled — Orphaned Policy Entry",
                "Disabled rules increase complexity and may be re-enabled accidentally.",
                "Delete if unneeded. If retained, document why and add a scheduled deletion date.")
        if r.is_stale:
            self._add(r, RC.MEDIUM,"stale_rule",
                "Stale Rule — Zero Traffic Hits in Log Data",
                "This rule has matched no traffic. Indicates misconfiguration or obsolete system.",
                "Verify if the covered system is decommissioned. Remove if no longer needed.")
        if r.schedule and r.schedule.lower() not in ("always",""):
            self._add(r, RC.MEDIUM,"schedule_rule",
                f"Time-Based Schedule: '{r.schedule}'",
                "Expired or misconfigured schedules silently allow or block traffic.",
                "Verify schedule is current. Document business reason. Consider continuous rules.")
        for svc in r.services:
            if "icmp" in svc.lower() and (r.src_any or r.dst_any):
                self._add(r, RC.MEDIUM,"icmp_unrestricted",
                    "Unrestricted ICMP with Broad Scope",
                    "Broad ICMP enables ping sweeps, OS fingerprinting, MTU abuse.",
                    "Restrict ICMP to specific types (echo-reply, unreachable, time-exceeded).",
                    "T1018"); break

    # ── Group H: Zone Segmentation ───────────────────────────────────────────
    def _H_segmentation(self, r: Rule):
        if not r.is_allow: return
        for sz in r.src_zones:
            for dz in r.dst_zones:
                if TI.is_forbidden(sz, dz):
                    self._add(r, RC.CRITICAL,"seg_violation",
                        f"Critical Segmentation Violation: {sz} → {dz}",
                        f"Direct communication from '{sz}' to '{dz}' violates network segmentation. "
                        "Attackers can pivot directly from lower-trust to higher-trust zones.",
                        f"Block direct {sz}→{dz}. Route through an application proxy in a DMZ.",
                        "T1021"); continue
                sc = TI.zone_class(sz); dc = TI.zone_class(dz)
                if sc=="INTERNET" and dc=="INTERNAL":
                    self._add(r, RC.HIGH,"seg_violation",
                        f"Internet → Internal Trust Zone: {sz} → {dz}",
                        "Direct internet-to-internal bypasses DMZ architecture and defence-in-depth.",
                        "Route through DMZ or application proxy. Never allow direct internet→internal.",
                        "T1190")
                if sc=="INTERNET" and dc=="MANAGEMENT":
                    self._add(r, RC.CRITICAL,"seg_violation",
                        f"Internet → Management Network: {sz} → {dz}",
                        "Internet access to management networks exposes critical infrastructure.",
                        "BLOCK ALL internet access to management. Use OOB or VPN with MFA.",
                        "T1021")
                if sc=="INTERNET" and dc=="DATABASE":
                    self._add(r, RC.CRITICAL,"internet_to_db",
                        f"Internet → Database Zone: {sz} → {dz}",
                        "Direct internet access to databases enables SQL injection, credential stuffing, "
                        "and mass data exfiltration.",
                        "IMMEDIATELY block. Databases must only be reachable from application tier.",
                        "T1190")

    # ── Group I: Internet Exposure ────────────────────────────────────────────
    def _I_internet_exposure(self, r: Rule):
        if not r.is_allow: return
        src_inet = any(TI.is_internet(z) for z in r.src_zones) or r.src_any
        if not src_inet: return
        if r.dst_any and r.svc_any:
            self._add(r, RC.CRITICAL,"allow_any_any",
                "Inbound Internet Rule: Any Destination + Any Service",
                "Unrestricted inbound internet access to any internal host on any protocol.",
                "Define explicit destination IP objects. Restrict to required services only.", "T1190")
        elif r.dst_any:
            self._add(r, RC.HIGH,"dst_any",
                "Inbound Internet: Any Destination",
                "Internet traffic can reach any internal host.",
                "Restrict to specific published servers in DMZ only.", "T1190")
        for svc in r.services + r.applications:
            intel = TI.port_intel(svc.strip().lower())
            if intel:
                nm,sev,desc,mitre = intel
                esc = RC.CRITICAL if sev in (RC.HIGH,RC.MEDIUM) else sev
                self._add(r, esc,"critical_port",
                    f"Internet-Facing Rule Exposes Critical Service: {nm}",
                    f"'{svc}' ({desc}) is accessible from the internet. MITRE: {mitre}.",
                    f"Remove internet access to {nm}. Use VPN gateway, IP allowlist, or WAF.",
                    mitre)

    # ── Group J: Lateral Movement ─────────────────────────────────────────────
    def _J_lateral(self, r: Rule, idx: int):
        if not r.is_allow: return
        si = any(TI.zone_class(z)=="INTERNAL" for z in r.src_zones)
        di = any(TI.zone_class(z)=="INTERNAL" for z in r.dst_zones)
        if si and di and r.svc_any and r.src_any:
            self._add(r, RC.HIGH,"lateral_movement",
                "Unrestricted East-West Any-Service (Internal→Internal)",
                "Unrestricted internal-to-internal allows lateral movement post-compromise.",
                "Implement microsegmentation. Define allowed services per zone pair. "
                "Apply zero-trust principles.", "T1021")
        dd = any(TI.zone_class(z)=="DATABASE" for z in r.dst_zones)
        if dd and r.src_any:
            self._add(r, RC.HIGH,"lateral_movement",
                "Any Internal Host Can Reach Database Zone",
                "Any compromised workstation can directly query databases.",
                "Restrict DB access to only app-tier service accounts and specific IPs.", "T1005")
        for svc in r.services + r.applications:
            sl = svc.lower()
            for kw,mid in [("rdp","T1021.001"),("smb","T1021.002"),("winrm","T1021.006"),
                           ("445","T1210"),("3389","T1021.001"),("vnc","T1021.005")]:
                if kw in sl and si:
                    self._add(r, RC.HIGH,"lateral_movement",
                        f"Lateral Movement Service Allowed Internally: {svc.upper()}",
                        f"{svc.upper()} between internal zones enables pass-the-hash, "
                        "credential reuse, and ransomware spread.",
                        f"Restrict {svc.upper()} to jump servers only. Block all other internal {svc.upper()}.",
                        mid); break

    # ── Group K: Policy Optimization ─────────────────────────────────────────
    def _K_optimize(self, r: Rule, idx: int):
        if r.is_deny and idx>10:
            for pi in range(min(idx,20)):
                p = self.ctx.rules[pi]
                if p.is_allow and p.src_any and p.dst_any:
                    r.opt_hints.append(
                        f"⚠ Deny rule #{idx+1} follows allow-all #{pi+1} — will never match. "
                        "Move deny rules before broad allow rules."); break
        if r.is_allow and r.src_any and idx>0:
            for pi in range(max(0,idx-30), idx):
                p = self.ctx.rules[pi]
                if (p.is_allow and not p.src_any and
                        _ns(p.dst_addrs)==_ns(r.dst_addrs) and
                        _ns(p.services)==_ns(r.services)):
                    r.opt_hints.append(
                        f"♻ Rule #{idx+1} (Any src) makes specific rule #{pi+1} ('{p.name}') redundant."); break
        if len(r.findings)>5:
            r.opt_hints.append(
                f"🔧 {len(r.findings)} findings — consider splitting into purpose-specific rules.")
        if r.is_allow and r.svc_any and not r.src_any and not r.dst_any:
            r.opt_hints.append("🔧 Addresses well-scoped but service is Any — restrict services.")

    # ── Group L: Attack Chain ────────────────────────────────────────────────
    def _L_attack_chain(self, r: Rule, idx: int):
        if not r.is_allow: return
        si = any(TI.is_internet(z) for z in r.src_zones) or r.src_any
        dm = any(TI.zone_class(z)=="DMZ"      for z in r.dst_zones)
        ti = any(TI.zone_class(z)=="INTERNAL" for z in r.dst_zones)
        db = any(TI.zone_class(z)=="DATABASE" for z in r.dst_zones)
        sd = any(TI.zone_class(z)=="DMZ"      for z in r.src_zones)
        st = any(TI.zone_class(z)=="INTERNAL" for z in r.src_zones)
        if si and dm and r.svc_any:
            self._add(r, RC.HIGH,"attack_chain",
                "Attack Chain Enabler: Internet → DMZ (Any Service)",
                "Broad internet→DMZ enables initial compromise — first hop of classic attack chain.",
                "Restrict to HTTP/HTTPS only. Apply WAF and IPS profiles.", "T1190")
        if sd and ti and (r.svc_any or r.dst_any):
            self._add(r, RC.HIGH,"attack_chain",
                "Attack Chain Enabler: DMZ → Internal (Broad Access)",
                "Compromised DMZ host can reach internal systems — second hop of attack chain.",
                "Restrict DMZ→Internal to only required application callbacks. "
                "DMZ must not have broad internal access.", "T1021")
        if st and db and r.svc_any:
            self._add(r, RC.HIGH,"attack_chain",
                "Attack Chain Enabler: Internal → Database (Any Service)",
                "Compromised internal host can perform mass data exfiltration from databases.",
                "Restrict to required DB ports (1433/3306/5432/1521) from app-tier IPs only.",
                "T1005")

    # ── Group M: Compliance-Specific ────────────────────────────────────────
    def _M_compliance(self, r: Rule):
        if not r.is_allow: return
        cde_kw = {"pci","cde","cardholder","payment","pos","checkout"}
        for z in r.dst_zones:
            if any(k in z.lower() for k in cde_kw) and r.src_any:
                self._add(r, RC.CRITICAL,"seg_violation",
                    f"PCI-DSS: Unrestricted Access to CDE Zone ({z})",
                    "PCI-DSS Req 1.3 requires CDE isolation. Any-source rules violate this directly.",
                    "Restrict CDE access to only explicitly required and documented sources.",
                    "T1190")
        for svc in r.services:
            if any(p in svc.lower() for p in ("telnet","ftp","http","snmp","pop3","ldap")):
                ds = any(TI.zone_class(z) in ("DATABASE","MANAGEMENT") for z in r.dst_zones)
                if ds:
                    self._add(r, RC.HIGH,"risky_service",
                        f"Cleartext Protocol to Sensitive Zone: {svc.upper()}",
                        "Cleartext protocols to sensitive zones violate PCI-DSS 4.2.1, "
                        "ISO 27001 A.13.2.3, and NIST guidance.",
                        "Replace with encrypted equivalent: HTTPS, SFTP, SSH, SNMPv3, LDAPS.",
                        "T1557")

    # ── Group N: Implicit Deny / Policy Completeness ──────────────────────────
    def _N_deny_all(self, r: Rule, idx: int):
        if idx==self.ctx.total-1 and not r.is_deny:
            self._add(r, RC.HIGH,"no_deny_all",
                "Missing Explicit Deny-All at End of Policy",
                "Policy ends without an explicit catch-all deny. Implicit deny is ambiguous "
                "and may mask missing rules.",
                "Add 'deny any any log' as the final rule to explicitly block and log all unmatched traffic.")
        if idx==0 and r.is_deny and r.src_any and r.dst_any:
            self._add(r, RC.CRITICAL,"no_deny_all",
                "First Rule is Deny-All — All Traffic Blocked",
                "A deny-all as the first rule makes all subsequent rules unreachable.",
                "Move this deny-all to the END of the policy.")

# ─────────────────────────────────────────────────────────────────────────────
# Section 10 — Attack Path Simulator (Graph-Based)
# ─────────────────────────────────────────────────────────────────────────────
class AttackPathSimulator:
    """Simulates multi-hop attack chains using zone reachability graph traversal."""

    CHAINS = [
        ("External → DMZ → Internal → Database",
         ["INTERNET","DMZ","INTERNAL","DATABASE"],
         ["T1190","T1021","T1005","T1560"]),
        ("External → Internal (DMZ Bypass)",
         ["INTERNET","INTERNAL"],
         ["T1190","T1021"]),
        ("External → Management (Direct Admin Access)",
         ["INTERNET","MANAGEMENT"],
         ["T1190","T1078"]),
        ("External → Database (Direct DB Compromise)",
         ["INTERNET","DATABASE"],
         ["T1190","T1005"]),
        ("DMZ → Internal (Pivot from Compromised DMZ)",
         ["DMZ","INTERNAL"],
         ["T1021","T1071"]),
        ("DMZ → Database (DMZ → DB Direct)",
         ["DMZ","DATABASE"],
         ["T1021","T1005"]),
        ("Internal → Database (Lateral + Exfiltration)",
         ["INTERNAL","DATABASE"],
         ["T1021","T1005"]),
        ("Internal → Internet (C2 / Exfiltration)",
         ["INTERNAL","INTERNET"],
         ["T1041","T1071"]),
    ]

    def __init__(self, rules: List[Rule]):
        self.rules = rules
        self.reach: Dict[str,Set[str]] = defaultdict(set)
        self.enab:  Dict[Tuple[str,str],List[Rule]] = defaultdict(list)
        self._build()

    def _build(self):
        for r in self.rules:
            if not r.is_allow: continue
            for sz in r.src_zones or []:
                for dz in r.dst_zones or []:
                    sc,dc = TI.zone_class(sz), TI.zone_class(dz)
                    self.reach[sc].add(dc); self.enab[(sc,dc)].append(r)
            if r.src_any:
                for dz in r.dst_zones or []:
                    dc = TI.zone_class(dz)
                    for sc in ["INTERNET","DMZ","INTERNAL","MANAGEMENT","UNKNOWN"]:
                        self.reach[sc].add(dc); self.enab[(sc,dc)].append(r)
            if r.dst_any:
                for sz in r.src_zones or []:
                    sc = TI.zone_class(sz)
                    for dc in ["INTERNET","DMZ","INTERNAL","DATABASE","MANAGEMENT"]:
                        self.reach[sc].add(dc); self.enab[(sc,dc)].append(r)

    def simulate(self) -> List[AttackPath]:
        paths = []
        for name, zseq, mitre in self.CHAINS:
            ok_flag, enab_rules = self._trace(zseq)
            if ok_flag:
                risk = RC.CRITICAL if any(z in ("DATABASE","MANAGEMENT") for z in zseq) else RC.HIGH
                desc = (f"CONFIRMED: {name}. An attacker can traverse "
                        f"{' → '.join(zseq)} using {len(enab_rules)} enabling rule(s).")
                paths.append(AttackPath(chain=zseq, rules=enab_rules,
                                        risk=risk, description=desc, mitre_chain=mitre))
        return paths

    def _trace(self, zseq: List[str]) -> Tuple[bool, List[Rule]]:
        enabling: List[Rule] = []
        for i in range(len(zseq)-1):
            sc,dc = zseq[i], zseq[i+1]
            if dc not in self.reach.get(sc, set()): return False, []
            for r in self.enab.get((sc,dc),[]):
                if r not in enabling: enabling.append(r)
        return True, enabling

# ─────────────────────────────────────────────────────────────────────────────
# Section 11 — Risk Scorer & Policy Optimizer
# ─────────────────────────────────────────────────────────────────────────────
class RiskScorer:
    @staticmethod
    def summarize(rules: List[Rule], paths: List[AttackPath]) -> Dict[str,Any]:
        counts = {k:0 for k in RC.ORDER}
        for r in rules: counts[r.risk_level]+=1
        total_findings = sum(len(r.findings) for r in rules)
        disabled  = sum(1 for r in rules if not r.enabled)
        no_log    = sum(1 for r in rules if not r.logging)
        allow_any = sum(1 for r in rules if r.is_allow and (r.src_any or r.dst_any))
        stale     = sum(1 for r in rules if r.is_stale)
        inet_exp  = sum(1 for r in rules
                        if r.is_allow and any(TI.is_internet(z) for z in r.src_zones))
        total_score = sum(r.risk_score for r in rules)
        c,h,m,l = counts[RC.CRITICAL],counts[RC.HIGH],counts[RC.MEDIUM],counts[RC.LOW]
        if c>=3 or paths:       risk_rating="CRITICAL"
        elif c>=1 or h>=5:      risk_rating="HIGH"
        elif m>=10 or h>=2:     risk_rating="MEDIUM"
        elif l>=5:              risk_rating="LOW"
        else:                   risk_rating="ACCEPTABLE"
        triage = {
            "fix": [r for r in rules if r.risk_level in (RC.CRITICAL,RC.HIGH)],
            "ok":  [r for r in rules if r.risk_level in (RC.MEDIUM,RC.LOW)],
            "good":[r for r in rules if r.risk_level==RC.INFO],
        }
        return {
            "total":total_findings and len(rules), "counts":counts,
            "total":len(rules), "total_score":total_score,
            "total_findings":total_findings, "disabled":disabled,
            "no_log":no_log, "allow_any":allow_any, "stale":stale,
            "internet_exposed":inet_exp, "attack_paths":len(paths),
            "risk_rating":risk_rating,
            "tier1":len(triage["fix"]), "tier2":len(triage["ok"]), "tier3":len(triage["good"]),
            "triage":triage,
        }


class PolicyOptimizer:
    def __init__(self, rules: List[Rule]): self.rules=rules

    def report(self) -> Dict[str,Any]:
        return {
            "rule_order_issues":  self._order(),
            "consolidation_ops":  self._consolidate(),
            "cleanup_candidates": self._cleanup(),
            "complexity_score":   self._complexity(),
        }

    def _order(self) -> List[str]:
        issues=[]; first_aa=None
        for i,r in enumerate(self.rules):
            if r.is_allow and r.src_any and r.dst_any and r.svc_any:
                if first_aa is None:
                    first_aa=i; issues.append(
                    f"Rule #{i+1} ('{r.name}'): Allow-all found. All subsequent rules are unreachable.")
            if r.is_deny and first_aa is not None and i>first_aa:
                issues.append(f"Rule #{i+1} ('{r.name}'): Deny rule after allow-all at #{first_aa+1} — will never match.")
        return issues

    def _consolidate(self) -> List[str]:
        ops=[]; groups: Dict[Tuple,List[int]] = defaultdict(list)
        for i,r in enumerate(self.rules):
            if r.is_allow:
                groups[(tuple(_ns(r.dst_addrs)), tuple(_ns(r.services)), r.action.lower())].append(i)
        for k,idxs in groups.items():
            if len(idxs)>2:
                names = ", ".join(f"#{i+1}" for i in idxs[:5])
                ops.append(f"Rules {names} share destination+service. Consolidate into one rule with a source group.")
        return ops[:10]

    def _cleanup(self) -> List[str]:
        out=[]
        for i,r in enumerate(self.rules):
            if not r.enabled: out.append(f"Rule #{i+1} ('{r.name}'): DISABLED — review for deletion.")
            elif r.is_stale:  out.append(f"Rule #{i+1} ('{r.name}'): STALE (0 hits) — verify and remove.")
        return out

    def _complexity(self) -> Dict[str,Any]:
        n=len(self.rules)
        if not n: return {"score":0,"rating":"N/A","disabled_pct":0,"stale_pct":0,"any_pct":0}
        dp = sum(1 for r in self.rules if not r.enabled)/n*100
        sp = sum(1 for r in self.rules if r.is_stale)/n*100
        ap = sum(1 for r in self.rules if r.src_any or r.dst_any)/n*100
        score = int(dp*0.2 + sp*0.3 + ap*0.5)
        if score>=70:   rating="Very High — Immediate Cleanup Required"
        elif score>=50: rating="High — Schedule Cleanup Sprint"
        elif score>=30: rating="Moderate — Quarterly Cleanup Recommended"
        elif score>=10: rating="Low — Annual Maintenance Sufficient"
        else:           rating="Minimal — Well-Maintained Policy"
        return {"score":score,"rating":rating,
                "disabled_pct":round(dp,1),"stale_pct":round(sp,1),"any_pct":round(ap,1)}

# ─────────────────────────────────────────────────────────────────────────────
# Section 12 — XLSX Report
# ─────────────────────────────────────────────────────────────────────────────
class XLSXReport:
    def __init__(self, result: AuditResult):
        self.R=result; self.wb=openpyxl.Workbook()
        self.now=datetime.now().strftime("%Y-%m-%d  %H:%M:%S")

    def build(self, path: str):
        info("Generating XLSX…")
        self._exec(); self._triage(); self._full(); self._findings()
        self._attack_paths(); self._optimization()
        self.wb.save(path); ok(f"XLSX → {path}")

    # ── style helpers ─────────────────────────────────────────────────────────
    @staticmethod
    def _fill(h): return PatternFill("solid", fgColor=h)
    @staticmethod
    def _font(bold=False,sz=10,color="1A1A2E",name="Calibri",italic=False):
        return Font(name=name,bold=bold,italic=italic,size=sz,color=color)
    @staticmethod
    def _aln(h="left",v="center",wrap=True): return Alignment(horizontal=h,vertical=v,wrap_text=wrap)
    @staticmethod
    def _bdr(c=RC.XL["BORDER"],s="thin"): s2=Side(style=s,color=c); return Border(left=s2,right=s2,top=s2,bottom=s2)

    def _hdr(self,ws,row,col,val,bg=RC.XL["NAVY"],fg="FFFFFF",sz=9,bold=True):
        c=ws.cell(row=row,column=col,value=val)
        c.font=self._font(bold=bold,sz=sz,color=fg); c.fill=self._fill(bg)
        c.alignment=self._aln("center","center",False); c.border=self._bdr()

    def _cell(self,ws,row,col,val,bg=RC.XL["EVEN"],fg="1A1A2E",sz=9,bold=False,h="left"):
        c=ws.cell(row=row,column=col,value=val)
        c.font=self._font(bold=bold,sz=sz,color=fg); c.fill=self._fill(bg)
        c.alignment=self._aln(h,"center",True); c.border=self._bdr()

    def _badge(self,ws,row,col,risk):
        fg="222222" if risk==RC.MEDIUM else "FFFFFF"
        c=ws.cell(row=row,column=col,value=risk)
        c.font=self._font(bold=True,sz=9,color=fg); c.fill=self._fill(RC.XL.get(risk,RC.XL[RC.INFO]))
        c.alignment=self._aln("center","center",False); c.border=self._bdr()

    def _banner(self,ws,row,cs,ce,text,bg,fg="FFFFFF",sz=16,h=40):
        ws.merge_cells(f"{get_column_letter(cs)}{row}:{get_column_letter(ce)}{row}")
        c=ws.cell(row=row,column=cs,value=text)
        c.font=self._font(bold=True,sz=sz,color=fg); c.fill=self._fill(bg)
        c.alignment=self._aln("center","center",False); ws.row_dimensions[row].height=h

    def _ws(self,title):
        ws=self.wb.create_sheet(title); ws.sheet_view.showGridLines=False; ws.sheet_view.zoomScale=90
        return ws

    # ── Sheet 1: Exec Summary ─────────────────────────────────────────────────
    def _exec(self):
        ws=self.wb.active; ws.title="Executive Summary"
        ws.sheet_view.showGridLines=False; ws.sheet_view.zoomScale=90
        s=self.R.summary; n=10
        for ci,w in enumerate([2,34,18,18,18,18,18,18,18,18],1):
            ws.column_dimensions[get_column_letter(ci)].width=w
        self._banner(ws,2,2,n,"FW-AUDIT v5.0  ·  ENTERPRISE FIREWALL AUDIT REPORT",RC.XL["NAVY"],sz=18)
        self._banner(ws,3,2,n,
            f"Platform: {self.R.fw_type}   |   Device: {self.R.device_name}   |   "
            f"Generated: {self.now}   |   Business Risk: {s['risk_rating']}",
            RC.XL["NAVY2"],sz=9,h=20)
        self._banner(ws,5,2,n,"RISK SCORECARD",RC.XL["NAVY2"],sz=10,h=20)
        cards=[
            (RC.CRITICAL,s["counts"][RC.CRITICAL],RC.XL[RC.CRITICAL],"FFFFFF"),
            (RC.HIGH,s["counts"][RC.HIGH],RC.XL[RC.HIGH],"FFFFFF"),
            (RC.MEDIUM,s["counts"][RC.MEDIUM],RC.XL[RC.MEDIUM],"222222"),
            (RC.LOW,s["counts"][RC.LOW],RC.XL[RC.LOW],"FFFFFF"),
            (RC.INFO,s["counts"][RC.INFO],RC.XL[RC.INFO],"FFFFFF"),
            ("NEEDS FIX",s["tier1"],RC.XL["FIX_H"],"FFFFFF"),
            ("ACCEPTABLE",s["tier2"],RC.XL["OK_H"],"FFFFFF"),
            ("COMPLIANT",s["tier3"],RC.XL["GOOD_H"],"FFFFFF"),
        ]
        for ci,(lbl,cnt,bg,fg) in enumerate(cards[:5]):
            col=3+ci; ws.row_dimensions[6].height=18; ws.row_dimensions[7].height=36
            self._hdr(ws,6,col,lbl,bg=bg,fg=fg,sz=8)
            c=ws.cell(row=7,column=col,value=cnt)
            c.font=self._font(bold=True,sz=20,color=bg); c.fill=self._fill("FFFFFF")
            c.alignment=self._aln("center","center",False); c.border=self._bdr()
        for ci,(lbl,cnt,bg,fg) in enumerate(cards[5:8]):
            cs=3+ci*2; ce=cs+1
            ws.merge_cells(f"{get_column_letter(cs)}9:{get_column_letter(ce)}9")
            ws.merge_cells(f"{get_column_letter(cs)}10:{get_column_letter(ce)}10")
            self._hdr(ws,9,cs,lbl,bg=bg,fg=fg,sz=8)
            c=ws.cell(row=10,column=cs,value=cnt)
            c.font=self._font(bold=True,sz=20,color=bg); c.fill=self._fill("FFFFFF")
            c.alignment=self._aln("center","center",False); c.border=self._bdr()
            ws.row_dimensions[9].height=18; ws.row_dimensions[10].height=36
        # Metrics
        row=13
        self._banner(ws,12,2,5,"DETAILED METRICS",RC.XL["NAVY2"],sz=10,h=18)
        metrics=[
            ("Metric","Value"),("Total Rules",s["total"]),("Total Findings",s["total_findings"]),
            ("Risk Score",s["total_score"]),("Business Risk Rating",s["risk_rating"]),("",""),
            ("Critical",s["counts"][RC.CRITICAL]),("High",s["counts"][RC.HIGH]),
            ("Medium",s["counts"][RC.MEDIUM]),("Low",s["counts"][RC.LOW]),
            ("Informational",s["counts"][RC.INFO]),("",""),
            ("Tier 1 — Needs Fixing",s["tier1"]),("Tier 2 — Acceptable",s["tier2"]),
            ("Tier 3 — Compliant",s["tier3"]),("",""),
            ("Disabled Rules",s["disabled"]),("Allow w/o Logging",s["no_log"]),
            ("ANY Src/Dst Rules",s["allow_any"]),("Stale Rules",s["stale"]),
            ("Internet-Exposed",s["internet_exposed"]),("Attack Chains",s["attack_paths"]),
        ]
        for ri,(m,v) in enumerate(metrics):
            r=row+ri; ws.row_dimensions[r].height=18
            is_h=(m=="Metric"); blank=(m=="")
            bg=RC.XL["NAVY"] if is_h else (RC.XL["ODD"] if ri%2==0 else RC.XL["EVEN"])
            fg="FFFFFF" if is_h else "1A1A2E"
            cm_=ws.cell(row=r,column=2,value=m); cv_=ws.cell(row=r,column=3,value=v)
            for c in(cm_,cv_):
                c.font=self._font(bold=is_h,sz=9,color=fg); c.fill=self._fill(bg); c.border=self._bdr()
            cm_.alignment=self._aln("left","center",False); cv_.alignment=self._aln("center","center",False)
            if not is_h and not blank:
                for rk in RC.ORDER:
                    if str(m).startswith(rk):
                        fg2="222222" if rk==RC.MEDIUM else "FFFFFF"
                        cv_.font=self._font(bold=True,sz=9,color=fg2); cv_.fill=self._fill(RC.XL[rk]); break
        # Chart
        cr=row+len(metrics)+2
        for ri,lvl in enumerate(RC.ORDER):
            ws.cell(row=cr+ri,column=6,value=lvl); ws.cell(row=cr+ri,column=7,value=s["counts"][lvl])
        bar=BarChart(); bar.type="bar"; bar.title="Risk Distribution"; bar.width=14; bar.height=9
        bar.add_data(Reference(ws,min_col=7,min_row=cr,max_row=cr+len(RC.ORDER)-1))
        bar.set_categories(Reference(ws,min_col=6,min_row=cr,max_row=cr+len(RC.ORDER)-1))
        ws.add_chart(bar,f"E{row+2}")
        # Compliance note
        nr=row+len(metrics)+1
        ws.merge_cells(f"B{nr}:J{nr}")
        nc=ws.cell(row=nr,column=2,value="Compliance: NIST SP 800-41 · PCI-DSS Req 1 · ISO/IEC 27001:2022 A.13 · CIS Controls v8 · MITRE ATT&CK")
        nc.font=self._font(sz=8,color="555555"); nc.alignment=self._aln("left","center",True)
        ws.row_dimensions[nr].height=24

    # ── Sheet 2: Triage ───────────────────────────────────────────────────────
    def _triage(self):
        ws=self._ws("Rule Triage"); s=self.R.summary
        T=[ ("#",5),("Rule Name",30),("Zone Src→Dst",22),("Source",22),("Destination",22),
            ("Service",18),("Action",10),("Risk",14),("Score",8),
            ("Primary Issue",55),("Compliance",40),("Priority",16) ]
        for ci,(n,w) in enumerate(T,1): ws.column_dimensions[get_column_letter(ci)].width=w
        nc=len(T)
        self._banner(ws,2,1,nc,"RULE TRIAGE WORKBOOK — FW-AUDIT v5.0",RC.XL["NAVY"])
        self._banner(ws,3,1,nc,
            f"Platform: {self.R.fw_type}   |   {self.now}   |   "
            "TIER 1: NEEDS FIXING · TIER 2: ACCEPTABLE · TIER 3: COMPLIANT",
            RC.XL["NAVY2"],sz=9,h=18)
        thick=self._bdr(RC.XL["STEEL"],"medium"); thin=self._bdr()
        TDEFS=[
            ("🔴  TIER 1 — NEEDS IMMEDIATE FIXING  (Critical & High)",
             RC.XL["FIX_H"],"FFFFFF",s["triage"]["fix"],"IMMEDIATE",RC.XL["FIX_BG"]),
            ("🟡  TIER 2 — ACCEPTABLE / MONITOR  (Medium & Low)",
             RC.XL["OK_H"],"222222",s["triage"]["ok"],"SCHEDULED",RC.XL["OK_BG"]),
            ("🟢  TIER 3 — COMPLIANT  (No Significant Issues)",
             RC.XL["GOOD_H"],"FFFFFF",s["triage"]["good"],"NO ACTION",RC.XL["GOOD_BG"]),
        ]
        cur=5
        for title,hbg,hfg,rsub,pri,rbg in TDEFS:
            ws.row_dimensions[cur].height=8; cur+=1
            ws.merge_cells(f"A{cur}:{get_column_letter(nc)}{cur}")
            tc=ws.cell(row=cur,column=1,value=f"  {title}  ({len(rsub)} rules)")
            tc.font=self._font(bold=True,sz=13,color=hfg); tc.fill=self._fill(hbg)
            tc.alignment=self._aln("left","center",False); tc.border=thick
            ws.row_dimensions[cur].height=30; cur+=1
            if not rsub:
                ws.merge_cells(f"A{cur}:{get_column_letter(nc)}{cur}")
                ec=ws.cell(row=cur,column=1,value="   ✔  No rules in this category.")
                ec.font=self._font(sz=9,color="555555"); ec.fill=self._fill("FAFAFA")
                ec.alignment=self._aln("left","center",False); ec.border=thin
                ws.row_dimensions[cur].height=20; cur+=2; continue
            for ci,(n,_) in enumerate(T,1): self._hdr(ws,cur,ci,n,bg=hbg,fg=hfg,sz=9)
            ws.row_dimensions[cur].height=20; cur+=1
            for ri,r in enumerate(rsub):
                ws.row_dimensions[cur].height=56
                bg=RC.XL["ODD"] if ri%2==0 else RC.XL["EVEN"]
                top=(max(r.findings,key=lambda f:RC.WEIGHT.get(f.severity,0)) if r.findings else None)
                zs=f"{_fmt(r.src_zones,2)} → {_fmt(r.dst_zones,2)}"
                vals=[ri+1,r.name,zs,_fmt(r.src_addrs),_fmt(r.dst_addrs),_fmt(r.services),
                      r.action.upper(),r.risk_level,r.risk_score,
                      top.title if top else "",top.compliance if top else "",pri]
                for ci,v in enumerate(vals,1):
                    self._cell(ws,cur,ci,v,bg=bg,sz=9)
                    if ci==7:
                        ws.cell(row=cur,column=ci).font=self._font(bold=True,sz=9,
                            color=RC.XL["ALLOW"] if v.lower() in ("allow","accept","permit") else RC.XL["DENY"])
                    elif ci==8: self._badge(ws,cur,ci,r.risk_level)
                    elif ci==12:
                        c=ws.cell(row=cur,column=ci)
                        c.font=self._font(bold=True,sz=9,color=hfg); c.fill=self._fill(rbg)
                        c.alignment=self._aln("center","center",False)
                cur+=1
            cur+=1
        ws.freeze_panes="A5"

    # ── Sheet 3: Full Rule Analysis ───────────────────────────────────────────
    def _full(self):
        ws=self._ws("Full Rule Analysis"); ws.freeze_panes="A3"
        C=[("#",5),("Rule Name",28),("From",14),("To",14),("Source",22),("Destination",22),
           ("Service",16),("App",16),("Action",10),("Log",8),("En",8),
           ("Risk",13),("Score",9),("Hits",10),("Issues",65),("Desc",32)]
        for ci,(n,w) in enumerate(C,1): ws.column_dimensions[get_column_letter(ci)].width=w
        self._banner(ws,1,1,len(C),"FULL RULE ANALYSIS — ALL RULES",RC.XL["NAVY"],h=36)
        for ci,(n,_) in enumerate(C,1): self._hdr(ws,2,ci,n,bg=RC.XL["NAVY3"])
        ws.row_dimensions[2].height=22
        for ri,r in enumerate(self.R.rules):
            rn=ri+3; bg=RC.XL["ODD"] if ri%2==0 else RC.XL["EVEN"]
            ws.row_dimensions[rn].height=58
            issues=" | ".join(f"[{f.severity[0]}]{f.title}" for f in r.findings[:5])
            hit=str(r.hit_count) if r.hit_count>=0 else "N/A"
            vals=[ri+1,r.name,_fmt(r.src_zones),_fmt(r.dst_zones),_fmt(r.src_addrs),
                  _fmt(r.dst_addrs),_fmt(r.services),_fmt(r.applications),r.action.upper(),
                  "✔" if r.logging else "✗","✔" if r.enabled else "✗",
                  r.risk_level,r.risk_score,hit,issues,r.description or "—"]
            for ci,v in enumerate(vals,1):
                self._cell(ws,rn,ci,v,bg=bg,sz=9)
                if ci==9:
                    ws.cell(row=rn,column=ci).font=self._font(bold=True,sz=9,
                        color=RC.XL["ALLOW"] if str(v).lower() in ("allow","accept","permit") else RC.XL["DENY"])
                elif ci==12: self._badge(ws,rn,ci,r.risk_level)
                elif ci in(10,11):
                    c=ws.cell(row=rn,column=ci)
                    c.font=self._font(bold=True,sz=11,color=RC.XL["ALLOW"] if v=="✔" else "9E9E9E")
                    c.alignment=self._aln("center","center",False)

    # ── Sheet 4: Findings ─────────────────────────────────────────────────────
    def _findings(self):
        ws=self._ws("Detailed Findings"); ws.freeze_panes="A3"
        C=[("#",5),("Rule",28),("Rule Risk",14),("Fnd#",8),("Sev",13),
           ("Title",50),("Detail",65),("Recommendation",72),("Compliance",55),("MITRE",15)]
        for ci,(n,w) in enumerate(C,1): ws.column_dimensions[get_column_letter(ci)].width=w
        self._banner(ws,1,1,len(C),"DETAILED FINDINGS & RECOMMENDATIONS",RC.XL["NAVY"],h=36)
        for ci,(n,_) in enumerate(C,1): self._hdr(ws,2,ci,n,bg=RC.XL["NAVY3"])
        ws.row_dimensions[2].height=22
        fn=1; rn=3
        for r in self.R.rules:
            rk=r.risk_level
            for fi,f in enumerate(r.findings,1):
                bg=RC.XL["ODD"] if fn%2==0 else RC.XL["EVEN"]
                ws.row_dimensions[rn].height=58
                for ci,v in enumerate([fn,r.name,rk,fi,f.severity,f.title,f.detail,f.recommendation,f.compliance,f.mitre],1):
                    self._cell(ws,rn,ci,v,bg=bg,sz=9)
                    if ci==3: self._badge(ws,rn,ci,rk)
                    elif ci==5: self._badge(ws,rn,ci,f.severity)
                fn+=1; rn+=1

    # ── Sheet 5: Attack Paths ─────────────────────────────────────────────────
    def _attack_paths(self):
        ws=self._ws("Attack Paths")
        for ci,w in [(1,5),(2,50),(3,20),(4,65),(5,40)]:
            ws.column_dimensions[get_column_letter(ci)].width=w
        self._banner(ws,2,1,5,"ATTACK PATH SIMULATION RESULTS",RC.XL["NAVY"],h=36)
        if not self.R.attack_paths:
            ws.merge_cells("A4:E4")
            c=ws.cell(row=4,column=1,value="✅  No complete attack chains discovered.")
            c.font=self._font(bold=True,sz=11,color=RC.XL["GOOD_H"]); c.fill=self._fill(RC.XL["GOOD_BG"]); return
        self._banner(ws,4,1,5,f"⚠  {len(self.R.attack_paths)} Attack Chain(s) Discovered",RC.XL["FIX_H"],h=24)
        for ci,hd in enumerate(["#","Attack Chain","Risk","Description","MITRE Chain"],1):
            self._hdr(ws,5,ci,hd,bg=RC.XL["NAVY3"])
        for ri,p in enumerate(self.R.attack_paths):
            rn=6+ri; bg=RC.XL["FIX_BG"] if p.risk==RC.CRITICAL else RC.XL["OK_BG"]
            ws.row_dimensions[rn].height=52
            for ci,v in enumerate([ri+1," → ".join(p.chain),p.risk,p.description," → ".join(p.mitre_chain)],1):
                self._cell(ws,rn,ci,v,bg=bg,sz=9)
                if ci==3: self._badge(ws,rn,ci,p.risk)

    # ── Sheet 6: Optimization ─────────────────────────────────────────────────
    def _optimization(self):
        ws=self._ws("Policy Optimization")
        for ci,w in [(1,5),(2,25),(3,100)]: ws.column_dimensions[get_column_letter(ci)].width=w
        self._banner(ws,2,1,3,"POLICY OPTIMIZATION REPORT (AlgoSec-style)",RC.XL["NAVY"])
        opt=self.R.optimization; compl=opt["complexity_score"]; row=4
        for sect,key in [
            ("Policy Complexity","complexity_score"),
            ("Rule Ordering Issues","rule_order_issues"),
            ("Consolidation Opportunities","consolidation_ops"),
            ("Cleanup Candidates","cleanup_candidates"),
        ]:
            self._banner(ws,row,1,3,sect,RC.XL["NAVY2"],h=20); row+=1
            items=opt.get(key,{})
            if key=="complexity_score":
                items=[f"Score:{compl['score']} | {compl['rating']} | "
                       f"Disabled:{compl['disabled_pct']}% Stale:{compl['stale_pct']}% Any:{compl['any_pct']}%"]
            elif not isinstance(items,list): items=[str(items)]
            if not items: items=["None identified."]
            for item in items:
                bg=RC.XL["ODD"] if row%2==0 else RC.XL["EVEN"]
                ws.row_dimensions[row].height=22
                self._cell(ws,row,2,"",bg=bg,sz=9); self._cell(ws,row,3,item,bg=bg,sz=9); row+=1
            # Per-rule hints
            if key=="cleanup_candidates":
                all_hints=[f"[{r.name}] {h}" for r in self.R.rules for h in r.opt_hints]
                if all_hints:
                    self._banner(ws,row,1,3,"Per-Rule Optimization Hints",RC.XL["NAVY2"],h=18); row+=1
                    for h in all_hints[:50]:
                        bg=RC.XL["ODD"] if row%2==0 else RC.XL["EVEN"]
                        ws.row_dimensions[row].height=20
                        self._cell(ws,row,2,"",bg=bg,sz=9); self._cell(ws,row,3,h,bg=bg,sz=9); row+=1
            row+=1

# ─────────────────────────────────────────────────────────────────────────────
# Section 13 — PDF Report
# ─────────────────────────────────────────────────────────────────────────────
class _PdfCanvas(rl_canvas.Canvas):
    def __init__(self,*a,**kw): rl_canvas.Canvas.__init__(self,*a,**kw); self._st=[]
    def showPage(self): self._st.append(dict(self.__dict__)); self._startPage()
    def save(self):
        n=len(self._st)
        for st in self._st:
            self.__dict__.update(st); self._footer(n); rl_canvas.Canvas.showPage(self)
        rl_canvas.Canvas.save(self)
    def _footer(self,n):
        w,_=self._pagesize; self.saveState()
        self.setStrokeColor(rlc.HexColor("#CFD8DC")); self.setLineWidth(0.4)
        self.line(1.8*cm,1.3*cm,w-1.8*cm,1.3*cm)
        self.setFont("Helvetica",6.5); self.setFillColor(rlc.HexColor("#90A4AE"))
        self.drawString(1.8*cm,0.85*cm,"CONFIDENTIAL — FW-AUDIT Enterprise Firewall Audit v5.0")
        self.drawRightString(w-1.8*cm,0.85*cm,f"Page {self._pageNumber} of {n}")
        self.restoreState()


class PDFReport:
    def __init__(self, result: AuditResult):
        self.R=result; self.now=datetime.now().strftime("%d %B %Y — %H:%M:%S")
        self.PG=landscape(A4); self.W,self.H=self.PG; self.M=1.8*cm
        SS=getSampleStyleSheet()
        def ps(n,**kw): return ParagraphStyle(n,parent=SS[kw.pop("parent","Normal")],**kw)
        self.S={
            "T": ps("T",fontSize=24,fontName="Helvetica-Bold",textColor=rlc.white,alignment=TA_CENTER,leading=30),
            "S": ps("S",fontSize=10,fontName="Helvetica",textColor=rlc.HexColor("#B0BEC5"),alignment=TA_CENTER,leading=15),
            "H": ps("H",fontSize=13,fontName="Helvetica-Bold",textColor=RC.PDF["NAVY"],spaceBefore=8,spaceAfter=3),
            "h": ps("h",fontSize=10,fontName="Helvetica-Bold",textColor=RC.PDF["NAVY2"],spaceBefore=4,spaceAfter=2),
            "B": ps("B",fontSize=11,fontName="Helvetica-Bold",textColor=rlc.white),
            "c": ps("c",fontSize=7,fontName="Helvetica",leading=9.5,textColor=rlc.HexColor("#1A1A2E")),
            "cb":ps("cb",fontSize=7,fontName="Helvetica-Bold",leading=9.5,textColor=rlc.HexColor("#1A1A2E")),
            "cs":ps("cs",fontSize=6.5,fontName="Helvetica",leading=9,textColor=rlc.HexColor("#37474F")),
            "N": ps("N",fontSize=7.5,fontName="Helvetica-Oblique",textColor=rlc.HexColor("#546E7A"),alignment=TA_JUSTIFY),
            "E": ps("E",fontSize=8.5,fontName="Helvetica",leading=13,alignment=TA_JUSTIFY,spaceAfter=4,textColor=rlc.HexColor("#212121")),
            "F": ps("F",fontSize=6,fontName="Helvetica",textColor=rlc.HexColor("#90A4AE"),alignment=TA_CENTER),
        }

    def P(self,t,s="c"): return Paragraph(str(t),self.S[s])

    def build(self, path: str):
        info("Generating PDF…")
        doc=SimpleDocTemplate(path,pagesize=self.PG,
            leftMargin=self.M,rightMargin=self.M,topMargin=2*cm,bottomMargin=2*cm,
            title="FW-AUDIT Enterprise Firewall Audit v5.0",
            author="FW-AUDIT v5.0",subject=f"Firewall Audit — {self.R.fw_type}")
        st=[]
        self._cover(st); st.append(PageBreak())
        self._exec(st);   st.append(PageBreak())
        self._triage(st); st.append(PageBreak())
        self._attack(st); st.append(PageBreak())
        self._rules(st);  st.append(PageBreak())
        self._findings(st);st.append(PageBreak())
        self._optim(st)
        self._disc(st)
        doc.build(st,canvasmaker=_PdfCanvas)
        ok(f"PDF  → {path}")

    def _tblst(self,rows,cols,rpt=1,extra=None):
        base=[
            ("BACKGROUND",(0,0),(-1,0),RC.PDF["NAVY3"]),("TEXTCOLOR",(0,0),(-1,0),rlc.white),
            ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),("FONTSIZE",(0,0),(-1,-1),7),
            ("GRID",(0,0),(-1,-1),0.25,rlc.HexColor("#D0D7DE")),
            ("ROWBACKGROUNDS",(0,1),(-1,-1),[rlc.HexColor("#F5F7FA"),rlc.white]),
            ("VALIGN",(0,0),(-1,-1),"TOP"),
            ("LEFTPADDING",(0,0),(-1,-1),4),("RIGHTPADDING",(0,0),(-1,-1),4),
            ("TOPPADDING",(0,0),(-1,-1),4),("BOTTOMPADDING",(0,0),(-1,-1),4),
        ]
        if extra: base.extend(extra)
        t=Table(rows,colWidths=cols,repeatRows=rpt); t.setStyle(TableStyle(base)); return t

    def _cover(self,st):
        cw=self.W-2*self.M; ch=10*cm
        d=Drawing(cw,ch)
        d.add(Rect(0,0,cw,ch,fillColor=RC.PDF["NAVY"],strokeColor=None))
        d.add(Rect(0,ch-0.2*cm,cw,0.2*cm,fillColor=RC.PDF[RC.CRITICAL],strokeColor=None))
        d.add(Rect(0,0,0.5*cm,ch,fillColor=RC.PDF[RC.CRITICAL],strokeColor=None))
        st.append(Spacer(1,0.8*cm)); st.append(d); st.append(Spacer(1,-ch+1.5*cm))
        st.append(self.P("FW-AUDIT  ·  ENTERPRISE FIREWALL AUDIT","T"))
        st.append(Spacer(1,0.3*cm))
        for txt in [f"v5.0  ·  {self.R.fw_type}",f"Device: {self.R.device_name}",f"Date: {self.now}"]:
            st.append(self.P(txt,"S"))
        st.append(Spacer(1,3.0*cm))
        s=self.R.summary; KW=(self.W-2*self.M)/5
        kpi=[[self.P(f"<b>{s['counts'][k]}</b><br/>{k.upper()}","S") for k in RC.ORDER]]
        kpit=Table(kpi,colWidths=[KW]*5,rowHeights=[1.4*cm])
        kpit.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(0,0),RC.PDF[RC.CRITICAL]),("BACKGROUND",(1,0),(1,0),RC.PDF[RC.HIGH]),
            ("BACKGROUND",(2,0),(2,0),RC.PDF[RC.MEDIUM]),("BACKGROUND",(3,0),(3,0),RC.PDF[RC.LOW]),
            ("BACKGROUND",(4,0),(4,0),RC.PDF["NAVY2"]),("TEXTCOLOR",(0,0),(-1,-1),rlc.white),
            ("ALIGN",(0,0),(-1,-1),"CENTER"),("VALIGN",(0,0),(-1,-1),"MIDDLE"),
            ("FONTNAME",(0,0),(-1,-1),"Helvetica-Bold"),("FONTSIZE",(0,0),(-1,-1),8),
        ]))
        st.append(kpit)

    def _exec(self,st):
        s=self.R.summary
        st.append(self.P("1.  Executive Summary","H"))
        st.append(HRFlowable(width="100%",thickness=2,color=RC.PDF["NAVY"],spaceAfter=6))
        # Posture
        rr=s["risk_rating"]
        pc={"CRITICAL":RC.PDF[RC.CRITICAL],"HIGH":RC.PDF[RC.HIGH],"MEDIUM":RC.PDF[RC.MEDIUM],
            "LOW":RC.PDF[RC.LOW],"ACCEPTABLE":RC.PDF[RC.INFO]}.get(rr,RC.PDF[RC.INFO])
        pt=Table([[self.P(f"  BUSINESS RISK RATING: {rr}","B")]],
                 colWidths=[self.W-2*self.M],rowHeights=[0.75*cm])
        pt.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),pc),("LEFTPADDING",(0,0),(-1,-1),12),
                                 ("VALIGN",(0,0),(-1,-1),"MIDDLE")]))
        st.append(pt); st.append(Spacer(1,0.3*cm))
        c=s["counts"]
        st.append(self.P(
            f"Audit of <b>{self.R.fw_type}</b> device '<b>{self.R.device_name}</b>'. "
            f"<b>{s['total']}</b> rules, <b>{s['total_findings']}</b> findings. "
            f"<b>{c[RC.CRITICAL]}</b> Critical / <b>{c[RC.HIGH]}</b> High / "
            f"<b>{c[RC.MEDIUM]}</b> Medium / <b>{c[RC.LOW]}</b> Low. "
            f"<b>{s['attack_paths']}</b> attack chain(s). Risk score: <b>{s['total_score']}</b>.","E"))
        st.append(self.P(
            "Mapped to NIST SP 800-41, PCI-DSS Req 1, ISO/IEC 27001:2022 A.13, "
            "CIS Controls v8, MITRE ATT&CK Framework.","E"))
        st.append(Spacer(1,0.3*cm))
        # Tier pills
        cw3=(self.W-2*self.M)/3
        trow=[]
        for tt,tc,tb,tfg in [
            (f"TIER 1 — NEEDS FIXING\n{s['tier1']} rules",RC.PDF[RC.CRITICAL],RC.PDF[RC.CRITICAL],rlc.white),
            (f"TIER 2 — ACCEPTABLE\n{s['tier2']} rules",RC.PDF[RC.MEDIUM],RC.PDF[RC.MEDIUM],rlc.HexColor("#222")),
            (f"TIER 3 — COMPLIANT\n{s['tier3']} rules",RC.PDF[RC.LOW],RC.PDF[RC.LOW],rlc.white),
        ]:
            inn=Table([[self.P(f"<b>{tt}</b>","B")]],colWidths=[cw3-0.4*cm],rowHeights=[0.9*cm])
            inn.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),tc),("TEXTCOLOR",(0,0),(-1,-1),tfg),
                                      ("LEFTPADDING",(0,0),(-1,-1),12),("VALIGN",(0,0),(-1,-1),"MIDDLE")]))
            trow.append(inn)
        st.append(Table([trow],colWidths=[cw3]*3,
                        style=TableStyle([("LEFTPADDING",(0,0),(-1,-1),0),("RIGHTPADDING",(0,0),(-1,-1),0)])))
        st.append(Spacer(1,0.4*cm))
        # Stats table
        lw=8*cm; rw=self.W-2*self.M-lw-0.5*cm
        sr=[
            [self.P("Metric","cb"),self.P("Value","cb")],
            ["Total Rules",s["total"]],["Total Findings",s["total_findings"]],
            ["Risk Score",s["total_score"]],["Risk Rating",s["risk_rating"]],
            [f"C/H/M/L",f"{c[RC.CRITICAL]}/{c[RC.HIGH]}/{c[RC.MEDIUM]}/{c[RC.LOW]}"],
            ["Disabled",s["disabled"]],["No Logging",s["no_log"]],
            ["ANY Scope",s["allow_any"]],["Stale",s["stale"]],
            ["Internet-Exposed",s["internet_exposed"]],["Attack Chains",s["attack_paths"]],
        ]
        ss=[
            ("BACKGROUND",(0,0),(-1,0),RC.PDF["NAVY"]),("TEXTCOLOR",(0,0),(-1,0),rlc.white),
            ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),("FONTSIZE",(0,0),(-1,-1),7.5),
            ("GRID",(0,0),(-1,-1),0.3,rlc.HexColor("#CFD8DC")),
            ("ROWBACKGROUNDS",(0,1),(-1,-1),[rlc.HexColor("#F5F7FA"),rlc.white]),
            ("LEFTPADDING",(0,0),(-1,-1),6),("RIGHTPADDING",(0,0),(-1,-1),6),
            ("TOPPADDING",(0,0),(-1,-1),4),("BOTTOMPADDING",(0,0),(-1,-1),4),
            ("ALIGN",(1,0),(1,-1),"CENTER"),
        ]
        stbl=Table(sr,colWidths=[6*cm,2*cm]); stbl.setStyle(TableStyle(ss))
        lr=[]
        for lvl in RC.ORDER:
            fg=rlc.HexColor("#222") if lvl==RC.MEDIUM else rlc.white
            pill=Table([[self.P(f"  {lvl.upper()}","cb")]],colWidths=[3*cm],rowHeights=[0.52*cm],
                       style=TableStyle([("BACKGROUND",(0,0),(-1,-1),RC.PDF[lvl]),("TEXTCOLOR",(0,0),(-1,-1),fg),
                                         ("FONTSIZE",(0,0),(-1,-1),7.5),("VALIGN",(0,0),(-1,-1),"MIDDLE"),
                                         ("LEFTPADDING",(0,0),(-1,-1),7),("TOPPADDING",(0,0),(-1,-1),2),
                                         ("BOTTOMPADDING",(0,0),(-1,-1),2)]))
            lr.append([pill,self.P(f"{s['counts'][lvl]} rules")])
        ltbl=Table(lr,colWidths=[3.2*cm,rw-3.2*cm],rowHeights=[0.62*cm]*len(RC.ORDER))
        ltbl.setStyle(TableStyle([("VALIGN",(0,0),(-1,-1),"MIDDLE"),("LEFTPADDING",(0,0),(-1,-1),4),
                                   ("TOPPADDING",(0,0),(-1,-1),4),("BOTTOMPADDING",(0,0),(-1,-1),4)]))
        st.append(Table([[stbl,ltbl]],colWidths=[lw+0.5*cm,rw],
                        style=TableStyle([("VALIGN",(0,0),(-1,-1),"TOP"),
                                          ("LEFTPADDING",(0,0),(-1,-1),0),("RIGHTPADDING",(0,0),(-1,-1),0)])))

    def _triage(self,st):
        s=self.R.summary
        st.append(self.P("2.  Rule Triage — Remediation Workbook","H"))
        st.append(HRFlowable(width="100%",thickness=2,color=RC.PDF["NAVY"],spaceAfter=6))
        st.append(self.P("Three tiers: Tier 1 = immediate; Tier 2 = scheduled; Tier 3 = compliant.","N"))
        st.append(Spacer(1,0.3*cm))
        TDEFS=[
            ("TIER 1 — NEEDS IMMEDIATE FIXING","Critical & High — Fix before next business day.",
             RC.PDF[RC.CRITICAL],s["triage"]["fix"]),
            ("TIER 2 — ACCEPTABLE / MONITOR","Medium & Low — Schedule for next review cycle.",
             RC.PDF[RC.MEDIUM],s["triage"]["ok"]),
            ("TIER 3 — COMPLIANT","No significant issues — continue periodic review.",
             RC.PDF[RC.LOW],s["triage"]["good"]),
        ]
        TH=["#","Rule","Zones","Src","Dst","Svc","Act","Risk","Score","Issue","Compliance"]
        TW=[0.5*cm,4.0*cm,3.2*cm,2.8*cm,2.8*cm,2.2*cm,1.5*cm,1.8*cm,0.8*cm,4.5*cm,4.3*cm]
        for t_title,t_desc,t_col,t_rules in TDEFS:
            bnt=Table([[self.P(f"<b>{t_title}</b>  ({len(t_rules)} rules)","B")]],
                      colWidths=[self.W-2*self.M],rowHeights=[0.85*cm])
            bnt.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),t_col),
                                      ("LEFTPADDING",(0,0),(-1,-1),12),("VALIGN",(0,0),(-1,-1),"MIDDLE")]))
            st.append(KeepTogether([bnt])); st.append(Spacer(1,0.08*cm)); st.append(self.P(t_desc,"N"))
            if not t_rules:
                et=Table([[self.P("  No rules in this category.")]],colWidths=[self.W-2*self.M],rowHeights=[0.55*cm])
                et.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,-1),rlc.HexColor("#FAFAFA")),
                                         ("GRID",(0,0),(-1,-1),0.3,rlc.HexColor("#CFD8DC")),
                                         ("LEFTPADDING",(0,0),(-1,-1),12)]))
                st.append(et); st.append(Spacer(1,0.3*cm)); continue
            td=[[self.P(h,"cb") for h in TH]]
            ext=[]
            for ri,r in enumerate(t_rules):
                top=(max(r.findings,key=lambda f:RC.WEIGHT.get(f.severity,0)) if r.findings else None)
                td.append([self.P(str(ri+1)),self.P(r.name[:40]),
                           self.P(f"{_fmt(r.src_zones,2)}→{_fmt(r.dst_zones,2)}"),
                           self.P(_fmt(r.src_addrs,2)),self.P(_fmt(r.dst_addrs,2)),
                           self.P(_fmt(r.services,2)),self.P(r.action.upper()),
                           self.P(f"<b>{r.risk_level}</b>"),self.P(str(r.risk_score)),
                           self.P(top.title[:90] if top else "","cs"),
                           self.P(top.compliance[:80] if top else "","cs")])
                rc2=RC.PDF.get(r.risk_level,RC.PDF[RC.INFO])
                rfg=rlc.HexColor("#222") if r.risk_level==RC.MEDIUM else rlc.white
                ext+=[ ("BACKGROUND",(7,ri+1),(7,ri+1),rc2),("TEXTCOLOR",(7,ri+1),(7,ri+1),rfg),
                       ("FONTNAME",(7,ri+1),(7,ri+1),"Helvetica-Bold") ]
                av=r.action.lower()
                ac=rlc.HexColor("#1B5E20") if av in ("allow","accept","permit") else rlc.HexColor("#B71C1C")
                ext+=[ ("BACKGROUND",(6,ri+1),(6,ri+1),ac),("TEXTCOLOR",(6,ri+1),(6,ri+1),rlc.white),
                       ("FONTNAME",(6,ri+1),(6,ri+1),"Helvetica-Bold") ]
            st.append(self._tblst(td,TW,1,ext)); st.append(Spacer(1,0.4*cm))

    def _attack(self,st):
        st.append(self.P("3.  Attack Path Simulation","H"))
        st.append(HRFlowable(width="100%",thickness=2,color=RC.PDF["NAVY"],spaceAfter=6))
        st.append(self.P("Graph-based zone reachability traversal across policy. "
                         "Discovers confirmed multi-hop attacker paths.","N"))
        st.append(Spacer(1,0.3*cm))
        if not self.R.attack_paths:
            st.append(self.P("✅  No attack chains discovered. Segmentation appears adequate.","E")); return
        for i,p in enumerate(self.R.attack_paths):
            st.append(self.P(f"Chain #{i+1}: {' → '.join(p.chain)}","h"))
            st.append(self.P(f"<b>Risk:</b> {p.risk}  |  <b>MITRE:</b> {' → '.join(p.mitre_chain)}","c"))
            st.append(self.P(p.description,"cs")); st.append(Spacer(1,0.15*cm))
            if p.rules:
                st.append(self.P(f"Enabling rules ({len(p.rules)}):","cb"))
                for r in p.rules[:5]:
                    st.append(self.P(f"  • '{r.name}' — {r.action.upper()} {_fmt(r.src_addrs,2)} → "
                                     f"{_fmt(r.dst_addrs,2)} svc:{_fmt(r.services,2)}","cs"))
            st.append(Spacer(1,0.25*cm))

    def _rules(self,st):
        st.append(self.P("4.  Full Rule-by-Rule Analysis","H"))
        st.append(HRFlowable(width="100%",thickness=2,color=RC.PDF["NAVY"],spaceAfter=6))
        st.append(self.P("All rules in policy evaluation order with risk level, score, and first-line issue.","N"))
        st.append(Spacer(1,0.25*cm))
        RH=["#","Rule","Src","Dst","Svc","Act","Log","En","Risk","Score"]
        RW=[0.5*cm,5.0*cm,4.0*cm,4.0*cm,2.8*cm,1.6*cm,0.8*cm,0.8*cm,2.0*cm,1.2*cm]
        rd=[[self.P(h,"cb") for h in RH]]
        ext=[]
        for ri,r in enumerate(self.R.rules):
            rd.append([self.P(str(ri+1)),self.P(r.name[:45]),
                       self.P(_fmt(r.src_addrs,3)),self.P(_fmt(r.dst_addrs,3)),
                       self.P(_fmt(r.services,3)),self.P(r.action.upper()),
                       self.P("Y" if r.logging else "N"),self.P("Y" if r.enabled else "N"),
                       self.P(f"<b>{r.risk_level}</b>"),self.P(str(r.risk_score))])
            rc2=RC.PDF.get(r.risk_level,RC.PDF[RC.INFO])
            rfg=rlc.HexColor("#222") if r.risk_level==RC.MEDIUM else rlc.white
            ext+=[ ("BACKGROUND",(8,ri+1),(8,ri+1),rc2),("TEXTCOLOR",(8,ri+1),(8,ri+1),rfg),
                   ("FONTNAME",(8,ri+1),(8,ri+1),"Helvetica-Bold") ]
            av=r.action.lower()
            ac=rlc.HexColor("#1B5E20") if av in ("allow","accept","permit") else rlc.HexColor("#B71C1C")
            ext+=[ ("BACKGROUND",(5,ri+1),(5,ri+1),ac),("TEXTCOLOR",(5,ri+1),(5,ri+1),rlc.white) ]
            lc=rlc.HexColor("#1B5E20") if r.logging else rlc.HexColor("#9E9E9E")
            ec=rlc.HexColor("#1B5E20") if r.enabled else rlc.HexColor("#9E9E9E")
            ext+=[ ("TEXTCOLOR",(6,ri+1),(6,ri+1),lc),("FONTNAME",(6,ri+1),(6,ri+1),"Helvetica-Bold"),
                   ("TEXTCOLOR",(7,ri+1),(7,ri+1),ec),("FONTNAME",(7,ri+1),(7,ri+1),"Helvetica-Bold") ]
        st.append(self._tblst(rd,RW,1,ext))

    def _findings(self,st):
        st.append(self.P("5.  Detailed Findings & Recommendations","H"))
        st.append(HRFlowable(width="100%",thickness=2,color=RC.PDF["NAVY"],spaceAfter=6))
        st.append(self.P("Every finding with severity, MITRE ATT&CK ID, recommendation, and compliance refs.","N"))
        st.append(Spacer(1,0.25*cm))
        FH=["Rule","Risk","Sev","MITRE","Title","Recommendation","Compliance"]
        FW=[3.8*cm,1.6*cm,1.6*cm,1.5*cm,7.5*cm,8.3*cm,4.2*cm]
        fd=[[self.P(h,"cb") for h in FH]]; fe=[]
        for r in self.R.rules:
            rrc=RC.PDF.get(r.risk_level,RC.PDF[RC.INFO])
            rfg=rlc.HexColor("#222") if r.risk_level==RC.MEDIUM else rlc.white
            for f in r.findings:
                src=RC.PDF.get(f.severity,RC.PDF[RC.INFO])
                sfg=rlc.HexColor("#222") if f.severity==RC.MEDIUM else rlc.white
                ri=len(fd)
                fd.append([self.P(r.name[:38]),self.P(f"<b>{r.risk_level}</b>"),
                           self.P(f"<b>{f.severity}</b>"),self.P(f.mitre or "—","cs"),
                           self.P(f.title[:100],"cs"),self.P(f.recommendation[:240],"cs"),
                           self.P(f.compliance[:130],"cs")])
                fe+=[ ("BACKGROUND",(1,ri),(1,ri),rrc),("TEXTCOLOR",(1,ri),(1,ri),rfg),
                      ("FONTNAME",(1,ri),(1,ri),"Helvetica-Bold"),
                      ("BACKGROUND",(2,ri),(2,ri),src),("TEXTCOLOR",(2,ri),(2,ri),sfg),
                      ("FONTNAME",(2,ri),(2,ri),"Helvetica-Bold") ]
        st.append(self._tblst(fd,FW,1,fe))

    def _optim(self,st):
        opt=self.R.optimization; compl=opt["complexity_score"]
        st.append(self.P("6.  Policy Optimization Report","H"))
        st.append(HRFlowable(width="100%",thickness=2,color=RC.PDF["NAVY"],spaceAfter=6))
        st.append(self.P("AlgoSec-inspired analysis: ordering issues, consolidation, cleanup, complexity.","N"))
        st.append(Spacer(1,0.25*cm))
        st.append(self.P(f"<b>Complexity Score:</b> {compl['score']}  |  {compl['rating']}  |  "
                          f"Disabled:{compl['disabled_pct']}%  Stale:{compl['stale_pct']}%  "
                          f"Any-scope:{compl['any_pct']}%","E"))
        st.append(Spacer(1,0.2*cm))
        for sk,sn in [("rule_order_issues","Ordering Issues"),
                      ("consolidation_ops","Consolidation"),("cleanup_candidates","Cleanup")]:
            items=opt.get(sk,[])
            st.append(self.P(f"<b>{sn} ({len(items)}):</b>","h"))
            if not items: st.append(self.P("  None identified.","c"))
            for item in items[:12]: st.append(self.P(f"  • {item}","cs"))
            st.append(Spacer(1,0.15*cm))

    def _disc(self,st):
        st.append(Spacer(1,0.8*cm))
        st.append(HRFlowable(width="100%",thickness=0.5,color=rlc.HexColor("#CFD8DC")))
        st.append(Spacer(1,0.2*cm))
        st.append(self.P(
            "DISCLAIMER: This report was generated by FW-AUDIT v5.0. All findings are based on "
            "automated static analysis of the firewall configuration file. Results must be validated "
            "by a qualified network security engineer before any remediation action. Attack path "
            "simulation is based on zone reachability — it does not replace manual penetration testing. "
            "CONFIDENTIAL — Handle per your organisation's information security classification policy.","F"))

# ─────────────────────────────────────────────────────────────────────────────
# Section 14 — HTML Report
# ─────────────────────────────────────────────────────────────────────────────
class HTMLReport:
    _TPL = r"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>FW-AUDIT v5.0 — {{ fw_type }}</title>
<style>
:root{
  --n:#0D1B2A;--n2:#1B2A3B;--n3:#24394F;
  --c:#B71C1C;--c-l:#FFEBEE;--h:#E64A19;--h-l:#FBE9E7;
  --m:#F57F17;--m-l:#FFF8E1;--l:#2E7D32;--l-l:#E8F5E9;
  --i:#1565C0;--i-l:#E3F2FD;
  --aw:#1B5E20;--dn:#B71C1C;
  --tx:#1A1A2E;--t2:#37474F;--mu:#78909C;
  --bd:#CFD8DC;--bg:#EEF2F7;--cd:#FFFFFF;
  --sh:0 1px 10px rgba(13,27,42,.09);
  --sm:0 4px 20px rgba(13,27,42,.13);
  --sl:0 8px 32px rgba(13,27,42,.18);
  --r:12px;--rs:8px;
}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html{scroll-behavior:smooth}
body{font-family:'Segoe UI',system-ui,Arial,sans-serif;background:var(--bg);color:var(--tx);font-size:13px;line-height:1.55}
.topbar{background:linear-gradient(110deg,var(--n) 0%,var(--n3) 100%);color:#fff;box-shadow:var(--sl);position:sticky;top:0;z-index:400}
.tbi{display:flex;align-items:center;gap:14px;padding:14px 36px 7px;max-width:1680px;margin:0 auto}
.tbl{font-size:1.7rem;flex-shrink:0}
.tbm h1{font-size:1.15rem;font-weight:800;letter-spacing:-.3px}
.tbm p{font-size:.7rem;color:rgba(255,255,255,.55);margin-top:1px}
.tbb{display:flex;gap:5px;margin-left:auto;flex-wrap:wrap;align-items:center}
.td{padding:3px 10px;border-radius:20px;font-size:.65rem;font-weight:700;color:#fff;white-space:nowrap}
.tc{background:var(--c)}.th{background:var(--h)}.tm{background:var(--m);color:#333}.tl{background:var(--l)}.tt{background:rgba(255,255,255,.12);border:1px solid rgba(255,255,255,.2)}
.nav{display:flex;border-top:1px solid rgba(255,255,255,.07);padding:0 36px;max-width:1680px;margin:0 auto;overflow-x:auto}
.nav a{color:rgba(255,255,255,.5);text-decoration:none;padding:8px 13px;font-size:.73rem;font-weight:500;border-bottom:3px solid transparent;transition:all .18s;white-space:nowrap;display:flex;align-items:center;gap:4px}
.nav a:hover,.nav a.active{color:#fff;border-bottom-color:#4FC3F7;background:rgba(255,255,255,.04)}
.page{max-width:1680px;margin:0 auto;padding:26px 22px}
.sec{margin-bottom:50px}
.sh{display:flex;align-items:center;gap:10px;padding-bottom:9px;border-bottom:2px solid var(--n3);margin-bottom:20px}
.sh h2{font-size:.94rem;font-weight:700;color:var(--n2)}
.si{font-size:1rem}
.sc{margin-left:auto;font-size:.69rem;color:var(--mu);background:var(--bg);border:1px solid var(--bd);padding:2px 10px;border-radius:20px}
.kg{display:grid;grid-template-columns:repeat(auto-fill,minmax(116px,1fr));gap:10px;margin-bottom:22px}
.kc{background:var(--cd);border-radius:var(--r);padding:16px 10px 12px;text-align:center;box-shadow:var(--sh);border-top:4px solid var(--n);transition:transform .15s,box-shadow .15s}
.kc:hover{transform:translateY(-3px);box-shadow:var(--sm)}
.kn{font-size:1.9rem;font-weight:900;line-height:1;letter-spacing:-1px}
.kl{font-size:.59rem;color:var(--mu);margin-top:4px;text-transform:uppercase;letter-spacing:.9px;font-weight:600}
.kkc{border-top-color:var(--c)}.kkc .kn{color:var(--c)}
.kkh{border-top-color:var(--h)}.kkh .kn{color:var(--h)}
.kkm{border-top-color:var(--m)}.kkm .kn{color:var(--m)}
.kkl{border-top-color:var(--l)}.kkl .kn{color:var(--l)}
.kki{border-top-color:var(--i)}.kki .kn{color:var(--i)}
.kkw{border-top-color:#7B1FA2}.kkw .kn{color:#7B1FA2}
.kk1{border-top-color:var(--c)}.kk1 .kn{color:var(--c)}
.kk2{border-top-color:var(--m)}.kk2 .kn{color:var(--m)}
.kk3{border-top-color:var(--l)}.kk3 .kn{color:var(--l)}
.ps{border-radius:var(--rs);padding:13px 18px;margin-bottom:18px;display:flex;align-items:flex-start;gap:13px;box-shadow:var(--sh)}
.ps.CRITICAL{background:var(--c-l);border-left:5px solid var(--c)}
.ps.HIGH{background:var(--h-l);border-left:5px solid var(--h)}
.ps.MEDIUM,.ps.LOW,.ps.ACCEPTABLE{background:var(--l-l);border-left:5px solid var(--l)}
.pi{font-size:1.6rem;flex-shrink:0;margin-top:2px}
.pt{font-size:.84rem;font-weight:800;margin-bottom:3px}
.pb{font-size:.76rem;color:var(--t2);line-height:1.6}
.cc{background:var(--cd);border-radius:var(--r);padding:18px 22px;box-shadow:var(--sh);max-width:420px;margin-top:4px}
.cc h3{font-size:.76rem;font-weight:700;color:var(--n2);margin-bottom:12px;text-transform:uppercase;letter-spacing:.6px}
.br{display:flex;align-items:center;gap:9px;margin-bottom:8px;font-size:.72rem}
.bl{width:64px;text-align:right;flex-shrink:0;color:var(--t2);font-weight:500}
.bo{flex:1;height:16px;background:#ECEFF1;border-radius:3px;overflow:hidden}
.bi{height:100%;border-radius:3px}.bv{width:28px;font-weight:800;font-size:.74rem}
.ap{border-radius:var(--rs);padding:13px 17px;margin-bottom:12px;box-shadow:var(--sh);border-left:5px solid var(--c);background:var(--c-l)}
.ap.HIGH{border-left-color:var(--h);background:var(--h-l)}
.ach{font-size:.86rem;font-weight:800;margin-bottom:5px}
.acd{font-size:.73rem;color:var(--t2);margin-bottom:5px}
.acm{font-size:.67rem;color:var(--mu)}
.tw{display:flex;flex-direction:column;gap:20px}
.tc2{border-radius:var(--r);overflow:hidden;box-shadow:var(--sm);border:1px solid rgba(0,0,0,.05)}
.th2{display:grid;grid-template-columns:auto 1fr auto;align-items:center;gap:11px;padding:12px 19px;color:#fff}
.th2.t1{background:linear-gradient(90deg,#B71C1C,#C62828)}.th2.t2{background:linear-gradient(90deg,#BF360C,#E64A19)}.th2.t3{background:linear-gradient(90deg,#1B5E20,#2E7D32)}
.tio{font-size:1.35rem}.ttl{font-size:.92rem;font-weight:800;letter-spacing:-.2px}
.tsu{font-size:.67rem;opacity:.82;margin-top:2px}
.tbdg{background:rgba(255,255,255,.18);border:1px solid rgba(255,255,255,.28);border-radius:20px;padding:4px 12px;font-size:.73rem;font-weight:700;white-space:nowrap}
.tb2{background:var(--cd)}
.te{padding:14px 20px;font-size:.77rem;color:var(--mu);font-style:italic;display:flex;align-items:center;gap:8px}
.tb3{display:flex;flex-wrap:wrap;gap:7px;align-items:center;background:var(--cd);padding:9px 12px;border-radius:var(--rs);box-shadow:var(--sh);margin-bottom:12px}
.tb3 input,.tb3 select{border:1.5px solid var(--bd);border-radius:6px;padding:4px 8px;font-size:.75rem;outline:none;transition:border-color .15s;background:#fff;color:var(--tx)}
.tb3 input{flex:1;min-width:170px}.tb3 input:focus,.tb3 select:focus{border-color:#4FC3F7}
.tb3 label{font-size:.73rem;color:var(--t2);display:flex;align-items:center;gap:4px}
.rcc{margin-left:auto;font-size:.69rem;color:var(--mu);font-weight:500}
.tw2{overflow-x:auto}
table{width:100%;border-collapse:collapse;background:var(--cd)}
thead th{background:var(--n2);color:#fff;font-size:.67rem;font-weight:600;padding:8px 9px;text-align:left;white-space:nowrap;position:sticky;top:0;z-index:10}
tbody tr{border-bottom:1px solid var(--bd);transition:background .1s}
tbody tr:hover{background:#E8EAF6 !important}
tbody tr:nth-child(odd){background:#F7F9FC}tbody tr:nth-child(even){background:var(--cd)}
td{padding:6px 9px;font-size:.7rem;vertical-align:top;max-width:250px;word-break:break-word}
.b{display:inline-flex;align-items:center;justify-content:center;padding:2px 8px;border-radius:20px;font-size:.6rem;font-weight:700;color:#fff;white-space:nowrap}
.b-Critical{background:var(--c)}.b-High{background:var(--h)}.b-Medium{background:var(--m);color:#333}
.b-Low{background:var(--l)}.b-Info{background:var(--i)}
.b-allow,.b-accept,.b-permit{background:var(--aw)}.b-deny,.b-drop,.b-reject,.b-block{background:var(--dn)}
.b-Y,.b-yes{background:var(--l)}.b-N,.b-no{background:#9E9E9E}
tr.clk{cursor:pointer}
tr.clk td:first-child::before{content:"▶";font-size:.51rem;color:var(--mu);display:inline-block;transition:transform .15s;margin-right:4px}
tr.clk.exp td:first-child::before{transform:rotate(90deg)}
tr.det{display:none}tr.det.open{display:table-row}
tr.det td{background:#F0F4FF !important;padding:12px 18px;border-left:4px solid var(--n3)}
.fl{display:flex;flex-direction:column;gap:6px;margin-top:6px}
.fc{border-radius:var(--rs);padding:8px 12px;border-left:4px solid var(--bd);background:#fff;box-shadow:0 1px 4px rgba(0,0,0,.05)}
.fc.Critical{border-left-color:var(--c);background:var(--c-l)}.fc.High{border-left-color:var(--h);background:var(--h-l)}
.fc.Medium{border-left-color:var(--m);background:var(--m-l)}.fc.Low{border-left-color:var(--l);background:var(--l-l)}
.fc.Info{border-left-color:var(--i);background:var(--i-l)}
.fsv{font-size:.58rem;font-weight:800;text-transform:uppercase;letter-spacing:.9px;margin-bottom:2px}
.fsv.Critical{color:var(--c)}.fsv.High{color:var(--h)}.fsv.Medium{color:#BF6900}.fsv.Low{color:var(--l)}.fsv.Info{color:var(--i)}
.ftt{font-size:.72rem;font-weight:700;color:var(--tx);margin-bottom:2px}
.fdt{font-size:.68rem;color:var(--t2);margin-bottom:2px}
.frec{font-size:.68rem;color:var(--t2);line-height:1.5;margin-bottom:2px}.frec::before{content:"💡 "}
.fco{font-size:.63rem;color:var(--mu)}.fco::before{content:"📋 "}
.fmt{font-size:.61rem;color:var(--mu)}.fmt::before{content:"🎯 "}
.dl{font-size:.65rem;color:var(--mu);font-weight:700;margin-bottom:3px;text-transform:uppercase;letter-spacing:.5px}
.dt{font-size:.7rem;color:var(--t2);margin-bottom:8px;font-style:italic;padding-left:3px}
.os{background:var(--cd);border-radius:var(--rs);padding:15px 18px;margin-bottom:12px;box-shadow:var(--sh)}
.os h3{font-size:.8rem;font-weight:700;color:var(--n2);margin-bottom:9px;border-bottom:1px solid var(--bd);padding-bottom:5px}
.oi{font-size:.72rem;color:var(--t2);padding:3px 0;border-bottom:1px solid var(--bg);line-height:1.5}
.oi:last-child{border-bottom:none}
footer{text-align:center;font-size:.63rem;color:var(--mu);padding:18px;border-top:1px solid var(--bd);margin-top:36px;background:var(--cd)}
@media(max-width:768px){.tbb{display:none}.page{padding:12px 8px}.kg{grid-template-columns:repeat(3,1fr)}}
@media print{.nav,.tb3,.topbar{position:static}tr.det{display:table-row!important}.tc2{break-inside:avoid}body{background:white}footer{display:none}}
</style></head><body>
<div class="topbar">
<div class="tbi">
  <div class="tbl">🔒</div>
  <div class="tbm"><h1>FW-AUDIT Enterprise Firewall Audit <span style="font-size:.68rem;opacity:.4;font-weight:400">v5.0</span></h1>
    <p>{{ fw_type }} · {{ device }} · {{ generated }} · Risk: {{ summary.risk_rating }} · Score: {{ summary.total_score }}</p></div>
  <div class="tbb">
    <span class="td tc">{{ summary.counts.Critical }} Crit</span><span class="td th">{{ summary.counts.High }} High</span>
    <span class="td tm">{{ summary.counts.Medium }} Med</span><span class="td tl">{{ summary.counts.Low }} Low</span>
    <span class="td tt">{{ summary.total }} Rules</span>
  </div>
</div>
<div class="nav">
  <a href="#summary">📊 Summary</a><a href="#attack">⚔️ Attack Paths</a>
  <a href="#triage">🎯 Triage</a><a href="#rules">📋 Rules</a>
  <a href="#findings">🔍 Findings</a><a href="#optim">🔧 Optimization</a>
</div></div>
<div class="page">
<section class="sec" id="summary">
<div class="sh"><span class="si">📊</span><h2>Executive Summary &amp; Risk Overview</h2></div>
{% set rr=summary.risk_rating %}
{% set pics={"CRITICAL":"🚨","HIGH":"⚠️","MEDIUM":"🔶","LOW":"🟡","ACCEPTABLE":"✅"} %}
{% set pcl={"CRITICAL":"var(--c)","HIGH":"var(--h)","MEDIUM":"#BF6900","LOW":"var(--l)","ACCEPTABLE":"var(--l)"} %}
<div class="ps {{ rr }}"><div class="pi">{{ pics.get(rr,"⚠️") }}</div>
<div><div class="pt" style="color:{{ pcl.get(rr,'var(--i)') }}">BUSINESS RISK RATING: {{ rr }}</div>
<div class="pb">{{ summary.counts.Critical }} Critical · {{ summary.counts.High }} High · {{ summary.counts.Medium }} Medium · {{ summary.counts.Low }} Low
across {{ summary.total }} rules · {{ summary.attack_paths }} attack chain(s) · {{ summary.total_findings }} findings · Score: {{ summary.total_score }}</div>
</div></div>
<div class="kg">
  <div class="kc kkc"><div class="kn">{{ summary.counts.Critical }}</div><div class="kl">Critical</div></div>
  <div class="kc kkh"><div class="kn">{{ summary.counts.High }}</div><div class="kl">High</div></div>
  <div class="kc kkm"><div class="kn">{{ summary.counts.Medium }}</div><div class="kl">Medium</div></div>
  <div class="kc kkl"><div class="kn">{{ summary.counts.Low }}</div><div class="kl">Low</div></div>
  <div class="kc kki"><div class="kn">{{ summary.counts.Info }}</div><div class="kl">Info</div></div>
  <div class="kc kk1"><div class="kn">{{ summary.tier1 }}</div><div class="kl">Tier 1 Fix</div></div>
  <div class="kc kk2"><div class="kn">{{ summary.tier2 }}</div><div class="kl">Tier 2 Mon</div></div>
  <div class="kc kk3"><div class="kn">{{ summary.tier3 }}</div><div class="kl">Tier 3 OK</div></div>
  <div class="kc kkw"><div class="kn">{{ summary.disabled }}</div><div class="kl">Disabled</div></div>
  <div class="kc kkw"><div class="kn">{{ summary.no_log }}</div><div class="kl">No Log</div></div>
  <div class="kc kkc"><div class="kn">{{ summary.allow_any }}</div><div class="kl">ANY Scope</div></div>
  <div class="kc kkw"><div class="kn">{{ summary.stale }}</div><div class="kl">Stale</div></div>
  <div class="kc kkw"><div class="kn">{{ summary.internet_exposed }}</div><div class="kl">Net-Exposed</div></div>
  <div class="kc kkc"><div class="kn">{{ summary.attack_paths }}</div><div class="kl">Atk Chains</div></div>
  <div class="kc kki"><div class="kn">{{ summary.total_findings }}</div><div class="kl">Findings</div></div>
  <div class="kc kki"><div class="kn">{{ summary.total_score }}</div><div class="kl">Risk Score</div></div>
</div>
<div class="cc"><h3>Risk Distribution</h3>
{% set mc=[summary.counts.Critical,summary.counts.High,summary.counts.Medium,summary.counts.Low,summary.counts.Info]|max %}
{% for lv,ct,cl in [("Critical",summary.counts.Critical,"#B71C1C"),("High",summary.counts.High,"#E64A19"),("Medium",summary.counts.Medium,"#F57F17"),("Low",summary.counts.Low,"#2E7D32"),("Info",summary.counts.Info,"#1565C0")] %}
<div class="br"><span class="bl">{{ lv }}</span>
<div class="bo"><div class="bi" style="width:{{ (ct/(mc if mc>0 else 1)*100)|int }}%;background:{{ cl }}"></div></div>
<span class="bv" style="color:{{ cl }}">{{ ct }}</span></div>
{% endfor %}</div>
<p style="font-size:.66rem;color:var(--mu);margin-top:12px;line-height:1.6">
<strong>Compliance:</strong> NIST SP 800-41 · PCI-DSS Req 1 · ISO/IEC 27001:2022 A.13 · CIS Controls v8 · MITRE ATT&CK</p>
</section>

<section class="sec" id="attack">
<div class="sh"><span class="si">⚔️</span><h2>Attack Path Simulation</h2></div>
{% if not attack_paths %}
<div style="background:var(--l-l);border-left:4px solid var(--l);border-radius:var(--rs);padding:13px 17px;font-size:.79rem;color:var(--t2)">
✅ No complete attack chains discovered. Segmentation appears adequate for simulated scenarios.</div>
{% else %}
<p style="font-size:.74rem;color:var(--mu);margin-bottom:13px">{{ attack_paths|length }} confirmed attack chain(s) discovered through zone reachability analysis.</p>
{% for p in attack_paths %}
<div class="ap {{ p.risk }}">
<div class="ach">{{ p.chain|join(' → ') }}</div>
<div class="acd">{{ p.description }}</div>
<div class="acm">Risk: <strong>{{ p.risk }}</strong> · MITRE: {{ p.mitre_chain|join(' → ') }} · Rules: {{ p.rule_names|join(', ') }}</div>
</div>{% endfor %}{% endif %}
</section>

<section class="sec" id="triage">
<div class="sh"><span class="si">🎯</span><h2>Rule Triage — Remediation Workbook</h2></div>
<div class="tw">
{% set tdefs=[("t1","🔴","TIER 1 — NEEDS IMMEDIATE FIXING","Critical &amp; High · Fix before next business day",triage.fix,summary.tier1),
              ("t2","🟡","TIER 2 — ACCEPTABLE / MONITOR","Medium &amp; Low · Schedule for next review cycle",triage.ok,summary.tier2),
              ("t3","🟢","TIER 3 — COMPLIANT","No significant issues · Quarterly review recommended",triage.good,summary.tier3)] %}
{% for tc,ico,ttl,sub,trules,tcnt in tdefs %}
<div class="tc2">
<div class="th2 {{ tc }}">
  <div class="tio">{{ ico }}</div>
  <div><div class="ttl">{{ ttl }}</div><div class="tsu">{{ sub }}</div></div>
  <div class="tbdg">{{ tcnt }} rules</div>
</div>
<div class="tb2">
{% if not trules %}<div class="te">✅ &nbsp; No rules in this category.</div>
{% else %}<div class="tw2"><table>
<thead><tr><th>#</th><th>Rule</th><th>Src Zone</th><th>Dst Zone</th><th>Source</th><th>Destination</th>
<th>Service</th><th>Action</th><th>Risk</th><th>Score</th><th>Primary Issue</th><th>Compliance</th></tr></thead>
<tbody>{% for r in trules %}{% set top=r.top_finding %}
<tr><td>{{ loop.index }}</td><td><strong>{{ r.name }}</strong></td>
<td>{{ r.src_zones[:2]|join(', ') }}</td><td>{{ r.dst_zones[:2]|join(', ') }}</td>
<td>{{ r.src_addrs[:2]|join(', ') }}{% if r.src_addrs|length>2 %} <span style="color:var(--mu)">+{{ r.src_addrs|length-2 }}</span>{% endif %}</td>
<td>{{ r.dst_addrs[:2]|join(', ') }}{% if r.dst_addrs|length>2 %} <span style="color:var(--mu)">+{{ r.dst_addrs|length-2 }}</span>{% endif %}</td>
<td>{{ r.services[:2]|join(', ') }}</td>
<td><span class="b b-{{ r.action|lower }}">{{ r.action|upper }}</span></td>
<td><span class="b b-{{ r.risk_level }}">{{ r.risk_level }}</span></td>
<td><strong>{{ r.risk_score }}</strong></td>
<td style="font-size:.68rem;color:var(--t2);max-width:280px">{{ top.title if top else '—' }}</td>
<td style="font-size:.63rem;color:var(--mu);max-width:180px">{{ top.compliance if top else '—' }}</td>
</tr>{% endfor %}
</tbody></table></div>{% endif %}
</div></div>{% endfor %}
</div></section>

<section class="sec" id="rules">
<div class="sh"><span class="si">📋</span><h2>Full Rule Analysis</h2><span class="sc" id="rc">{{ rules|length }} rules</span></div>
<div class="tb3">
<input type="text" id="srch" placeholder="🔍  Search name, source, destination…" oninput="flt()"/>
<label>Risk:<select id="rsk" onchange="flt()"><option value="">All</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select></label>
<label>Action:<select id="act" onchange="flt()"><option value="">All</option><option value="allow">Allow</option><option value="deny">Deny</option></select></label>
<label>Tier:<select id="tier" onchange="flt()"><option value="">All</option><option value="fix">🔴 Fix</option><option value="ok">🟡 Monitor</option><option value="good">🟢 OK</option></select></label>
<label>Vendor:<select id="vnd" onchange="flt()"><option value="">All</option>{% for v in vendors %}<option>{{ v }}</option>{% endfor %}</select></label>
<span class="rcc" id="rclbl"></span>
</div>
<div class="tw2" style="border-radius:var(--r);box-shadow:var(--sm)">
<table id="rTbl">
<thead><tr><th>#</th><th>Rule</th><th>From</th><th>To</th><th>Source</th><th>Destination</th>
<th>Service</th><th>Action</th><th>Log</th><th>En</th><th>Risk</th><th>Score</th><th>Hits</th></tr></thead>
<tbody>
{% for r in rules %}{% set rk=r.risk_level %}
{% set tc="fix" if rk in ("Critical","High") else ("ok" if rk in ("Medium","Low") else "good") %}
<tr class="clk" onclick="tog({{ loop.index }},this)"
    data-name="{{ r.name|lower }}" data-src="{{ (r.src_addrs|join(' '))|lower }}"
    data-dst="{{ (r.dst_addrs|join(' '))|lower }}" data-risk="{{ rk }}"
    data-act="{{ r.action|lower }}" data-tier="{{ tc }}" data-vnd="{{ r.vendor }}">
<td>{{ loop.index }}</td>
<td><strong>{{ r.name }}</strong><br/><span style="font-size:.59rem;color:var(--mu)">{{ r.vendor }}</span></td>
<td>{{ r.src_zones[:2]|join(', ') }}</td><td>{{ r.dst_zones[:2]|join(', ') }}</td>
<td>{{ r.src_addrs|join(', ') }}</td><td>{{ r.dst_addrs|join(', ') }}</td>
<td>{{ r.services|join(', ') }}</td>
<td><span class="b b-{{ r.action|lower }}">{{ r.action|upper }}</span></td>
<td><span class="b b-{{ 'Y' if r.logging else 'N' }}">{{ 'Y' if r.logging else 'N' }}</span></td>
<td><span class="b b-{{ 'Y' if r.enabled else 'N' }}">{{ 'Y' if r.enabled else 'N' }}</span></td>
<td><span class="b b-{{ rk }}">{{ rk }}</span></td>
<td><strong>{{ r.risk_score }}</strong></td>
<td style="font-size:.68rem;color:var(--mu)">{{ r.hit_count if r.hit_count>=0 else 'N/A' }}</td>
</tr>
<tr class="det" id="d{{ loop.index }}"><td colspan="13">
<div class="dl">Description</div><div class="dt">{{ r.description or '— No description —' }}</div>
{% if r.opt_hints %}<div class="dl" style="margin-top:7px">Optimization Hints</div>
{% for h in r.opt_hints %}<div style="font-size:.69rem;color:#E65100;margin-bottom:2px">{{ h }}</div>{% endfor %}{% endif %}
<div class="fl">{% for f in r.findings %}
<div class="fc {{ f.severity }}">
<div class="fsv {{ f.severity }}">{{ f.severity }}</div>
<div class="ftt">{{ f.title }}</div><div class="fdt">{{ f.detail }}</div>
<div class="frec">{{ f.recommendation }}</div>
<div class="fco">{{ f.compliance }}</div>
{% if f.mitre %}<div class="fmt">{{ f.mitre }}</div>{% endif %}
</div>{% endfor %}</div>
</td></tr>
{% endfor %}
</tbody></table></div></section>

<section class="sec" id="findings">
<div class="sh"><span class="si">🔍</span><h2>All Findings &amp; Recommendations</h2></div>
<div class="tw2" style="border-radius:var(--r);box-shadow:var(--sm)"><table>
<thead><tr><th>#</th><th>Rule</th><th>Risk</th><th>Sev</th><th>MITRE</th><th>Title</th><th>Recommendation</th><th>Compliance</th></tr></thead>
<tbody>{% set ns=namespace(n=1) %}{% for r in rules %}{% for f in r.findings %}
<tr>
<td>{{ ns.n }}</td><td><strong>{{ r.name }}</strong></td>
<td><span class="b b-{{ r.risk_level }}">{{ r.risk_level }}</span></td>
<td><span class="b b-{{ f.severity }}">{{ f.severity }}</span></td>
<td style="font-size:.64rem;white-space:nowrap">{{ f.mitre or '—' }}</td>
<td style="max-width:280px">{{ f.title }}</td>
<td style="max-width:340px;color:var(--t2)">{{ f.recommendation }}</td>
<td style="font-size:.63rem;color:var(--mu);max-width:190px">{{ f.compliance }}</td>
</tr>
{% set ns.n=ns.n+1 %}{% endfor %}{% endfor %}
</tbody></table></div></section>

<section class="sec" id="optim">
<div class="sh"><span class="si">🔧</span><h2>Policy Optimization Report</h2></div>
{% set opt=optimization %}{% set compl=opt.complexity_score %}
<div class="os"><h3>Policy Complexity Score</h3>
<div class="oi"><strong>Score: {{ compl.score }}</strong> &nbsp;|&nbsp; {{ compl.rating }}</div>
<div class="oi">Disabled: {{ compl.disabled_pct }}% &nbsp;·&nbsp; Stale: {{ compl.stale_pct }}% &nbsp;·&nbsp; Any-scope: {{ compl.any_pct }}%</div></div>
{% for key,title in [("rule_order_issues","Rule Ordering Issues"),("consolidation_ops","Consolidation Opportunities"),("cleanup_candidates","Cleanup Candidates")] %}
<div class="os"><h3>{{ title }} ({{ opt[key]|length }})</h3>
{% if opt[key] %}{% for item in opt[key][:20] %}<div class="oi">{{ item }}</div>{% endfor %}
{% else %}<div class="oi" style="color:var(--l)">✅ None identified.</div>{% endif %}
</div>{% endfor %}
</section>
</div>
<footer><strong>FW-AUDIT v5.0 — Enterprise Firewall Audit Engine</strong> &nbsp;·&nbsp; {{ generated }}
&nbsp;·&nbsp; Automated static analysis — validate all findings before remediation. &nbsp;·&nbsp; <strong>CONFIDENTIAL</strong></footer>
<script>
"use strict";
function tog(id,row){var d=document.getElementById("d"+id);row.classList.toggle("exp",d.classList.toggle("open"));}
function flt(){
  var s=document.getElementById("srch").value.toLowerCase(),r=document.getElementById("rsk").value,
      a=document.getElementById("act").value,t=document.getElementById("tier").value,
      v=document.getElementById("vnd").value;
  var rows=document.querySelectorAll("#rTbl tbody tr.clk"),cnt=0;
  rows.forEach(function(row){
    var m=(!s||(row.dataset.name+row.dataset.src+row.dataset.dst).includes(s))
         &&(!r||row.dataset.risk===r)&&(!a||row.dataset.act.includes(a))
         &&(!t||row.dataset.tier===t)&&(!v||row.dataset.vnd===v);
    row.style.display=m?"":"none";
    var dr=row.nextElementSibling;
    if(dr&&dr.classList.contains("det")&&!m)dr.classList.remove("open");
    if(m)cnt++;
  });
  document.getElementById("rc").textContent=cnt+" of "+rows.length+" rules";
  document.getElementById("rclbl").textContent=cnt+" of "+rows.length+" rules";
}
var secs=document.querySelectorAll(".sec"),navL=document.querySelectorAll(".nav a");
var obs=new IntersectionObserver(function(en){
  en.forEach(function(e){if(e.isIntersecting)navL.forEach(function(a){a.classList.toggle("active",a.getAttribute("href")==="#"+e.target.id);});});
},{rootMargin:"-30% 0px -60% 0px"});
secs.forEach(function(s){obs.observe(s);});
flt();
</script></body></html>"""

    def __init__(self, result: AuditResult): self.R=result

    def build(self, path: str):
        info("Generating HTML…")
        triage={k:[self._prep(r) for r in v] for k,v in self.R.summary["triage"].items()}
        prepped=[self._prep(r) for r in self.R.rules]
        vendors=sorted(set(r.vendor for r in self.R.rules if r.vendor))
        aps=[{"chain":p.chain,"risk":p.risk,"description":p.description,
              "mitre_chain":p.mitre_chain,"rule_names":[r.name for r in p.rules[:4]]}
             for p in self.R.attack_paths]
        opt=self.R.optimization
        html=Template(self._TPL).render(
            fw_type=self.R.fw_type, device=self.R.device_name,
            generated=datetime.now().strftime("%Y-%m-%d  %H:%M:%S"),
            rules=prepped, triage=triage, attack_paths=aps,
            summary={
                "total":self.R.summary["total"],"counts":self.R.summary["counts"],
                "total_score":self.R.summary["total_score"],
                "total_findings":self.R.summary["total_findings"],
                "disabled":self.R.summary["disabled"],"no_log":self.R.summary["no_log"],
                "allow_any":self.R.summary["allow_any"],"stale":self.R.summary["stale"],
                "internet_exposed":self.R.summary["internet_exposed"],
                "attack_paths":self.R.summary["attack_paths"],
                "risk_rating":self.R.summary["risk_rating"],
                "tier1":self.R.summary["tier1"],"tier2":self.R.summary["tier2"],
                "tier3":self.R.summary["tier3"],
            },
            optimization={"complexity_score":opt["complexity_score"],
                          "rule_order_issues":opt["rule_order_issues"],
                          "consolidation_ops":opt["consolidation_ops"],
                          "cleanup_candidates":opt["cleanup_candidates"]},
            vendors=vendors)
        with open(path,"w",encoding="utf-8") as f: f.write(html)
        ok(f"HTML → {path}")

    @staticmethod
    def _prep(r: Rule):
        top=(max(r.findings,key=lambda f:RC.WEIGHT.get(f.severity,0)) if r.findings else None)
        return type("R",(),{
            "name":r.name,"vendor":r.vendor,"rule_id":r.rule_id,"action":r.action,
            "src_zones":r.src_zones,"dst_zones":r.dst_zones,
            "src_addrs":r.src_addrs,"dst_addrs":r.dst_addrs,
            "services":r.services,"applications":r.applications,
            "logging":r.logging,"enabled":r.enabled,"description":r.description,
            "risk_level":r.risk_level,"risk_score":r.risk_score,
            "hit_count":r.hit_count,"is_stale":r.is_stale,
            "opt_hints":r.opt_hints,"findings":r.findings,"top_finding":top,
        })()

# ─────────────────────────────────────────────────────────────────────────────
# Section 15 — Audit Engine (Orchestrator)
# ─────────────────────────────────────────────────────────────────────────────
class AuditEngine:
    def __init__(self, args: argparse.Namespace):
        self.args=args; self.debug=getattr(args,"debug",False); self.fast=getattr(args,"fast",False)

    def run(self):
        t0=time.time()
        vtype=self.args.type
        if vtype not in PARSERS: err(f"Unknown vendor: {vtype}"); sys.exit(1)
        rules=PARSERS[vtype](self.args.file, self.debug).parse()
        if not rules: err("No rules parsed."); sys.exit(1)
        top_n=getattr(self.args,"top",0)
        if top_n>0: rules=rules[:top_n]; info(f"Limited to first {top_n} rules.")
        log_f=getattr(self.args,"log_file",None)
        if log_f:
            lp=LogProcessor(log_f); lp.load(); lp.enrich(rules)
        info(f"Analysing {len(rules)} rules…")
        ctx=AnalysisContext(rules)
        rules=CheckEngine(ctx,self.debug).run(fast=self.fast)
        info("Simulating attack paths…")
        paths=AttackPathSimulator(rules).simulate()
        if paths: warn(f"⚠  {len(paths)} attack chain(s) discovered!")
        else:     ok("No attack chains found.")
        summary=RiskScorer.summarize(rules,paths)
        opt=PolicyOptimizer(rules).report()
        result=AuditResult(
            fw_type=VENDOR_LABELS.get(vtype,vtype),
            device_name=Path(self.args.file).stem,
            rules=rules, attack_paths=paths, summary=summary, optimization=opt)
        elapsed=time.time()-t0
        info(f"Analysis complete in {elapsed:.2f}s.")
        if getattr(self.args,"summary_only",False):
            s=summary; c=s["counts"]
            print(f"\n  Risk: {s['risk_rating']} | Score: {s['total_score']} | "
                  f"C:{c[RC.CRITICAL]} H:{c[RC.HIGH]} M:{c[RC.MEDIUM]} L:{c[RC.LOW]} | "
                  f"Chains:{s['attack_paths']}\n"); return
        self._console(result)
        out_dir=Path(getattr(self.args,"output","./fw-audit-reports"))
        out_dir.mkdir(parents=True,exist_ok=True)
        ts=datetime.now().strftime("%Y%m%d_%H%M%S"); base=f"fw_audit_{vtype}_{ts}"
        if not getattr(self.args,"no_xlsx",False):
            XLSXReport(result).build(str(out_dir/f"{base}.xlsx"))
        if not getattr(self.args,"no_pdf",False):
            PDFReport(result).build(str(out_dir/f"{base}.pdf"))
        if not getattr(self.args,"no_html",False):
            HTMLReport(result).build(str(out_dir/f"{base}.html"))
        print(); ok(f"Reports saved to: {out_dir.resolve()}/"); print()

    def _console(self, R: AuditResult):
        s=R.summary; sep="═"*70
        print()
        print(f"  ╔{sep}╗")
        print(f"  ║{'FW-AUDIT v5.0 — ENTERPRISE FIREWALL AUDIT':^70}║")
        print(f"  ║{R.fw_type:^70}║")
        print(f"  ║{f'Device: {R.device_name}':^70}║")
        print(f"  ╠{sep}╣")
        for lbl,val in [("Total Rules",s["total"]),("Total Findings",s["total_findings"]),
                        ("Risk Score",s["total_score"]),("Risk Rating",s["risk_rating"])]:
            print(f"  ║  {lbl:<34} {str(val):>34}║")
        print(f"  ╠{sep}╣")
        print(f"  ║  {'RISK BREAKDOWN':^68}  ║")
        for lvl in RC.ORDER:
            print(f"  ║    {lvl:<32} {s['counts'][lvl]:>36}║")
        print(f"  ╠{sep}╣")
        print(f"  ║  {'TRIAGE':^68}  ║")
        for ico,lbl,cnt in [("🔴","Tier 1 Needs Fixing",s["tier1"]),
                             ("🟡","Tier 2 Acceptable",s["tier2"]),
                             ("🟢","Tier 3 Compliant",s["tier3"])]:
            print(f"  ║    {ico} {lbl:<31} {cnt:>33}║")
        print(f"  ╠{sep}╣")
        for lbl,val in [("Disabled",s["disabled"]),("No Logging",s["no_log"]),
                        ("ANY Scope",s["allow_any"]),("Stale",s["stale"]),
                        ("Internet-Exposed",s["internet_exposed"]),
                        ("Attack Chains",s["attack_paths"])]:
            print(f"  ║    {lbl:<34} {val:>34}║")
        if R.attack_paths:
            print(f"  ╠{sep}╣")
            print(f"  ║  {'⚔  ATTACK CHAINS':^68}  ║")
            for p in R.attack_paths:
                ch=" → ".join(p.chain)
                print(f"  ║    [{p.risk}] {ch:<62}║")
        print(f"  ╚{sep}╝\n")

# ─────────────────────────────────────────────────────────────────────────────
# Section 16 — CLI Entry Point
# ─────────────────────────────────────────────────────────────────────────────
_BANNER = """
╔══════════════════════════════════════════════════════════════════════════════╗
║  FW-AUDIT  ·  Enterprise Firewall Audit Engine  ·  v5.0                    ║
║  Nipper + AlgoSec + Tufin + FireMon  —  All in One File                    ║
║  Palo Alto · FortiGate · Cisco ASA · Check Point · Juniper SRX             ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

def main():
    print(_BANNER)
    ap=argparse.ArgumentParser(
        description="FW-AUDIT v5.0 — Enterprise Firewall Audit Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
        Examples:
          python3 fw_audit.py --type paloalto  --file running-config.xml
          python3 fw_audit.py --type fortigate --file fw-backup.conf
          python3 fw_audit.py --type cisco_asa --file asa-config.txt
          python3 fw_audit.py --type checkpoint --file policy.json
          python3 fw_audit.py --type juniper   --file srx-config.txt
          python3 fw_audit.py --type paloalto  --file config.xml --output ./reports
          python3 fw_audit.py --type paloalto  --file config.xml --fast --debug
          python3 fw_audit.py --type fortigate --file fw.conf --top 500 --summary-only
          python3 fw_audit.py --type paloalto  --file config.xml --log-file hits.csv --no-pdf
        """))
    ap.add_argument("--type",    required=True, choices=list(PARSERS.keys()), help="Firewall vendor type")
    ap.add_argument("--file",    required=True, help="Path to firewall configuration file")
    ap.add_argument("--output",  default="./fw-audit-reports", help="Output directory (default: ./fw-audit-reports)")
    ap.add_argument("--top",     type=int, default=0, help="Analyse only first N rules (0=all)")
    ap.add_argument("--log-file",dest="log_file", default="", help="Traffic log CSV/JSON for hit-count enrichment")
    ap.add_argument("--summary-only", action="store_true", help="Print one-line summary only, skip reports")
    ap.add_argument("--fast",    action="store_true", help="Skip shadow/duplicate/optimization checks for speed")
    ap.add_argument("--debug",   action="store_true", help="Enable verbose debug output")
    ap.add_argument("--no-xlsx", action="store_true", help="Skip XLSX report generation")
    ap.add_argument("--no-pdf",  action="store_true", help="Skip PDF report generation")
    ap.add_argument("--no-html", action="store_true", help="Skip HTML report generation")
    args=ap.parse_args()
    if not os.path.isfile(args.file):
        err(f"File not found: {args.file}"); sys.exit(1)
    AuditEngine(args).run()

if __name__=="__main__":
    main()
