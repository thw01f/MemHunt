import os
import subprocess
import json
import logging
from pathlib import Path
from .celery_app import celery_app
from .db import neo4j_conn
from .ai_engine import lucy_engine
from .workspace import workspace_path

import redis
from datetime import datetime

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')

redis_client = redis.Redis(host='redis', port=6379, db=0, decode_responses=True)

# ── Confirmed plugin names from Volatility 3 source (v2.27+) ─────────────────
# All names verified against installed vol3 — do NOT change without re-verifying
PLUGIN_SETS = {
    "windows": {
        "triage": [
            "windows.pslist.PsList",
            "windows.pstree.PsTree",
            "windows.cmdline.CmdLine",      # JSON cols: PID, Process, Args
        ],
        "network": [
            "windows.netscan.NetScan",      # JSON cols: Proto, LocalAddr, LocalPort, ForeignAddr, ForeignPort, PID
        ],
        "stealth": [
            "windows.malware.malfind.Malfind",   # canonical (windows.malfind is deprecated shim)
            "windows.svcscan.SvcScan",           # JSON cols: PID, Name, Display, Binary
            "windows.modules.Modules",
            "windows.dlllist.DllList",           # JSON cols: PID, Process, Base, Name, Path
            "windows.ssdt.SSDT",                 # JSON cols: Index, Address, Module, Symbol
        ],
    },
    "linux": {
        "triage": [
            "linux.pslist.PsList",    # JSON cols: PID, TID, PPID, COMM, UID, GID
            "linux.pstree.PsTree",    # JSON cols: PID, TID, PPID, COMM
            "linux.psaux.PsAux",      # JSON cols: PID, PPID, COMM, ARGS  ← cmdline
        ],
        "network": [
            # linux.netstat does NOT exist. Correct plugin is sockstat.
            "linux.sockstat.Sockstat",   # JSON cols: PID, Proto, Source Addr, Source Port, Destination Addr, Destination Port
        ],
        "stealth": [
            "linux.malware.malfind.Malfind",         # canonical (linux.malfind is deprecated shim)
            "linux.lsmod.Lsmod",                     # JSON cols: Offset, Module Name, Code Size, Taints
            "linux.malware.check_syscall.Check_syscall",  # JSON cols: Index, Handler Address, Handler Symbol
            "linux.malware.check_afinfo.Check_afinfo",    # JSON cols: Symbol Name, Member, Handler Address
            "linux.malware.check_idt.Check_idt",          # JSON cols: Index, Address, Module, Symbol
            "linux.proc.Maps",               # correct name (linux.proc_maps.ProcMaps does NOT exist)
                                             # JSON cols: PID, Process, Start, End, Flags, File Path
            "linux.bash.Bash",               # JSON cols: PID, Process, CommandTime, History
            "linux.library_list.LibraryList",# JSON cols: Pid, Name, LoadAddress, Path  (note: "Pid" lowercase)
        ],
    },
    "mac": {
        "triage": [
            "mac.pslist.PsList",      # JSON cols: PID, PPID, NAME (uppercase NAME, not COMM)
            "mac.pstree.PsTree",      # JSON cols: PID, PPID, COMM
        ],
        "network": [
            # mac.netstat class is Netstat (lowercase 't') not NetStat
            "mac.netstat.Netstat",   # JSON cols: Proto, Local IP, Local Port, Remote IP, Remote Port, State, Process
        ],
        "stealth": [
            "mac.malfind.Malfind",
            "mac.lsmod.Lsmod",
            "mac.check_syscall.Check_syscall",  # JSON cols: Table Address, Table Name, Index, Handler Address, Handler Symbol
        ],
    },
}

# Canonical per-OS plugin keys for cross-referencing telemetry dict
PSLIST_KEY  = {"windows": "windows.pslist.PsList",        "linux": "linux.pslist.PsList",              "mac": "mac.pslist.PsList"}
PSTREE_KEY  = {"windows": "windows.pstree.PsTree",        "linux": "linux.pstree.PsTree",              "mac": "mac.pstree.PsTree"}
MALFIND_KEY = {"windows": "windows.malware.malfind.Malfind","linux": "linux.malware.malfind.Malfind",  "mac": "mac.malfind.Malfind"}
NETSCAN_KEY = {"windows": "windows.netscan.NetScan",      "linux": "linux.sockstat.Sockstat",          "mac": "mac.netstat.Netstat"}


def broadcast_log(message: str, level: str = "INFO"):
    log_data = {"timestamp": datetime.now().isoformat(), "level": level, "message": message}
    try:
        redis_client.publish("memhunt_logs", json.dumps(log_data))
    except Exception as e:
        logger.error(f"broadcast_log failed: {e}")


# ── Unified field extractors — normalised across Windows / Linux / macOS ──────
# Field names are case-sensitive and sourced from actual Volatility 3 plugin output

def _pid(row):
    return row.get("PID") or row.get("Pid") or row.get("pid")

def _ppid(row):
    return row.get("PPID") or row.get("PPid") or row.get("ppid") or 0

def _name(row):
    # Windows: ImageFileName | Linux pslist/pstree: COMM | macOS pslist: NAME | macOS pstree: COMM
    return (row.get("ImageFileName") or row.get("COMM") or
            row.get("NAME") or row.get("comm") or row.get("name") or "Unknown")

def _threads(row):
    return row.get("Threads") or row.get("threads") or 0

def _handles(row):
    return row.get("Handles") or row.get("handles") or 0

def _cmdline(row):
    # windows.cmdline.CmdLine: "Args" | linux.psaux.PsAux: "ARGS"
    return (row.get("Args") or row.get("ARGS") or
            row.get("CommandLine") or row.get("cmdline") or "")

def _local_addr(row):
    # windows.netscan: LocalAddr | linux.sockstat: "Source Addr" | mac.netstat: "Local IP"
    return (row.get("LocalAddr") or row.get("Source Addr") or
            row.get("Local IP") or "0.0.0.0")

def _local_port(row):
    return (row.get("LocalPort") or row.get("Source Port") or
            row.get("Local Port") or 0)

def _remote_addr(row):
    # windows.netscan: ForeignAddr | linux.sockstat: "Destination Addr" | mac.netstat: "Remote IP"
    return (row.get("ForeignAddr") or row.get("Destination Addr") or
            row.get("Remote IP") or row.get("RemoteAddr") or "0.0.0.0")

def _remote_port(row):
    return (row.get("ForeignPort") or row.get("Destination Port") or
            row.get("Remote Port") or row.get("RemotePort") or 0)

def _proto(row):
    return row.get("Proto") or row.get("Protocol") or row.get("proto") or "TCP"

def _flags(row):
    # linux.proc.Maps uses "Flags" | mac.proc_maps uses "Protection"
    return row.get("Flags") or row.get("Protection") or row.get("prot") or ""


def _run_vol_plugin(dump_file_path: str, plugin: str) -> list:
    """Run a single Volatility 3 plugin. Returns list of row dicts. Never raises."""
    broadcast_log(f"Executing: {plugin}")
    try:
        cmd = ["vol", "-f", dump_file_path, "-s", "/app/symbols", "-r", "json", plugin]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if res.returncode != 0:
            stderr = res.stderr or ""
            if "symbol_table_name" in stderr or "layer_name" in stderr:
                broadcast_log(
                    f"[SYMBOLS MISSING] {plugin} requires an ISF for this kernel. "
                    "Generate one: dwarf2json linux --elf /usr/lib/debug/boot/vmlinux-$(uname -r) "
                    "> ./symbols/$(uname -r).json",
                    level="WARNING"
                )
            else:
                logger.error(f"Volatility failure [{plugin}]: {stderr[:400]}")
            return []
        json_start = res.stdout.find("[")
        if json_start == -1:
            return []
        rows = json.loads(res.stdout[json_start:])
        broadcast_log(f"{plugin} → {len(rows)} rows")
        return rows
    except subprocess.TimeoutExpired:
        broadcast_log(f"[TIMEOUT] {plugin} exceeded 5 min — skipped", level="WARNING")
        return []
    except Exception as e:
        logger.error(f"Error executing {plugin}: {e}")
        return []


def _detect_os(dump_file_path: str) -> str:
    """Four-pass OS fingerprint: extension → windows.info → Darwin banner → default."""
    broadcast_log("Probing memory image for OS fingerprint...")

    # Pass 0: .lime is always Linux (LiME kernel module format)
    ext = Path(dump_file_path).suffix.lower()
    if ext == ".lime":
        broadcast_log("OS fingerprint: LINUX (LiME format)")
        return "linux"

    # Pass 1: Windows — NtMajorVersion must appear in JSON output
    try:
        cmd = ["vol", "-f", dump_file_path, "-r", "json", "windows.info.Info"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if res.returncode == 0 and "NtMajorVersion" in res.stdout:
            broadcast_log("OS fingerprint: WINDOWS (windows.info.Info)")
            return "windows"
    except Exception as e:
        logger.error(f"windows.info probe: {e}")

    # Pass 2: macOS/Linux via banners
    try:
        cmd = ["vol", "-f", dump_file_path, "-r", "json", "banners.Banners"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        out = res.stdout.lower()
        if "darwin" in out or "xnu" in out:
            broadcast_log("OS fingerprint: MACOS (Darwin/XNU)")
            return "mac"
        if "linux" in out:
            broadcast_log("OS fingerprint: LINUX (banners)")
            return "linux"
    except Exception as e:
        logger.error(f"banners probe: {e}")

    broadcast_log("OS fingerprint: defaulting to WINDOWS")
    return "windows"


def _run_capa(carve_file: Path) -> list:
    """Run capa and return list of 'TID - technique' strings.
    capa JSON key is 'attack' (not 'att&ck') and ATT&CK items have 'id' and 'technique' fields.
    """
    try:
        # --json / -j are both valid; no --json flag bug here (--json is the long form of -j)
        res = subprocess.run(
            ["capa", "--json", str(carve_file)],
            capture_output=True, text=True, timeout=120
        )
        if res.returncode != 0:
            return []
        data = json.loads(res.stdout)
        hits = []
        for rule in data.get("rules", {}).values():
            # JSON key in capa output is "attack" (Python field name), NOT "att&ck"
            for a in rule.get("meta", {}).get("attack", []):
                tid       = a.get("id", "")          # e.g. "T1059.006"
                technique = a.get("technique", "")    # e.g. "Command and Scripting Interpreter"
                if tid:
                    hits.append(f"{tid} - {technique}")
        return hits
    except Exception as e:
        logger.error(f"capa failed: {e}")
        return []


def _run_floss(carve_file: Path) -> list:
    """Run FLOSS and return decoded/stack/tight strings.
    Tries JSON mode first; falls back to plain text if JSON is unavailable.
    """
    def _parse_text(stdout: str) -> list:
        """Filter meaningful strings from FLOSS plain-text output."""
        results = []
        for line in stdout.splitlines():
            line = line.strip()
            # Skip FLOSS progress/header lines
            if not line or line.startswith(("FLOSS", "INFO", "WARNING", "Finished", "[", "=")):
                continue
            if len(line) > 8:
                results.append(line)
        return results[:15]

    # Attempt 1: JSON mode with --no static (skip static, keep decoded/stack/tight)
    try:
        res = subprocess.run(
            ["floss", "-j", "--no", "static", "--", str(carve_file)],
            capture_output=True, text=True, timeout=120
        )
        if res.returncode == 0 and res.stdout.strip().startswith("{"):
            data = json.loads(res.stdout)
            strings_sec = data.get("strings", {})
            raw = (
                strings_sec.get("stack_strings", []) +
                strings_sec.get("decoded_strings", []) +
                strings_sec.get("tight_strings", [])
            )
            results = []
            for s in raw:
                val = s.get("string", "") if isinstance(s, dict) else str(s)
                if len(val) > 8:
                    results.append(val)
            if results:
                return results[:15]
    except Exception:
        pass

    # Attempt 2: Plain text mode — all string types, filter manually
    try:
        res = subprocess.run(
            ["floss", "--no", "static", "--", str(carve_file)],
            capture_output=True, text=True, timeout=120
        )
        if res.returncode == 0 and res.stdout.strip():
            return _parse_text(res.stdout)
    except Exception:
        pass

    # Attempt 3: Bare run (some FLOSS versions need no flags)
    try:
        res = subprocess.run(
            ["floss", str(carve_file)],
            capture_output=True, text=True, timeout=120
        )
        if res.returncode == 0 and res.stdout.strip():
            return _parse_text(res.stdout)
    except Exception as e:
        logger.error(f"floss all attempts failed for {carve_file.name}: {e}")

    return []


def _calc_entropy(file_path: Path) -> float:
    """Calculate Shannon entropy of a file (0=uniform, 8=random/encrypted)."""
    import math
    try:
        data = file_path.read_bytes()
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        entropy = 0.0
        for c in counts:
            if c:
                p = c / len(data)
                entropy -= p * math.log2(p)
        return round(entropy, 3)
    except Exception:
        return 0.0


def _detect_hidden_processes(dump_path: str, detected_os: str) -> set:
    """Compare pslist vs psscan. Returns set of PIDs hidden from pslist."""
    if detected_os != "windows":
        return set()
    pslist_pids = set()
    psscan_pids = set()
    for row in _run_vol_plugin(dump_path, "windows.pslist.PsList"):
        p = _pid(row)
        if p:
            pslist_pids.add(p)
    for row in _run_vol_plugin(dump_path, "windows.psscan.PsScan"):
        p = _pid(row)
        if p:
            psscan_pids.add(p)
    hidden = psscan_pids - pslist_pids
    if hidden:
        broadcast_log(f"ROOTKIT: {len(hidden)} hidden process(es) detected (psscan vs pslist): PIDs {list(hidden)[:5]}", "WARNING")
    return hidden


def _send_webhook(webhook_url: str, dump_id: str, verdict: str, risk: float):
    """POST verdict to configured webhook URL."""
    if not webhook_url:
        return
    try:
        import urllib.request, json as _json
        payload = _json.dumps({"event": "analysis_complete", "dump_id": dump_id,
                               "verdict": verdict, "risk_score": risk}).encode()
        req = urllib.request.Request(webhook_url, data=payload,
                                     headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req, timeout=5)
        broadcast_log(f"Webhook notification sent to {webhook_url}")
    except Exception as e:
        logger.error(f"Webhook failed: {e}")


def _extract_rootkit_indicators(telemetry: dict, detected_os: str) -> dict:
    """Aggregate rootkit/hook signals from stealth plugin output."""
    indicators = {
        "ssdt_hooks": 0,
        "syscall_hooks": 0,
        "idt_hooks": 0,
        "afinfo_hooks": 0,
        "hidden_modules": [],
        "suspicious_services": [],
    }

    # Windows SSDT hooks — suspicious if module is not ntoskrnl or win32k
    for r in telemetry.get("windows.ssdt.SSDT", []):
        mod = str(r.get("Module", "")).lower()
        if mod and "ntoskrnl" not in mod and "win32k" not in mod:
            indicators["ssdt_hooks"] += 1
    if indicators["ssdt_hooks"]:
        broadcast_log(f"ROOTKIT: {indicators['ssdt_hooks']} anomalous SSDT entries", "WARNING")

    # Linux syscall hooks — "Handler Symbol" (with space) is the correct field name
    for r in telemetry.get("linux.malware.check_syscall.Check_syscall", []):
        if r.get("Handler Symbol") == "UNKNOWN":
            indicators["syscall_hooks"] += 1
    if indicators["syscall_hooks"]:
        broadcast_log(f"ROOTKIT: {indicators['syscall_hooks']} hooked Linux syscalls", "WARNING")

    # Linux IDT hooks
    for r in telemetry.get("linux.malware.check_idt.Check_idt", []):
        sym = str(r.get("Symbol", "")).upper()
        if sym == "UNKNOWN" or sym == "":
            indicators["idt_hooks"] += 1
    if indicators["idt_hooks"]:
        broadcast_log(f"ROOTKIT: {indicators['idt_hooks']} IDT hook(s) detected", "WARNING")

    # Linux network protocol hooks (afinfo)
    for r in telemetry.get("linux.malware.check_afinfo.Check_afinfo", []):
        if r.get("Handler Address"):
            indicators["afinfo_hooks"] += 1
    if indicators["afinfo_hooks"]:
        broadcast_log(f"ROOTKIT: {indicators['afinfo_hooks']} af_info network hook(s)", "WARNING")

    # macOS syscall hooks — field is "Handler Symbol" (confirmed same as Linux)
    for r in telemetry.get("mac.check_syscall.Check_syscall", []):
        if r.get("Handler Symbol") == "UNKNOWN":
            indicators["syscall_hooks"] += 1

    # Windows suspicious services — binaries outside system32/syswow64
    for svc in telemetry.get("windows.svcscan.SvcScan", []):
        binary = str(svc.get("Binary", "")).lower()
        if binary and not any(p in binary for p in ["system32", "syswow64", "\\windows\\"]):
            indicators["suspicious_services"].append(svc.get("Name", "?"))
    if indicators["suspicious_services"]:
        broadcast_log(f"SUSPICIOUS SERVICES: {', '.join(indicators['suspicious_services'][:5])}", "WARNING")

    return indicators


@celery_app.task(bind=True)
def process_memory_dump(self, dump_path: str, settings: dict = None):
    """Unified forensic pipeline — Windows / Linux / macOS."""
    dump_path = str(dump_path)
    dump_id   = os.path.basename(dump_path)
    broadcast_log(f"=== Forensic Extraction Started: {dump_id} ===")

    settings  = settings or {"triage": True, "network": True, "stealth": True}
    carve_dir = workspace_path("dumps") / "carves" / dump_id
    carve_dir.mkdir(parents=True, exist_ok=True)

    # ── Phase 1: OS Recognition ───────────────────────────────────────────────
    detected_os = _detect_os(dump_path)
    broadcast_log(f"Platform confirmed: {detected_os.upper()}")
    os_plugins  = PLUGIN_SETS.get(detected_os, PLUGIN_SETS["windows"])

    # ── Phase 2: Volatility Plugin Execution ─────────────────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'Volatility extraction', 'progress': 10})
    plugins = []
    if settings.get("triage"):
        plugins.extend(os_plugins["triage"])
    if settings.get("network"):
        plugins.extend(os_plugins["network"])
    if settings.get("stealth"):
        plugins.extend(os_plugins["stealth"])
    if settings.get("custom_plugin"):
        plugins.append(settings["custom_plugin"])
        broadcast_log(f"Custom plugin queued: {settings['custom_plugin']}")

    telemetry: dict = {}
    for i, plugin in enumerate(plugins):
        self.update_state(
            state='PROGRESS',
            meta={'step': f'Running {plugin}', 'progress': 10 + int(i * 40 / max(len(plugins), 1))}
        )
        telemetry[plugin] = _run_vol_plugin(dump_path, plugin)

    # ── Phase 2b: Rootkit Analysis ────────────────────────────────────────────
    rootkit = _extract_rootkit_indicators(telemetry, detected_os)

    # ── Phase 2c: Hidden Process Detection (Windows only) ────────────────────
    hidden_pids = _detect_hidden_processes(dump_path, detected_os)

    # Build parent map from pstree (more accurate than pslist PPID)
    parent_map: dict = {}
    for row in telemetry.get(PSTREE_KEY[detected_os], []):
        pid = _pid(row)
        ppid = _ppid(row)
        if pid and ppid:
            parent_map[pid] = ppid

    # Build cmdline map: pid → args string
    # Windows: windows.cmdline.CmdLine (Args col) | Linux: linux.psaux.PsAux (ARGS col)
    cmdline_map: dict = {}
    for row in telemetry.get("windows.cmdline.CmdLine", []) + telemetry.get("linux.psaux.PsAux", []):
        p = _pid(row)
        if p and p not in cmdline_map:
            cmdline_map[p] = _cmdline(row)

    # Build bash history map: pid → list of commands (Linux only)
    bash_map: dict = {}
    for row in telemetry.get("linux.bash.Bash", []):
        p = _pid(row)
        if p:
            bash_map.setdefault(p, []).append(row.get("History", row.get("history", "")))

    # Build library/DLL map: pid → list of paths
    # Windows: windows.dlllist.DllList (Path col) | Linux: linux.library_list.LibraryList (Pid + Path cols)
    dll_map: dict = {}
    for row in telemetry.get("windows.dlllist.DllList", []):
        p = _pid(row)
        if p:
            dll_map.setdefault(p, []).append(str(row.get("Path") or ""))
    for row in telemetry.get("linux.library_list.LibraryList", []):
        # linux.library_list uses "Pid" (capital P, lowercase id) not "PID"
        p = row.get("Pid") or row.get("PID")
        if p:
            dll_map.setdefault(p, []).append(row.get("Path") or "")

    # ── Phase 3: Binary Carving ───────────────────────────────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'Carving memory segments', 'progress': 50})
    mkey = MALFIND_KEY[detected_os]
    if telemetry.get(mkey):
        broadcast_log(f"Carving {len(telemetry[mkey])} injected segments...")
        try:
            cmd = ["vol", "-f", dump_path, "-s", "/app/symbols",
                   "-o", str(carve_dir), "-r", "json", mkey, "--dump"]
            subprocess.run(cmd, capture_output=True, timeout=180)
        except Exception as e:
            logger.error(f"Carving failed: {e}")

    # ── Phase 4: Scoring & Adaptive Enrichment ────────────────────────────────
    self.update_state(state='PROGRESS', meta={'step': 'AI scoring + enrichment', 'progress': 60})

    pslist_rows = telemetry.get(PSLIST_KEY[detected_os], [])
    nkey        = NETSCAN_KEY[detected_os]

    malfind_pids = {_pid(p) for p in telemetry.get(mkey, []) if _pid(p)}
    network_pids = {_pid(p) for p in telemetry.get(nkey, []) if _pid(p)}
    carved_files = list(carve_dir.glob("*.dmp"))
    binary_insights: dict = {}
    process_scores: list  = []

    # Suspicious parent processes (common abuse vectors)
    SUSPICIOUS_PARENTS = {
        "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "regsvr32.exe", "rundll32.exe",
        "bash", "sh", "python3", "python", "perl", "ruby",
    }

    for proc in pslist_rows:
        pid = _pid(proc)
        if not pid:
            continue

        ppid        = parent_map.get(pid, _ppid(proc))
        name        = _name(proc)
        parent_proc = next((p for p in pslist_rows if _pid(p) == ppid), {})
        parent_name = _name(parent_proc)

        # RWX count from malfind + proc.Maps (Linux/mac)
        rwx_malfind = len([p for p in telemetry.get(mkey, []) if _pid(p) == pid])
        rwx_maps = len([
            r for r in telemetry.get("linux.proc.Maps", [])
            if _pid(r) == pid and "rwx" in _flags(r).lower()
        ])
        rwx_count = rwx_malfind + rwx_maps

        # Suspicious library paths (non-system paths)
        if detected_os == "windows":
            suspicious_libs = [d for d in dll_map.get(pid, [])
                               if d and not any(p in d.lower() for p in ["system32", "syswow64", "\\windows\\"])]
        else:
            suspicious_libs = [d for d in dll_map.get(pid, [])
                               if d and not any(p in d for p in ["/lib/", "/usr/lib/", "/usr/local/lib/"])]

        features = {
            "name":             name,
            "parent_name":      parent_name,
            "threads":          _threads(proc),
            "handles":          _handles(proc),
            "rwx_segments":     rwx_count,
            "has_network":      pid in network_pids,
            "has_injection":    (pid in malfind_pids or
                                 any(str(pid) in f.name for f in carved_files) or
                                 bool(rootkit["ssdt_hooks"] or rootkit["syscall_hooks"])),
            "capa_count":       len(suspicious_libs),
            "parent_suspicious": parent_name.lower() in SUSPICIOUS_PARENTS,
        }

        verdict_data = lucy_engine.score_process(features)

        # Adaptive deep-dive on suspicious processes
        carve_file_for_entropy = next((f for f in carved_files if str(pid) in f.name), None)
        if verdict_data["score"] > 0.4 or features["has_injection"]:
            if carve_file_for_entropy:
                broadcast_log(f"Deep analysis: {name} (PID {pid})")
                insights = {
                    "capa":  _run_capa(carve_file_for_entropy),
                    "floss": _run_floss(carve_file_for_entropy),
                }
                features["capa_count"] = len(insights["capa"])
                verdict_data = lucy_engine.score_process(features)
                binary_insights[pid] = insights

        # Entropy of carved segment (if available)
        entropy_val = _calc_entropy(carve_file_for_entropy) if carve_file_for_entropy else 0.0

        process_scores.append(verdict_data["score"])

        # ── Neo4j Sync ────────────────────────────────────────────────────────
        broadcast_log(f"Syncing PID {pid} ({name}) → Neo4j | verdict={verdict_data['verdict']}")
        metadata = {
            "SID":             str(proc.get("SessionId", proc.get("UID", proc.get("uid", "0")))),
            "CommandLine":     cmdline_map.get(pid, _cmdline(proc)),
            "BashHistory":     bash_map.get(pid, []),
            "Score":           verdict_data["score"],
            "Verdict":         verdict_data["verdict"],
            "Reasoning":       verdict_data["reasoning"],
            "FLOSS":           binary_insights.get(pid, {}).get("floss", []),
            "CAPA":            binary_insights.get(pid, {}).get("capa", []),
            "Malicious":       verdict_data["verdict"] == "MALICIOUS",
            "RWX":             rwx_count,
            "OS":              detected_os,
            "SuspiciousLibs":  suspicious_libs[:5],
            "RootkitHooks":    (rootkit["ssdt_hooks"] + rootkit["syscall_hooks"] +
                                rootkit["idt_hooks"] + rootkit["afinfo_hooks"]),
            "SuspiciousServices": rootkit["suspicious_services"][:5],
            "IsHidden":       pid in hidden_pids,
            "Entropy":        entropy_val,
        }
        neo4j_conn.insert_process(dump_id, pid, ppid, name, metadata)

    # ── Network Connection Sync ───────────────────────────────────────────────
    for conn in telemetry.get(nkey, []):
        pid = _pid(conn)
        if not pid:
            continue
        try:
            neo4j_conn.insert_network_connection(
                dump_id, pid,
                _local_addr(conn), _local_port(conn),
                _remote_addr(conn), _remote_port(conn),
                _proto(conn),
            )
        except Exception as e:
            logger.error(f"Neo4j network insert failed: {e}")

    # ── Final Verdict ─────────────────────────────────────────────────────────
    max_score     = max(process_scores) if process_scores else 0.0
    risk_pct      = round(max_score * 100, 1)
    verdict_label = "MALICIOUS" if max_score > 0.75 else "SUSPICIOUS" if max_score > 0.4 else "CLEAN"

    broadcast_log(f"=== Analysis complete: {len(process_scores)} processes | "
                  f"{detected_os.upper()} | Verdict: {verdict_label} ({risk_pct}%) ===")

    total_hooks = (rootkit["ssdt_hooks"] + rootkit["syscall_hooks"] +
                   rootkit["idt_hooks"] + rootkit["afinfo_hooks"])
    if total_hooks:
        broadcast_log(
            f"ROOTKIT INDICATORS FOUND: "
            f"SSDT={rootkit['ssdt_hooks']} | Syscall={rootkit['syscall_hooks']} | "
            f"IDT={rootkit['idt_hooks']} | AfInfo={rootkit['afinfo_hooks']}",
            level="WARNING"
        )

    # ── Persist case file so Case History shows real scores ──────────────────
    try:
        cases_dir = workspace_path("cases")
        case_data = {
            "dump_id":     dump_id,
            "detected_os": detected_os,
            "verdict":     {"risk_score": risk_pct, "classification": verdict_label},
            "process_count": len(process_scores),
            "rootkit_hooks": total_hooks,
            "timestamp":   datetime.now().isoformat(),
        }
        with open(cases_dir / f"{dump_id}.json", "w") as f:
            json.dump(case_data, f, indent=2)
        broadcast_log(f"Case file saved: {dump_id}.json")
    except Exception as e:
        logger.error(f"Case file save failed: {e}")

    # ── Webhook Notification ──────────────────────────────────────────────────
    try:
        webhook_url = redis_client.get("memhunt:webhook_url") or ""
        if verdict_label == "MALICIOUS":
            _send_webhook(webhook_url, dump_id, verdict_label, risk_pct)
    except Exception as e:
        logger.error(f"Webhook notification error: {e}")

    self.update_state(state='SUCCESS', meta={'progress': 100})
    return {
        "status":      "SUCCESS",
        "dump_id":     dump_id,
        "detected_os": detected_os,
        "ai_verdict":  {"risk_score": risk_pct, "classification": verdict_label},
    }
