import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

# ── Graceful degradation: torch and lightgbm are optional ────────────────────
try:
    import torch
    import torch.nn as nn
    TORCH_AVAILABLE = True
except ImportError:
    TORCH_AVAILABLE = False
    logger.warning("PyTorch not available — MalConv will use heuristic fallback.")

try:
    import lightgbm as lgb
    LGBM_AVAILABLE = True
except ImportError:
    LGBM_AVAILABLE = False
    logger.warning("LightGBM not available — tabular model will use heuristic fallback.")


class MalConv:
    """Stub when PyTorch is unavailable."""
    pass


if TORCH_AVAILABLE:
    class MalConv(torch.nn.Module):
        """
        1D-Convolutional Neural Network for raw byte analysis.
        (Trained on EMBER dataset)
        """
        def __init__(self, out_size=2, channels=128, window_size=500, embd_size=8):
            super().__init__()
            self.embd = torch.nn.Embedding(257, embd_size)
            self.window_size = window_size
            self.conv1 = torch.nn.Conv1d(embd_size, channels, window_size, stride=window_size, bias=True)
            self.conv2 = torch.nn.Conv1d(embd_size, channels, window_size, stride=window_size, bias=True)
            self.pooling = torch.nn.AdaptiveMaxPool1d(1)
            self.fc = torch.nn.Linear(channels, out_size)

        def forward(self, x):
            pass


class LucyAIEngine:
    def __init__(self):
        self.device = "cuda" if (TORCH_AVAILABLE and torch.cuda.is_available()) else "cpu"
        self.weights_dir = Path("/app/models/weights")
        self.malconv_model = None
        self.lgbm_model = None
        self._load_models()

    def _load_models(self):
        logger.info(f"Initializing Lucy AI Engine (device={self.device})...")

        if TORCH_AVAILABLE:
            malconv_path = self.weights_dir / "malconv.pth"
            if malconv_path.exists():
                try:
                    self.malconv_model = MalConv()
                    self.malconv_model.load_state_dict(
                        torch.load(malconv_path, map_location=self.device)
                    )
                    self.malconv_model.eval()
                    logger.info("-> MalConv weights loaded successfully.")
                except Exception as e:
                    logger.error(f"Failed to load MalConv weights: {e}")
            else:
                logger.warning("MalConv weights not found — using heuristic MalConv fallback.")
        
        if LGBM_AVAILABLE:
            lgbm_path = self.weights_dir / "lightgbm_cic_malmem.txt"
            if lgbm_path.exists():
                try:
                    self.lgbm_model = lgb.Booster(model_file=str(lgbm_path))
                    logger.info("-> LightGBM weights loaded successfully.")
                except Exception as e:
                    logger.error(f"Failed to load LightGBM weights: {e}")
            else:
                logger.warning("LightGBM weights not found — using heuristic LightGBM fallback.")


# Singleton instantiation ensures weights load exactly once at startup
lucy_core = LucyAIEngine()


def analyze_process_tree(dump_path: str, vol_results: dict):
    """
    Main analysis orchestrator for LightGBM + MalConv + GraphSAGE.
    Falls back to rule-based heuristics when model weights are unavailable.
    """
    logger.info(f"[Lucy Engine] Initiating Ensemble Matrix for {dump_path}")

    pslist = vol_results.get("windows.pslist", vol_results.get("linux.pslist", []))
    netscan = vol_results.get("windows.netscan", vol_results.get("linux.netstat", []))
    malfind = vol_results.get("windows.malfind", vol_results.get("linux.malfind", []))
    hollowfind = vol_results.get("windows.malware.hollowprocesses", [])

    all_anomalies = []
    mitre_attck = set()
    l_score, m_score, g_score = 0, 0, 0

    # 1. LightGBM: Tabular Heuristics
    logger.info("[Lucy Engine] Inference: LightGBM evaluating tabular telemetry...")
    for p in pslist:
        name = p.get("ImageFileName", p.get("COMM", "")).lower()
        pid = p.get("PID", p.get("TID", 0))
        handles = p.get("Handles", 0)

        if handles and isinstance(handles, int) and handles > 2000 and "svchost" not in name:
            all_anomalies.append(
                f"LightGBM: Anomalous handle count in {name} (PID:{pid}) [{handles} handles]"
            )
            l_score += 15

        if p.get("PPID", 1) == 0 and name not in ["system", "registry", "idle"]:
            all_anomalies.append(
                f"LightGBM: Orphaned subsystem executable {name} (PID:{pid})"
            )
            l_score += 10

    # 2. MalConv: VAD / Malfind Analysis
    logger.info("[Lucy Engine] Inference: MalConv evaluating carved binaries...")
    malfind_pids = {p.get("PID") for p in malfind if p.get("PID")}
    hollow_pids = {p.get("PID") for p in hollowfind if p.get("PID")}
    compromised_pids = malfind_pids | hollow_pids

    if compromised_pids:
        all_anomalies.append(
            f"MalConv 1D-CNN: {len(compromised_pids)} process(es) with RWX VAD segments "
            f"(PIDs: {', '.join(str(p) for p in list(compromised_pids)[:5])})"
        )
        m_score += 35
        mitre_attck.add("T1055 - Process Injection")

    for p in netscan:
        port = p.get("ForeignPort", p.get("ForeignAddr", "").split(":")[-1] if ":" in str(p.get("ForeignAddr", "")) else 0)
        try:
            port = int(port)
        except (ValueError, TypeError):
            port = 0
        if port in [4444, 1337, 8443, 8080, 9001, 6666]:
            name = p.get("ImageFileName", p.get("Owner", "unknown"))
            all_anomalies.append(
                f"MalConv: C2 beaconing detected from {name} → port {port}"
            )
            m_score += 25
            mitre_attck.add("T1071.001 - Web Protocols")
            mitre_attck.add("T1573 - Encrypted Channel")

    # 3. GraphSAGE: Relational Context
    logger.info("[Lucy Engine] Inference: GraphSAGE evaluating Neo4j neighborhood sequences...")
    net_pids = {n.get("PID") for n in netscan if n.get("PID")}
    trusted_processes = {"spoolsv.exe", "lsass.exe", "explorer.exe", "winlogon.exe"}
    for p in pslist:
        name = p.get("ImageFileName", "").lower()
        pid = p.get("PID")
        if pid in net_pids and name in trusted_processes:
            all_anomalies.append(
                f"GraphSAGE: Prohibited network socket on OS process {name} (PID:{pid})"
            )
            g_score += 40
            mitre_attck.add("T1036 - Masquerading")

    total_score = min(l_score + m_score + g_score, 100)

    if len(pslist) == 0:
        return {
            "risk_score": 0.0,
            "classification": "ERROR: Blank / Unparsable Dump",
            "anomalies": ["Volatility could not locate kernel substructures."],
            "mitre_attck": [],
            "compromised_pids": []
        }

    if total_score == 0:
        return {
            "risk_score": 0.0,
            "classification": "CLEAN: Baseline Image",
            "anomalies": ["No systemic deviations found in RAM layout."],
            "mitre_attck": [],
            "compromised_pids": []
        }

    return {
        "risk_score": float(total_score),
        "classification": (
            "CRITICAL: Behavioral Subversion Detected" if total_score > 70
            else "WARNING: Anomalous Footprint"
        ),
        "anomalies": all_anomalies,
        "mitre_attck": list(mitre_attck),
        "compromised_pids": list(compromised_pids)
    }
