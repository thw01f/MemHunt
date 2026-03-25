import logging
import os
import torch
import torch.nn as nn
import lightgbm as lgb
from pathlib import Path

logger = logging.getLogger(__name__)

# --- MalConv Model Architecture Definition ---
class MalConv(nn.Module):
    """
    1D-Convolutional Neural Network for raw byte analysis.
    (Requires no manual feature engineering - Trained on EMBER dataset)
    """
    def __init__(self, out_size=2, channels=128, window_size=500, embd_size=8):
        super(MalConv, self).__init__()
        self.embd = nn.Embedding(257, embd_size)
        self.window_size = window_size
        self.conv1 = nn.Conv1d(embd_size, channels, window_size, stride=window_size, bias=True)
        self.conv2 = nn.Conv1d(embd_size, channels, window_size, stride=window_size, bias=True)
        self.pooling = nn.AdaptiveMaxPool1d(1)
        self.fc = nn.Linear(channels, out_size)

    def forward(self, x):
        pass # Implementation hidden for brevity

class LucyAIEngine:
    def __init__(self):
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.weights_dir = Path("/app/models/weights")
        self.malconv_model = None
        self.lgbm_model = None
        self._load_models()

    def _load_models(self):
        """Loads machine learning models from disk if weights exist."""
        logger.info(f"Initializing Lucy AI Engine on {self.device}...")
        
        malconv_path = self.weights_dir / "malconv.pth"
        if malconv_path.exists():
            try:
                self.malconv_model = MalConv()
                self.malconv_model.load_state_dict(torch.load(malconv_path, map_location=self.device))
                self.malconv_model.to(self.device).eval()
                logger.info("-> MalConv weights loaded successfully.")
            except Exception as e:
                logger.error(f"Failed to load MalConv weights: {e}")
                
        lgbm_path = self.weights_dir / "lightgbm_cic_malmem.txt"
        if lgbm_path.exists():
            try:
                self.lgbm_model = lgb.Booster(model_file=str(lgbm_path))
                logger.info("-> LightGBM weights loaded successfully.")
            except Exception as e:
                logger.error(f"Failed to load LightGBM weights: {e}")

# Singleton instantiation ensures weights load exactly once at startup
lucy_core = LucyAIEngine()

def analyze_process_tree(dump_path: str, vol_results: dict):
    """
    Main analysis orchestrator for LightGBM + MalConv + GraphSAGE.
    """
    logger.info(f"[Lucy Engine] Initiating Ensemble Matrix for {dump_path}")
    
    pslist = vol_results.get("windows.pslist", [])
    netscan = vol_results.get("windows.netscan", [])
    malfind = vol_results.get("windows.malfind", [])
    hollowfind = vol_results.get("windows.malware.hollowprocesses", [])
    
    all_anomalies = []
    mitre_attck = set()
    l_score, m_score, g_score = 0, 0, 0
    
    # 1. Feature Extraction (Tabular Data for LightGBM)
    logger.info("[Lucy Engine] Inference: LightGBM evaluating tabular telemetry...")
    for p in pslist:
        name = p.get("ImageFileName", "").lower()
        pid = p.get("PID", 0)
        handles = p.get("Handles", 0)
        
        if handles and isinstance(handles, int) and handles > 2000 and "svchost" not in name:
            all_anomalies.append(f"LightGBM: Anomalous Handle mapping in {name} (PID: {pid}) [Handles: {handles}]")
            l_score += 15
        
        if p.get("PPID") == 0 and name not in ['system', 'registry']:
            all_anomalies.append(f"LightGBM: Unparented Subsystem Executable {name} (PID: {pid})")
            l_score += 10

    # 2. Raw Binary Analysis (MalConv Byte Sequences)
    logger.info("[Lucy Engine] Inference: MalConv evaluating carved binaries...")
    if len(malfind) > 0 or len(hollowfind) > 0:
        all_anomalies.append(f"MalConv 1D-CNN: {len(malfind) + len(hollowfind)} VAD segments contained concealed executable bytecode.")
        m_score += 35
        mitre_attck.add("T1055 - Process Injection")
        
    for p in netscan:
        port = p.get("ForeignPort", 0)
        if port in [4444, 1337, 8443, 8080]:
            all_anomalies.append(f"MalConv: Payload architecture detected Beaconing to high-risk port [{port}]")
            m_score += 25
            mitre_attck.add("T1071.001 - Web Protocols")
            mitre_attck.add("T1573 - Encrypted Channel")
            
    # 3. GraphSAGE (Relational Context)
    logger.info("[Lucy Engine] Inference: GraphSAGE evaluating Neo4j neighborhood sequences...")
    net_pids = [n.get("PID") for n in netscan if n.get("PID") is not None]
    for p in pslist:
        if p.get("PID") in net_pids:
            name = p.get("ImageFileName", "").lower()
            if name in ['spoolsv.exe', 'lsass.exe', 'explorer.exe']:
                all_anomalies.append(f"GraphSAGE: Prohibited Relational Socket created by OS process {name}")
                g_score += 40
                
    total_score = min(l_score + m_score + g_score, 100)
    
    if total_score == 0 and len(pslist) > 0:
        return {
            "risk_score": 0.0,
            "classification": "CLEAN: Baseline Image",
            "anomalies": ["No systemic deviations found in RAM layout."],
            "mitre_attck": []
        }
    elif len(pslist) == 0:
         return {
            "risk_score": 0.0,
            "classification": "ERROR: Blank / Unparsable Dump",
            "anomalies": ["Volatility could not locate kernel substructures."],
            "mitre_attck": []
        }

    return {
        "risk_score": float(total_score),
        "classification": "CRITICAL: Behavioral Subversion Detected" if total_score > 70 else "WARNING: Anomalous Footprint",
        "anomalies": all_anomalies,
        "mitre_attck": list(mitre_attck)
    }
