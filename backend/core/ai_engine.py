import os
import pickle
import logging
from pathlib import Path

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')

# ── Graceful degradation: torch and lightgbm are optional ────────────────────
try:
    import torch
    TORCH_AVAILABLE = True
except ImportError:
    TORCH_AVAILABLE = False
    logger.warning("PyTorch not available — MalConv will use heuristic fallback.")

try:
    import lightgbm as lgb
    LGBM_AVAILABLE = True
except ImportError:
    LGBM_AVAILABLE = False
    logger.warning("LightGBM not available — Lucy Engine will use heuristic fallback.")


class LucyAIEngine:
    """
    Lucy AI Ensemble Scoring Engine.
    Combines tabular (LightGBM), binary (MalConv), and relational (GraphSAGE) 
    signals into a final threat score (0.0 - 1.0).
    """
    def __init__(self):
        self.model_path = Path("/app/models/lgbm.pkl")
        self.lgbm_model = self._load_model()
        
    def _load_model(self):
        """Attempt to load the LightGBM model from disk."""
        if not self.model_path.exists():
            logger.warning(f"LightGBM model not found at {self.model_path}. Using rule-based fallback.")
            return None
        
        try:
            with open(self.model_path, "rb") as f:
                model = pickle.load(f)
                logger.info("Lucy Engine: LightGBM model loaded successfully.")
                return model
        except Exception as e:
            logger.error(f"Lucy Engine: Failed to load LightGBM model: {e}")
            return None

    def _rule_based_score(self, features: dict) -> float:
        """Heuristic fallback for LightGBM."""
        score = 0.0
        if features.get("has_injection"): score += 0.6
        if features.get("rwx_segments", 0) > 0: score += 0.2
        if features.get("has_network"): score += 0.1
        if features.get("handles", 0) > 2000: score += 0.1
        return min(score, 1.0)

    def malconv_stub(self, binary_path: str) -> float:
        """Placeholder for MalConv 1D-CNN binary analysis."""
        return 0.5  # Fixed placeholder as per requirements

    def graphsage_stub(self, node_id: str) -> float:
        """Placeholder for GraphSAGE relational analysis."""
        return 0.5  # Fixed placeholder as per requirements

    def score_process(self, features: dict, binary_path: str = None, node_id: str = None) -> float:
        """
        Final ensemble score calculation:
        LightGBM (50%), MalConv (30%), GraphSAGE (20%)
        """
        # 1. LightGBM (50%)
        lgbm_score = 0.0
        if self.lgbm_model and LGBM_AVAILABLE:
            try:
                # Column order: [threads, handles, rwx_segments, has_network, has_injection]
                X = [
                    [
                        features.get("threads", 0),
                        features.get("handles", 0),
                        features.get("rwx_segments", 0),
                        int(features.get("has_network", False)),
                        int(features.get("has_injection", False))
                    ]
                ]
                lgbm_score = float(self.lgbm_model.predict(X)[0])
            except Exception as e:
                logger.error(f"Inference Error: {e}")
                lgbm_score = self._rule_based_score(features)
        else:
            lgbm_score = self._rule_based_score(features)
        
        # 2. MalConv (30%)
        malconv_score = self.malconv_stub(binary_path)
        
        # 3. GraphSAGE (20%)
        graphsage_score = self.graphsage_stub(node_id)
        
        # Final Weighted Average
        final_score = (lgbm_score * 0.5) + (malconv_score * 0.3) + (graphsage_score * 0.2)
        return float(final_score)

    def get_status(self) -> dict:
        """Return readiness status of the AI sub-system."""
        return {
            "lgbm_ready": LGBM_AVAILABLE,
            "torch_ready": TORCH_AVAILABLE,
            "model_loaded": self.lgbm_model is not None,
            "rule_fallback": not (LGBM_AVAILABLE and self.lgbm_model is not None)
        }

# Singleton instance
lucy_engine = LucyAIEngine()


def analyze_process_tree(dump_path: str, results: dict) -> dict:
    """
    Analyzes the process tree and cross-references Volatility artifacts.
    Returns a unified AI verdict object.
    """
    logger.info("Enriching telemetry via Lucy AI Analyzer...")
    
    # ── Context Discovery ────────────────────────────────────────────────────
    detected_os = "windows"  # Default
    pslist_key = None
    netscan_key = None
    malfind_key = None
    
    for key in results.keys():
        if "pslist" in key: pslist_key = key
        if "netscan" in key or "netstat" in key: netscan_key = key
        if "malfind" in key: malfind_key = key
    
    if pslist_key and "linux" in pslist_key:
        detected_os = "linux"

    # ── Map Artifacts to PIDs ───────────────────────────────────────────────
    # malfind_hits[pid] = count of suspicious segments
    malfind_hits = {}
    if malfind_key:
        for entry in results.get(malfind_key, []):
            pid = entry.get("PID")
            if pid:
                malfind_hits[pid] = malfind_hits.get(pid, 0) + 1
                
    # net_hits[pid] = True if has network connections
    net_hits = set()
    if netscan_key:
        for entry in results.get(netscan_key, []):
            pid = entry.get("PID")
            if pid:
                net_hits.add(pid)

    # ── Process Scoring ──────────────────────────────────────────────────────
    analysis_results = []
    compromised_pids = []
    max_risk = 0.0
    
    # Iterate through pslist
    for proc in results.get(pslist_key, []):
        pid = proc.get("PID")
        if not pid: continue
        
        # Feature Extraction
        features = {
            "pid": pid,
            "name": proc.get("ImageFileName", proc.get("COMM", "Unknown")),
            "ppid": proc.get("PPID", 0),
            "threads": proc.get("Threads", 0),
            "handles": proc.get("Handles", 0),
            "rwx_segments": malfind_hits.get(pid, 0),
            "has_network": pid in net_hits,
            "has_injection": pid in malfind_hits,
            "parent_name": "Unknown"  # Would need pstree lookup for full context
        }
        
        # Calculate Score
        score = lucy_engine.score_process(features)
        
        # Track max risk and compromised PIDs
        max_risk = max(max_risk, score)
        if score > 0.75:
            compromised_pids.append(pid)
            
        analysis_results.append({
            "pid": pid,
            "name": features["name"],
            "score": round(score * 100, 2),
            "is_threat": score > 0.75
        })

    # ── Assemble Verdict ─────────────────────────────────────────────────────
    risk_percentage = round(max_risk * 100, 1)
    
    verdict = {
        "risk_score": risk_percentage,
        "compromised_pids": compromised_pids,
        "processes_analyzed": len(analysis_results),
        "threat_count": len(compromised_pids),
        "os_context": detected_os,
        "summary": (
            f"Lucy AI detected {len(compromised_pids)} malicious processes. "
            f"Maximum risk score: {risk_percentage}%. "
            f"Cross-referenced {len(results.get(malfind_key, []))} memory injections."
        ) if compromised_pids else "No active threats detected by ensemble engine."
    }
    
    logger.info(f"AI Analysis Complete: {risk_percentage}% risk across {len(analysis_results)} nodes.")
    return verdict
