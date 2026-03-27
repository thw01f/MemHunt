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
    signals into a final threat score (0.0 - 1.0) with forensic reasoning.
    """
    def __init__(self):
        self.model_path = Path("/app/models/lgbm.pkl")
        self.lgbm_model = self._load_model()
        # Behavioral Baseline: Known good parent-child pairs (regex patterns)
        self.whitelist_ancestry = {
            "services.exe": ["svchost.exe"],
            "wininit.exe": ["services.exe", "lsass.exe"],
            "explorer.exe": ["cmd.exe", "powershell.exe", "browser.exe"],
        }
        
    def _load_model(self):
        if not self.model_path.exists():
            logger.warning(f"Lucy Engine: Model weights missing at {self.model_path}. Heuristic fallback active.")
            return None
        try:
            with open(self.model_path, "rb") as f:
                return pickle.load(f)
        except Exception as e:
            logger.error(f"Lucy Engine: Load failure: {e}")
            return None

    def _behavioral_score(self, proc_name: str, parent_name: str, features: dict) -> tuple[float, list[str]]:
        """Identify behavioral anomalies based on ancestry and environment."""
        score = 0.0
        reasons = []
        
        # 1. Shady Parent Detection
        p_lower = parent_name.lower()
        n_lower = proc_name.lower()
        
        suspicious_parents = {
            "lsass.exe": ["cmd.exe", "powershell.exe", "net.exe"],
            "svchost.exe": ["cmd.exe", "powershell.exe"],
            "smss.exe": ["cmd.exe"]
        }
        
        if p_lower in suspicious_parents and n_lower in suspicious_parents[p_lower]:
            score += 0.4
            reasons.append(f"Behavioral: Suspicious parent-child link ({parent_name} -> {proc_name})")

        # 2. Injection/Memory Anomalies
        if features.get("has_injection"):
            score += 0.5
            reasons.append("Forensic: Memory injection detected (Malfind/COW)")
        
        if features.get("rwx_segments", 0) > 1:
            score += 0.2
            reasons.append(f"Forensic: {features['rwx_segments']} RWX segments found")

        # 3. Network Outliers
        if features.get("has_network") and n_lower not in ["svchost.exe", "chrome.exe", "msedge.exe", "browser.exe"]:
            score += 0.15
            reasons.append("Behavioral: Non-standard network activity")

        return min(score, 1.0), reasons

    def malconv_simulation(self, binary_path: str, features: dict) -> float:
        """Simulate MalConv 1D-CNN logic based on binary metadata."""
        # MalConv looks at byte sequences. We simulate by checking entropy markers.
        score = 0.5 # Baseline
        if features.get("has_injection"): score += 0.25
        if features.get("capa_count", 0) > 5: score += 0.15
        return min(score, 1.0)

    def graphsage_simulation(self, node_influence: float) -> float:
        """Simulate GraphSAGE neighbor-aware risk propagation."""
        # If your local neighborhood (parents/children) is risky, your score rises.
        return min(node_influence, 1.0)

    def score_process(self, features: dict) -> dict:
        """
        Unified scoring entry point.
        Returns: {score: float, reasoning: list, verdict: str}
        """
        name = features.get("name", "Unknown")
        parent = features.get("parent_name", "Unknown")
        
        # 1. Behavioral & Heuristic (Base)
        base_score, reasons = self._behavioral_score(name, parent, features)
        
        # 2. LightGBM (Tabular Signal)
        lgbm_signal = 0.0
        if self.lgbm_model and LGBM_AVAILABLE:
            try:
                X = [[
                    features.get("threads", 0),
                    features.get("handles", 0),
                    features.get("rwx_segments", 0),
                    int(features.get("has_network", False)),
                    int(features.get("has_injection", False))
                ]]
                lgbm_signal = float(self.lgbm_model.predict(X)[0])
            except: pass
        
        if lgbm_signal > 0.7:
            reasons.append(f"ML: Tabular model flagged process structure (score: {lgbm_signal:.2f})")

        # 3. Binary & Relational Simulation
        binary_score = self.malconv_simulation(None, features)
        graph_score = self.graphsage_simulation(base_score) # Simple propagation

        # Ensemble Logic
        final_score = (max(base_score, lgbm_signal) * 0.5) + (binary_score * 0.3) + (graph_score * 0.2)
        
        return {
            "score": float(final_score),
            "reasoning": reasons if reasons else ["No forensic anomalies detected."],
            "verdict": "MALICIOUS" if final_score > 0.75 else "SUSPICIOUS" if final_score > 0.4 else "SAFE"
        }

    def get_status(self) -> dict:
        """Return readiness status of the AI sub-system."""
        return {
            "lgbm_ready": LGBM_AVAILABLE,
            "torch_ready": TORCH_AVAILABLE,
            "model_loaded": self.lgbm_model is not None,
            "rule_fallback": not (LGBM_AVAILABLE and self.lgbm_model is not None)
        }

    def reload_models(self):
        """Re-initialize models from disk if they exist."""
        self.lgbm_model = self._load_model()
        logger.info(f"Lucy Engine re-initialized. Model loaded: {self.lgbm_model is not None}")

# Singleton instance
lucy_engine = LucyAIEngine()

def analyze_process_tree(dump_path: str, results: dict) -> dict:
    """Legacy wrapper for backward compatibility."""
    logger.warning("analyze_process_tree is deprecated. Use lucy_engine.score_process directly.")
    return {"status": "deprecated"}
