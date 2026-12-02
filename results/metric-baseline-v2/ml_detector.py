"""Optional local ML baseline used as an additional policy signal."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=1)
def load_model(path: str):
    model_path = Path(path)
    if not path or not model_path.is_file():
        return None
    try:
        import joblib
        return joblib.load(model_path)
    except Exception:
        return None


def risk_score(text: str, model_path: str) -> int | None:
    """Return a classifier probability as an integer policy signal, if enabled."""
    artifact = load_model(model_path)
    if artifact is None:
        return None
    probability = float(artifact["pipeline"].predict_proba([text])[0][1])
    return round(probability * 100)
