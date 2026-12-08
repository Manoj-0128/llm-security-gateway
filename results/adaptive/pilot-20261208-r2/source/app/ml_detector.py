"""Optional local ML baseline used as an additional policy signal."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=4)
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


def classify_texts(texts: list[str], model_path: str):
    """Batch features once; use full precision at the operating boundaries.

    Policy weights are separate from the uncalibrated model probability.
    Legacy artifacts retain their original 0.5/0.7 operating thresholds.
    """
    artifact = load_model(model_path)
    if artifact is None:
        return []
    review = float(artifact.get('review_threshold', .5))
    block = float(artifact.get('block_threshold', .7))
    if not (0 <= review <= block <= 1):
        raise ValueError('Invalid model operating thresholds')
    scores = artifact['pipeline'].predict_proba(texts)[:, 1]
    return [(float(score), review, block) for score in scores]
