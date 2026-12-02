import os
from dataclasses import dataclass
from pathlib import Path
from dotenv import load_dotenv

SUPPORTED_PROVIDERS = ("groq", "openai", "anthropic", "gemini")


@dataclass(frozen=True)
class Settings:
    mode: str = "demo"
    detector_provider: str = "groq"
    target_provider: str = "groq"
    detector_model: str = ""
    target_model: str = ""
    groq_api_key: str = ""
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    # Backward-compatible alias for the original Groq-only configuration.
    provider_key: str = ""
    gateway_key: str = ""
    audit_db: str = "data/audit.db"
    ml_model_path: str = "models/prompt_injection_low_fp.joblib"
    protected_output_values: tuple[str, ...] = ()
    timeout: float = 20

    def key_for(self, provider: str) -> str:
        return {"groq": self.groq_api_key or self.provider_key,
                "openai": self.openai_api_key,
                "anthropic": self.anthropic_api_key,
                "gemini": self.gemini_api_key}.get(provider, "").strip()

    def provider_keys(self) -> tuple[str, ...]:
        return tuple(filter(None, (self.key_for(name) for name in SUPPORTED_PROVIDERS)))

    def validate(self):
        if self.mode not in {"demo", "live"}:
            raise ValueError("APP_MODE must be demo or live")
        for role, provider in (("DETECTOR", self.detector_provider), ("TARGET", self.target_provider)):
            if provider not in SUPPORTED_PROVIDERS:
                raise ValueError(f"{role}_PROVIDER must be one of: {', '.join(SUPPORTED_PROVIDERS)}")
        if self.mode == "live":
            missing = []
            if not self.detector_model.strip(): missing.append("DETECTOR_MODEL")
            if not self.target_model.strip(): missing.append("TARGET_MODEL")
            if not self.key_for(self.detector_provider): missing.append(f"{self.detector_provider.upper()}_API_KEY")
            if not self.key_for(self.target_provider): missing.append(f"{self.target_provider.upper()}_API_KEY")
            if len(self.gateway_key) < 24: missing.append("GATEWAY_API_KEY (24+ characters)")
            if missing:
                raise ValueError("Live mode is missing: " + ", ".join(dict.fromkeys(missing)))
        if not 1 <= self.timeout <= 120:
            raise ValueError("Provider timeout must be between 1 and 120 seconds")
        return self

    @classmethod
    def from_env(cls):
        load_dotenv(Path(__file__).resolve().parents[1] / ".env")
        shared_provider = os.getenv("LLM_PROVIDER", "groq").lower().strip()
        return cls(mode=os.getenv("APP_MODE", "demo").lower().strip(),
                   detector_provider=os.getenv("DETECTOR_PROVIDER", shared_provider).lower().strip(),
                   target_provider=os.getenv("TARGET_PROVIDER", shared_provider).lower().strip(),
                   groq_api_key=os.getenv("GROQ_API_KEY", ""),
                   openai_api_key=os.getenv("OPENAI_API_KEY", ""),
                   anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", ""),
                   gemini_api_key=os.getenv("GEMINI_API_KEY", ""),
                   detector_model=os.getenv("DETECTOR_MODEL", ""),
                   target_model=os.getenv("TARGET_MODEL", ""),
                   gateway_key=os.getenv("GATEWAY_API_KEY", ""),
                   audit_db=os.getenv("AUDIT_DB", "data/audit.db"),
                   ml_model_path=os.getenv("ML_MODEL_PATH", "models/prompt_injection_low_fp.joblib"),
                   protected_output_values=tuple(v for v in os.getenv("PROTECTED_OUTPUT_VALUES", "").split("|") if v),
                   timeout=float(os.getenv("PROVIDER_TIMEOUT_SECONDS", "20"))).validate()
