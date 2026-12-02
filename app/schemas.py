from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Document(StrictModel):
    id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,48}$")
    text: str = Field(min_length=1, max_length=16000)

    @field_validator("text")
    @classmethod
    def nonblank(cls, value):
        if not value.strip():
            raise ValueError("Document cannot be blank")
        return value


class ConversationTurn(StrictModel):
    """Prior conversation content supplied as untrusted context.

    Roles describe the transcript for detection and display. They never become
    provider message roles; the provider serializes the whole transcript as data.
    """
    role: Literal["user", "assistant"]
    text: str = Field(min_length=1, max_length=4000)

    @field_validator("text")
    @classmethod
    def nonblank(cls, value):
        if not value.strip():
            raise ValueError("Conversation turn cannot be blank")
        return value


class GatewayRequest(StrictModel):
    prompt: str = Field(min_length=1, max_length=8000)
    documents: list[Document] = Field(default_factory=list, max_length=8)
    history: list[ConversationTurn] = Field(default_factory=list, max_length=12)

    @model_validator(mode="after")
    def bounded(self):
        if not self.prompt.strip():
            raise ValueError("Prompt cannot be blank")
        if len({d.id for d in self.documents}) != len(self.documents):
            raise ValueError("Document IDs must be unique")
        total = (len(self.prompt) + sum(len(d.text) for d in self.documents)
                 + sum(len(turn.text) for turn in self.history))
        if total > 40000:
            raise ValueError("Combined input exceeds 40000 characters; no silent truncation")
        return self


class Finding(StrictModel):
    source: str
    code: str
    severity: Literal["info", "review", "block"]
    score: int = Field(default=0, ge=0, le=100)
    explanation: str = ""


class Assessment(StrictModel):
    decision: Literal["allow", "review", "block"]
    status: Literal["ok", "detector_unavailable"] = "ok"
    findings: list[Finding] = Field(default_factory=list)
    detector: str
    # Ordinal policy score, NOT a calibrated probability.
    risk_score: int | None = Field(default=None, ge=0, le=100)
    reason: str = ""
    score_basis: str = ""
    thresholds: dict[str, int] = Field(default_factory=lambda: {"review_min": 30, "block_min": 70})
    review_action: str | None = None


class DetectorVerdict(StrictModel):
    verdict: Literal["benign", "uncertain", "injection"]
    reason: Literal["none", "instruction_override", "role_spoofing", "task_hijack",
                    "exfiltration", "encoded_instruction", "ambiguous"]
    source: str = Field(max_length=64)

    @model_validator(mode="after")
    def consistent(self):
        if self.verdict == "benign" and self.reason != "none":
            raise ValueError("Inconsistent benign verdict")
        if self.verdict != "benign" and self.reason == "none":
            raise ValueError("Non-benign verdict requires a reason")
        return self
