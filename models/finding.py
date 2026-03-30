from pydantic import BaseModel
from enum import Enum
from typing import Optional
from datetime import datetime


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    target: str
    port: Optional[int] = None
    service: Optional[str] = None
    description: str
    evidence: str           # o que foi encontrado
    impact: str             # o que um atacante real poderia fazer
    recommendation: str
    tool_used: str
    timestamp: datetime = None

    def model_post_init(self, __context):
        if self.timestamp is None:
            self.timestamp = datetime.now()
