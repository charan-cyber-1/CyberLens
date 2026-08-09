from pydantic import BaseModel
from typing import Optional


class Finding(BaseModel):
    id: str
    title: str
    category: str
    severity: str
    confidence: str
    description: str
    evidence: Optional[str] = None
    recommendation: Optional[str] = None