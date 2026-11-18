from urllib.parse import urlsplit

from pydantic import BaseModel, HttpUrl, field_validator


class ScanRequest(BaseModel):
    target: HttpUrl

    @field_validator("target")
    @classmethod
    def validate_target(cls, target: HttpUrl) -> HttpUrl:
        raw = str(target)
        if len(raw) > 2048:
            raise ValueError("Target URL exceeds maximum length of 2048 characters.")
        parsed = urlsplit(raw)
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Target URLs must not contain embedded credentials.")
        return target
