from app.scanner.active.checks.a03.error_based_injection_indicator import (
    ErrorBasedInjectionIndicatorCheck,
)
from app.scanner.active.checks.registry import register_check

register_check(ErrorBasedInjectionIndicatorCheck())
