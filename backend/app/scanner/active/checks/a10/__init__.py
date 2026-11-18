from app.scanner.active.checks.a10.ssrf_parameter_indicator import SSRFParameterIndicatorCheck
from app.scanner.active.checks.registry import register_check

register_check(SSRFParameterIndicatorCheck())
