from app.scanner.active.checks.a07.insecure_session_cookie import InsecureSessionCookieCheck
from app.scanner.active.checks.registry import register_check

register_check(InsecureSessionCookieCheck())
