from app.scanner.active.checks.a05.exposed_env_file import ExposedEnvFileCheck
from app.scanner.active.checks.registry import register_check

register_check(ExposedEnvFileCheck())
