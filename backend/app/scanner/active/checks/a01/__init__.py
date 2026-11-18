from app.scanner.active.checks.a01.exposed_admin_paths import ExposedAdminPathsCheck
from app.scanner.active.checks.registry import register_check

register_check(ExposedAdminPathsCheck())
