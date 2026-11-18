from app.scanner.active.checks.a06.outdated_server_banner import OutdatedServerBannerCheck
from app.scanner.active.checks.registry import register_check

register_check(OutdatedServerBannerCheck())
