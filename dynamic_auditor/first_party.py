"""Shared reverse-DNS first-party inference matching DynamicAuditManager.kt."""

from typing import List, Optional

REVERSE_DNS_TOP_TLDS = ("com", "org", "net", "io", "co", "pk", "ru", "tech", "app")


def derive_first_party_hints(package_name: Optional[str]) -> List[str]:
    """Derives strict reverse-DNS first-party domains matching DynamicAuditManager.startSession()."""
    if not package_name:
        return []
    parts = [p for p in package_name.lower().split(".") if p]
    if len(parts) >= 2 and parts[0] in REVERSE_DNS_TOP_TLDS:
        return [f"{parts[1]}.{parts[0]}"]
    return []
