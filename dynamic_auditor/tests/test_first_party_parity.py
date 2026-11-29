import os
import re

from dynamic_auditor.first_party import REVERSE_DNS_TOP_TLDS, derive_first_party_hints


def test_python_kotlin_top_tlds_parity():
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    kt_path = os.path.join(
        repo_root,
        "android_app", "app", "src", "main", "java", "com", "fyp",
        "androidguard", "services", "DynamicAuditManager.kt",
    )
    with open(kt_path, "r", encoding="utf-8") as f:
        kt_source = f.read()

    match = re.search(r"val\s+topTlds\s*=\s*setOf\(([^)]+)\)", kt_source)
    assert match is not None, "Could not locate topTlds setOf(...) in DynamicAuditManager.kt"
    kotlin_tlds = tuple(re.findall(r'"([^"]+)"', match.group(1)))

    assert set(REVERSE_DNS_TOP_TLDS) == set(kotlin_tlds)
    assert REVERSE_DNS_TOP_TLDS == kotlin_tlds


def test_derive_first_party_hints_cases():
    assert derive_first_party_hints("app.netmirror.netmirrornew") == ["netmirror.app"]
    assert derive_first_party_hints("com.yandex.yango") == ["yandex.com"]
    assert derive_first_party_hints("io.bramerz.kfc") == ["bramerz.io"]
    assert derive_first_party_hints("sinet.startup.inDriver") == []
    assert derive_first_party_hints("qibla.compass.finddirection.hijricalendar") == []
    assert derive_first_party_hints(None) == []
