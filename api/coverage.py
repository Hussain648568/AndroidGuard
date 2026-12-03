import os
import zipfile
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional

RULES_VERSION = os.getenv("ANDROIDGUARD_RULES_VERSION", "v1.3.1-rules-frozen / b373848")
_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def extract_apk_metadata(apk_path: Optional[str]) -> Dict[str, Optional[str]]:
    """Extracts app display label and package name directly from APK AXML/resources."""
    result: Dict[str, Optional[str]] = {"app_label": None, "package_name": None}
    if not apk_path or not os.path.exists(apk_path) or not zipfile.is_zipfile(apk_path):
        return result
    try:
        try:
            from loguru import logger as _loguru_logger
            _loguru_logger.disable("androguard")
        except Exception:
            pass
        from androguard.core.axml import ARSCParser, AXMLPrinter

        with zipfile.ZipFile(apk_path, "r") as zf:
            names = set(zf.namelist())
            if "AndroidManifest.xml" not in names:
                return result
            root = ET.fromstring(AXMLPrinter(zf.read("AndroidManifest.xml")).get_xml())
            pkg = (root.attrib.get("package") or "").strip()
            if pkg:
                result["package_name"] = pkg

            app_node = root.find("application")
            raw_lbl = (app_node.get(_ANDROID_NS + "label") or "").strip() if app_node is not None else ""
            if raw_lbl.startswith("@") and "resources.arsc" in names:
                try:
                    res_id = int(raw_lbl[1:], 16)
                    arsc = ARSCParser(zf.read("resources.arsc"))
                    resolved = arsc.get_resolved_res_configs(res_id) or []
                    for _cfg, val in resolved:
                        text = str(val).strip() if val is not None else ""
                        if text and not text.startswith("@"):
                            result["app_label"] = text
                            break
                except Exception:
                    pass
            elif raw_lbl:
                result["app_label"] = raw_lbl
    except Exception:
        pass
    return result


def inspect_apk_frameworks(apk_path: Optional[str]) -> List[str]:
    """Detects cross-platform runtimes whose bytecode/JS sits outside Dalvik DEX taint tracking."""
    if not apk_path or not os.path.exists(apk_path) or not zipfile.is_zipfile(apk_path):
        return []
    reasons: List[str] = []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = set(zf.namelist())
            basenames = {os.path.basename(n) for n in names if n.endswith(".so")}
            if "assets/index.android.bundle" in names or "libhermes.so" in basenames or "libreactnative.so" in basenames:
                reasons.append("React Native / Hermes")
            if "libflutter.so" in basenames or any(n.startswith("assets/flutter_assets/") for n in names):
                reasons.append("Flutter native bundle")
    except Exception:
        pass
    return reasons


def _extract_failure_reason(stderr: str, stdout: str) -> str:
    """Extracts a concise, single-line failure reason from FlowDroid stderr/stdout."""
    lines = [
        ln.strip() for ln in (stderr + "\n" + stdout).splitlines()
        if ln.strip()
        and not ln.strip().startswith("at ")
        and not ln.strip().startswith("Picked up ")
    ]
    for ln in reversed(lines):
        if any(tok in ln for tok in ("Exception", "Error", "FATAL", "Could not", "Failed", "Invalid")):
            return ln[:120]
    return lines[-1][:120] if lines else ""


NETWORK_SINK_KEYWORDS = (
    "httpurlconnection", "okhttp", "retrofit", "url;->openconnection",
    "socket", "webview", "outputstream", "dataoutputstream",
    "httpclient", "httppost", "httpget", "write(", "append(", "sendtextmessage",
)

SOURCE_PRIORITY_ORDER = [
    "Device Hardware ID (IMEI / SIM)",
    "GPS Location Data",
    "Contacts List",
    "Device Account / Email Info",
    "Advertising / Android ID",
    "Wi-Fi / MAC Identifier",
    "Camera / Microphone Input",
    "Clipboard Text",
    "Stored App Database / User Records",
    "Device Files & Storage",
]


def is_network_sink(sig: str) -> bool:
    """Matches DynamicAuditManager.isNetworkSink()."""
    lower = (sig or "").lower()
    if any(b in lower for b in (
        "intent;->setaction", "sharedpreferences", "printstacktrace",
        "util/log;", "basebundle",
    )):
        return False
    return any(k in lower for k in NETWORK_SINK_KEYWORDS)


def describe_plain_privacy_source(sig: str, raw_cat: Optional[str]) -> Optional[str]:
    """Matches DynamicAuditManager.describePlainPrivacySource(); returns None for unmapped UNKNOWN sources."""
    lower = (sig or "").lower()
    if any(k in lower for k in ("telephony", "getdeviceid", "getimei", "getsubscriberid", "getsimserial")):
        return "Device Hardware ID (IMEI / SIM)"
    if any(k in lower for k in ("location", "getlatitude", "getlongitude")):
        return "GPS Location Data"
    if "contact" in lower:
        return "Contacts List"
    if "account" in lower:
        return "Device Account / Email Info"
    if any(k in lower for k in ("wifi", "macaddress", "bluetooth")):
        return "Wi-Fi / MAC Identifier"
    if "advertisingid" in lower or "settings$secure" in lower:
        return "Advertising / Android ID"
    if any(k in lower for k in ("audiorecord", "mediarecorder", "camera")):
        return "Camera / Microphone Input"
    if "clipboard" in lower:
        return "Clipboard Text"
    if "cursor;->getstring" in lower or "contentresolver" in lower:
        return "Stored App Database / User Records"
    if "fileinputstream" in lower or "externalstorage" in lower:
        return "Device Files & Storage"
    if raw_cat and raw_cat.lower() not in ("unknown", "taint_source"):
        return raw_cat
    return None


def summarize_static_sources_by_category(findings: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    """Counts mapped vs UNKNOWN static source paths overall and on network-sink paths."""
    items = findings or []
    network_sink_paths = 0
    mapped_network = 0
    unknown_network = 0
    mapped_total = 0
    unknown_total = 0
    categories: Dict[str, int] = {}

    for item in items:
        so = item.get("source") or {}
        si = item.get("sink") or {}
        src_sig = so.get("target_signature") or so.get("method") or ""
        snk_sig = si.get("target_signature") or si.get("method") or ""
        raw_cat = so.get("category")
        mapped_cat = describe_plain_privacy_source(src_sig, raw_cat)

        if mapped_cat:
            mapped_total += 1
        else:
            unknown_total += 1

        if is_network_sink(snk_sig):
            network_sink_paths += 1
            if mapped_cat:
                mapped_network += 1
                categories[mapped_cat] = categories.get(mapped_cat, 0) + 1
            else:
                unknown_network += 1

    if unknown_network:
        categories["UNKNOWN"] = unknown_network

    return {
        "total_findings": len(items),
        "network_sink_paths": network_sink_paths,
        "identified_sensitive_paths": mapped_network,
        "mapped": mapped_network,
        "UNKNOWN": unknown_network,
        "all_findings_mapped": mapped_total,
        "all_findings_UNKNOWN": unknown_total,
        "categories": categories,
    }


def classify_tier1_failure(returncode: Optional[int], stderr: str = "", stdout: str = "", empty_xml: bool = False) -> str:
    """Normalizes FlowDroid Tier-1 failure mode into OOM / timeout / crash+reason."""
    combined = f"{stderr}\n{stdout}"
    if "OutOfMemoryError" in combined or "GC overhead limit exceeded" in combined or "Java heap space" in combined:
        return "OOM"
    if empty_xml and returncode == 0:
        return "crash (empty XML output)"
    reason = _extract_failure_reason(stderr, stdout)
    if returncode is not None and returncode != 0:
        return f"crash (exit {returncode}: {reason})" if reason else f"crash (exit {returncode})"
    return f"crash ({reason})" if reason else "crash"


def assess_static_coverage(
    apk_path: Optional[str],
    engine: str,
    tier1_outcome: str,
    configured_timeout_seconds: int,
    blind_spots: Optional[List[Dict[str, Any]]] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Builds concise static coverage metadata for report JSON and PDF dossiers."""
    bs_list = blind_spots or []
    framework_reasons = inspect_apk_frameworks(apk_path)

    counts: Dict[str, int] = {}
    for item in bs_list:
        fl = item.get("flag", "other")
        counts[fl] = counts.get(fl, 0) + 1

    native_cnt = counts.get("native_method", 0)
    reflect_cnt = counts.get("reflection", 0)
    dyn_cnt = counts.get("DexClassLoader", 0) + counts.get("PathClassLoader", 0)
    heavy_blind_spots = (len(bs_list) >= 25) or (native_cnt + reflect_cnt >= 20) or (dyn_cnt > 0)

    reasons = list(framework_reasons)
    if heavy_blind_spots:
        summary_parts = []
        if native_cnt:
            summary_parts.append(f"native={native_cnt}")
        if reflect_cnt:
            summary_parts.append(f"reflection={reflect_cnt}")
        if dyn_cnt:
            summary_parts.append(f"dynamic_dex={dyn_cnt}")
        loadlib_cnt = counts.get("System.loadLibrary", 0)
        if loadlib_cnt:
            summary_parts.append(f"loadLibrary={loadlib_cnt}")
        detail = ", ".join(summary_parts) if summary_parts else f"count={len(bs_list)}"
        reasons.append(f"heavy native/reflection blind spots ({detail})")

    is_limited = bool(framework_reasons) or heavy_blind_spots
    coverage_status = "limited" if is_limited else ("tier2_heuristic" if engine == "Fallback" else "full")

    tier_label = "Tier-2 Fallback" if engine == "Fallback" else "Tier-1 FlowDroid"

    return {
        "rules_version": RULES_VERSION,
        "tier1_outcome": tier1_outcome,
        "configured_timeout_seconds": int(configured_timeout_seconds),
        "static_coverage": coverage_status,
        "static_coverage_reason": f"{tier_label}; {tier1_outcome} (timeout={configured_timeout_seconds}s)"
        + (f"; limited: {'; '.join(reasons)}" if is_limited else ""),
        "static_sources_by_category": summarize_static_sources_by_category(findings),
    }
