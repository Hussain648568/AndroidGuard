import os
import zipfile
from typing import Any, Dict, List, Optional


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
    reason_str = "; ".join(reasons) if reasons else f"Tier-1 {tier1_outcome}"

    return {
        "tier1_outcome": tier1_outcome,
        "configured_timeout_seconds": int(configured_timeout_seconds),
        "static_coverage": coverage_status,
        "static_coverage_reason": f"{tier_label}; {tier1_outcome} (timeout={configured_timeout_seconds}s)"
        + (f"; limited: {'; '.join(reasons)}" if is_limited else ""),
    }
