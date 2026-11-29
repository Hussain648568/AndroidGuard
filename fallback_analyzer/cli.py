import argparse
import os
import tempfile
import time

from fallback_analyzer.smali_extractor import SmaliExtractor
from fallback_analyzer.susi_loader import SusiLoader
from fallback_analyzer.manifest import ManifestParser
from fallback_analyzer.scanner import Scanner
from fallback_analyzer.dex_scanner import DexScanner
from fallback_analyzer.linker import Linker
from fallback_analyzer.scorer import Scorer
from fallback_analyzer.reporter import Reporter
from fallback_analyzer.permission_mapper import PermissionMapper


def _collect_via_dex(apk_path: str, loader: SusiLoader, workers: int):
    """Fast zero-disk path scanning binary AndroidManifest.xml and classes*.dex in memory."""
    man_parser = ManifestParser()
    manifest_data = man_parser.parse_apk(apk_path)
    if manifest_data is None or not manifest_data.package_name:
        return None

    dex_scanner = DexScanner(
        loader.sources,
        loader.sinks,
        loader.secondary_sources,
        loader.secondary_sinks,
    )
    results, dex_count = dex_scanner.scan_apk(apk_path, workers=workers)
    if dex_count == 0:
        return None

    hits = [r for r in results if r["type"] == "hit"]
    blind_spots = [r for r in results if r["type"] == "flag"]
    print(f"[+] Direct DEX scan completed ({dex_count} DEX files).")
    return manifest_data, hits, blind_spots


def _collect_via_smali(apk_path: str, loader: SusiLoader, workers: int):
    """Legacy Smali disassembly fallback via apktool when direct DEX parsing is unavailable."""
    print(f"[*] Extracting {apk_path} via apktool...")
    extractor = SmaliExtractor()
    with tempfile.TemporaryDirectory() as temp_out:
        ext_res = extractor.extract(apk_path, temp_out)
        if ext_res.success:
            print(f"[+] Extracted to {temp_out}")
        else:
            print(f"[-] Extraction failed: {ext_res.error_message}")
            return None

        print("[*] Parsing AndroidManifest.xml...")
        manifest_path = os.path.join(temp_out, "AndroidManifest.xml")
        manifest_data = ManifestParser().parse(manifest_path)

        print(f"[*] Scanning Smali files with {workers} workers...")
        scanner = Scanner(loader.sources, loader.sinks, loader.secondary_sources, loader.secondary_sinks)
        hits = []
        blind_spots = []
        for result in scanner.scan_directories(ext_res.smali_roots, workers=workers):
            if result["type"] == "hit":
                hits.append(result)
            elif result["type"] == "flag":
                blind_spots.append(result)
        return manifest_data, hits, blind_spots

def main():
    parser = argparse.ArgumentParser(description="Fallback Static Analyzer for Android")
    parser.add_argument("apk", help="Path to the target APK")
    
    # Default to the newly downloaded datasets
    default_susi = os.path.join("datasets", "SourcesAndSinks.txt")
    default_framework = os.path.join("datasets", "framework-map-25.txt")
    default_sdk = os.path.join("datasets", "sdk-map-25.txt")
    
    parser.add_argument("--susi", default=default_susi, help="Path to SuSi combined file")
    parser.add_argument("--axplorer-framework", default=default_framework, help="Path to Axplorer framework map")
    parser.add_argument("--axplorer-sdk", default=default_sdk, help="Path to Axplorer sdk map")
    parser.add_argument("--out", default="report.json", help="Output JSON path")
    parser.add_argument("--workers", type=int, default=1, help="Number of scanner workers")
    args = parser.parse_args()

    start_time = time.time()
    
    # 1. Load SuSi
    print("[*] Loading SuSi definitions...")
    loader = SusiLoader()
    loader.load_files([args.susi])
    
    # 2. Load Axplorer Mappings
    print("[*] Loading Axplorer permission mappings...")
    perm_mapper = PermissionMapper()
    perm_mapper.load_axplorer_files([args.axplorer_framework, args.axplorer_sdk])
    
    # 3-5. Fast zero-disk DEX + AXML scan (falls back to apktool Smali extraction if needed)
    print(f"[*] Scanning {args.apk} (in-memory DEX/AXML engine, {args.workers} workers)...")
    collected = None
    try:
        collected = _collect_via_dex(args.apk, loader, args.workers)
    except Exception as exc:
        print(f"[!] Direct DEX scan failed ({exc}); falling back to apktool Smali extraction...")

    if collected is None:
        collected = _collect_via_smali(args.apk, loader, args.workers)
        if collected is None:
            return

    manifest_data, hits, blind_spots = collected
    print(f"    - Package: {manifest_data.package_name}")
    print(f"    - Permissions found: {len(manifest_data.permissions)}")
    print(f"[+] Found {len(hits)} source/sink hits and {len(blind_spots)} blind spot indicators.")

    # 6. Link
    print("[*] Linking sources and sinks...")
    linker = Linker(manifest_data, perm_mapper)
    findings = linker.link(hits)

    # 7. Score
    print("[*] Scoring findings...")
    scorer = Scorer()
    scored = scorer.score(findings)

    # 8. Report
    reporter = Reporter(args.apk, args.out)
    reporter.generate_report(scored, blind_spots)

    print(f"[*] Done in {time.time() - start_time:.2f} seconds.")

if __name__ == "__main__":
    main()
