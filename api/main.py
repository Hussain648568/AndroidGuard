import os
import re
import sys
import uuid
import shutil
import asyncio
import platform
import subprocess
import hashlib
import threading
from datetime import datetime, timezone
from typing import Optional
from fastapi import FastAPI, UploadFile, File, Form, BackgroundTasks, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import json
from pathlib import Path
import xml.etree.ElementTree as ET
from api.coverage import (
    RULES_VERSION,
    assess_static_coverage,
    classify_tier1_failure,
    extract_apk_metadata,
    summarize_static_sources_by_category,
)

app = FastAPI(title="AndroidGuard Analysis API")

BASE_DIR = Path(os.path.abspath(__file__)).parent.parent
STATIC_DIR = Path(os.path.abspath(__file__)).parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR = BASE_DIR / "runs" / "uploads"
REPORTS_DIR = BASE_DIR / "runs" / "reports"
CACHE_DIR = BASE_DIR / "runs" / "cache"
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR.mkdir(parents=True, exist_ok=True)

app.mount("/ui", StaticFiles(directory=str(STATIC_DIR), html=True), name="ui")

# Status store (in-memory) & active subprocess/concurrency tracking
analysis_jobs = {}
active_processes = {}
cancelled_jobs = set()
in_progress_sha256 = {}
analysis_semaphore = threading.Semaphore(1)
state_lock = threading.Lock()


def _kill_process_tree(proc: subprocess.Popen):
    if proc is None:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass


def _run_cancellable_subprocess(run_id: str, cmd: list, timeout: int, cwd: str = None):
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=cwd,
    )
    active_processes[run_id] = proc
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc)
        try:
            proc.communicate(timeout=3)
        except Exception:
            pass
        raise
    finally:
        active_processes.pop(run_id, None)

def calculate_sha256(file_path: Path) -> str:
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()

def compute_risk_assessment(definitive_leaks_count: int, findings: list) -> dict:
    if definitive_leaks_count == 0:
        return {
            "score": 0.5,
            "grade": "A+",
            "severity": "CLEAN",
            "recommendation": "No dangerous taint leaks detected. Safe for deployment."
        }
    elif definitive_leaks_count <= 5:
        return {
            "score": 3.2,
            "grade": "B",
            "severity": "LOW",
            "recommendation": "Minor data propagation detected. Review sensitive method calls."
        }
    elif definitive_leaks_count <= 25:
        return {
            "score": 5.8,
            "grade": "C",
            "severity": "MEDIUM",
            "recommendation": "Multiple unconstrained data flows found. Inspect network & log sinks."
        }
    elif definitive_leaks_count <= 80:
        return {
            "score": 7.9,
            "grade": "D",
            "severity": "HIGH",
            "recommendation": "Heavy data exfiltration observed across third-party SDKs."
        }
    else:
        return {
            "score": 9.6,
            "grade": "F",
            "severity": "CRITICAL",
            "recommendation": "Severe security compromise. Extensive sensitive sources routed to sinks."
        }

def parse_flowdroid_xml(xml_path: Path, apk_path: str) -> dict:
    findings = []
    try:
        tree = ET.parse(str(xml_path))
        root = tree.getroot()
        for result in root.iter("Result"):
            sink_elem = result.find("Sink")
            sink_stmt = sink_elem.attrib.get("Statement", "") if sink_elem is not None else ""
            sink_method = sink_elem.attrib.get("Method", "") if sink_elem is not None else ""
            
            for src_elem in result.iter("Source"):
                src_stmt = src_elem.attrib.get("Statement", "")
                src_method = src_elem.attrib.get("Method", "")
                findings.append({
                    "source": {
                        "class": src_method.split(":")[0].strip("< ") if ":" in src_method else src_method,
                        "method": src_method,
                        "target_signature": src_stmt,
                        "category": "TAINT_SOURCE"
                    },
                    "sink": {
                        "class": sink_method.split(":")[0].strip("< ") if ":" in sink_method else sink_method,
                        "method": sink_method,
                        "target_signature": sink_stmt,
                        "category": "TAINT_SINK"
                    },
                    "confidence": "HIGH",
                    "link_level": "FlowDroid TaintFlow"
                })
    except Exception:
        pass
    
    leaks_count = len(findings)
    return {
        "apk_path": apk_path,
        "status": "success",
        "engine": "FlowDroid",
        "definitive_leaks_count": leaks_count,
        "risk_assessment": compute_risk_assessment(leaks_count, findings),
        "findings": findings
    }

def get_default_flowdroid_timeout() -> int:
    try:
        val = int(os.getenv("FLOWDROID_TIMEOUT_SECONDS", "1800"))
    except ValueError:
        val = 1800
    return max(10, min(val, 7200))


def run_analysis(run_id: str, apk_path: str, sha256: str, flowdroid_timeout_seconds: Optional[int] = None):
    out_json = REPORTS_DIR / f"{run_id}_report.json"
    cache_json = CACHE_DIR / f"{sha256}.json"
    flowdroid_timeout = int(flowdroid_timeout_seconds) if flowdroid_timeout_seconds is not None else get_default_flowdroid_timeout()
    apk_meta = extract_apk_metadata(apk_path)

    if run_id in cancelled_jobs:
        with state_lock:
            if in_progress_sha256.get(sha256) == run_id:
                in_progress_sha256.pop(sha256, None)
        return

    analysis_jobs[run_id] = {
        "status": "queued",
        "tier": "queued",
        "stage": f"Waiting in single-tenant server analysis queue (Tier 1 limit: {flowdroid_timeout}s)...",
        "sha256": sha256,
        "configured_timeout_seconds": flowdroid_timeout,
        "app_label": apk_meta.get("app_label"),
        "package_name": apk_meta.get("package_name"),
    }

    with analysis_semaphore:
        try:
            if run_id in cancelled_jobs:
                return

            # 1. Primary Engine: FlowDroid
            analysis_jobs[run_id] = {
                "status": "running",
                "tier": "tier1",
                "stage": f"Running Tier 1 (FlowDroid precision analysis, max {flowdroid_timeout}s)...",
                "sha256": sha256,
                "configured_timeout_seconds": flowdroid_timeout,
                "app_label": apk_meta.get("app_label"),
                "package_name": apk_meta.get("package_name"),
            }
            flowdroid_jar = BASE_DIR / "FlowDroid-2.15.1" / "soot-infoflow-cmd" / "target" / "soot-infoflow-cmd-jar-with-dependencies.jar"
            platforms_dir = "C:/Users/musab/AppData/Local/Android/Sdk/platforms"
            sinks_file = BASE_DIR / "datasets" / "SourcesAndSinks.txt"
            out_xml = REPORTS_DIR / f"{run_id}_flowdroid.xml"

            flowdroid_cmd = [
                "java", "-Xmx15g", "-jar", str(flowdroid_jar),
                "-a", apk_path,
                "-p", platforms_dir,
                "-s", str(sinks_file),
                "-o", str(out_xml)
            ]

            print(f"[*] Starting FlowDroid precision analysis for job {run_id}...")
            tier1_outcome = "unknown"
            try:
                process = _run_cancellable_subprocess(run_id, flowdroid_cmd, timeout=flowdroid_timeout)
                if run_id in cancelled_jobs:
                    print(f"[!] Job {run_id} cancelled during FlowDroid.")
                    return
                if process.returncode == 0 and out_xml.exists() and out_xml.stat().st_size > 0:
                    print(f"[+] FlowDroid completed successfully for job {run_id}!")
                    report_data = parse_flowdroid_xml(out_xml, apk_path)
                    report_data["sha256"] = sha256
                    if apk_meta.get("app_label"):
                        report_data["app_label"] = apk_meta["app_label"]
                    if apk_meta.get("package_name"):
                        report_data["package_name"] = apk_meta["package_name"]
                    report_data["scanned_at"] = datetime.now(timezone.utc).isoformat()
                    report_data.update(assess_static_coverage(
                        apk_path=apk_path,
                        engine="FlowDroid",
                        tier1_outcome="success",
                        configured_timeout_seconds=flowdroid_timeout,
                        blind_spots=report_data.get("blind_spots", []),
                        findings=report_data.get("findings", []),
                    ))

                    with open(out_json, "w", encoding="utf-8") as f:
                        json.dump(report_data, f, indent=2)
                    with open(cache_json, "w", encoding="utf-8") as f:
                        json.dump(report_data, f, indent=2)

                    analysis_jobs[run_id] = {
                        "status": "success",
                        "tier": "tier1",
                        "engine": "FlowDroid",
                        "tier1_outcome": "success",
                        "stage": "Tier 1 (FlowDroid) finished",
                        "sha256": sha256,
                        "app_label": report_data.get("app_label"),
                        "package_name": report_data.get("package_name"),
                        "report_path": str(out_json)
                    }
                    return
                else:
                    tier1_outcome = classify_tier1_failure(
                        process.returncode,
                        stderr=process.stderr or "",
                        stdout=process.stdout or "",
                        empty_xml=(process.returncode == 0),
                    )
                    err_reason = f"code {process.returncode}" if process.returncode != 0 else "empty/missing XML output"
                    print(f"[-] FlowDroid failed for job {run_id} ({err_reason}; outcome={tier1_outcome}).")
                    if process.stderr:
                        print(f"    FlowDroid stderr: {process.stderr[:300]}")
                    analysis_jobs[run_id]["stage"] = f"Tier 1 ended ({tier1_outcome}). Switching to Tier 2 fallback..."
            except subprocess.TimeoutExpired:
                tier1_outcome = f"timeout {flowdroid_timeout}s"
                print(f"[-] FlowDroid timed out ({flowdroid_timeout}s) for job {run_id}.")
                analysis_jobs[run_id]["stage"] = f"Tier 1 timed out after {flowdroid_timeout}s. Switching to Tier 2 fallback..."
            except Exception as e:
                detail = f"{type(e).__name__}: {str(e)[:120]}".strip(": ")
                tier1_outcome = f"crash ({detail})"
                print(f"[-] FlowDroid exception for job {run_id}: {e}")
                analysis_jobs[run_id]["stage"] = f"Tier 1 crashed ({detail}). Switching to Tier 2 fallback..."

            if run_id in cancelled_jobs:
                return

            # 2. Secondary Engine: Fallback Analyzer (Only runs if FlowDroid failed above)
            analysis_jobs[run_id]["tier"] = "tier2"
            analysis_jobs[run_id]["tier1_outcome"] = tier1_outcome
            analysis_jobs[run_id]["stage"] = "Running Tier 2 fallback (DEX/AXML engine)..."
            print(f"[*] Engaging Fallback Analyzer for job {run_id}...")
            fallback_cmd = [
                "python", "-m", "fallback_analyzer.cli",
                apk_path,
                "--out", str(out_json),
                "--workers", "4"
            ]

            try:
                process = _run_cancellable_subprocess(run_id, fallback_cmd, timeout=1800, cwd=str(BASE_DIR))
                if run_id in cancelled_jobs:
                    print(f"[!] Job {run_id} cancelled during Fallback Analyzer.")
                    return
                if process.returncode == 0 and out_json.exists():
                    report_data = {}
                    try:
                        with open(out_json, "r", encoding="utf-8") as f:
                            report_data = json.load(f)
                        leaks_count = report_data.get("definitive_leaks_count", 0)
                        findings = report_data.get("findings", [])
                        report_data["engine"] = "Fallback"
                        report_data["sha256"] = sha256
                        if apk_meta.get("app_label"):
                            report_data["app_label"] = apk_meta["app_label"]
                        if apk_meta.get("package_name"):
                            report_data["package_name"] = apk_meta["package_name"]
                        report_data["scanned_at"] = datetime.now(timezone.utc).isoformat()
                        report_data["risk_assessment"] = compute_risk_assessment(leaks_count, findings)
                        report_data.update(assess_static_coverage(
                            apk_path=apk_path,
                            engine="Fallback",
                            tier1_outcome=tier1_outcome,
                            configured_timeout_seconds=flowdroid_timeout,
                            blind_spots=report_data.get("blind_spots", []),
                            findings=report_data.get("findings", []),
                        ))

                        with open(out_json, "w", encoding="utf-8") as f:
                            json.dump(report_data, f, indent=2)
                        with open(cache_json, "w", encoding="utf-8") as f:
                            json.dump(report_data, f, indent=2)
                    except Exception:
                        leaks_count = 0

                    print(f"[+] Fallback Analyzer completed successfully for job {run_id} ({leaks_count} findings).")
                    analysis_jobs[run_id] = {
                        "status": "success",
                        "tier": "tier2",
                        "engine": "Fallback",
                        "tier1_outcome": tier1_outcome,
                        "stage": "Tier 2 fallback completed",
                        "sha256": sha256,
                        "app_label": report_data.get("app_label") or apk_meta.get("app_label"),
                        "package_name": report_data.get("package_name") or apk_meta.get("package_name"),
                        "report_path": str(out_json)
                    }
                else:
                    raw_err_lines = [
                        ln for ln in (process.stderr or "").splitlines()
                        if "Malformed SuSi line skipped" not in ln
                        and "Line has no _SOURCE_ or _SINK_ marker" not in ln
                        and ln.strip()
                    ]
                    err_tail = "\n".join(raw_err_lines[-15:]).strip()
                    if not err_tail:
                        raw_out_lines = [ln for ln in (process.stdout or "").splitlines() if ln.strip()]
                        err_tail = "\n".join(raw_out_lines[-10:]).strip()
                    err_msg = err_tail[-600:] if err_tail else f"Fallback analyzer exited with code {process.returncode}."
                    print(f"[-] Fallback Analyzer failed for job {run_id}: {err_msg}")
                    analysis_jobs[run_id] = {"status": "failed", "error": err_msg}
            except subprocess.TimeoutExpired:
                analysis_jobs[run_id] = {"status": "failed", "error": "Fallback Analyzer timed out (30m limit reached)."}
            except Exception as e:
                analysis_jobs[run_id] = {"status": "failed", "error": str(e)}
        finally:
            with state_lock:
                if in_progress_sha256.get(sha256) == run_id:
                    in_progress_sha256.pop(sha256, None)


@app.get("/api/v1/cache/check/{sha256}")
def check_cache(sha256: str):
    cache_json = CACHE_DIR / f"{sha256}.json"
    if cache_json.exists():
        try:
            with open(cache_json, "r", encoding="utf-8") as f:
                cached_data = json.load(f)
            # Create a virtual completed run_id so client can query or read it
            cached_run_id = str(uuid.uuid4())
            out_json = REPORTS_DIR / f"{cached_run_id}_report.json"
            with open(out_json, "w", encoding="utf-8") as f:
                json.dump(cached_data, f, indent=2)
                
            analysis_jobs[cached_run_id] = {
                "status": "success",
                "engine": cached_data.get("engine", "Cache"),
                "stage": "Instantly retrieved from Cache",
                "cached": True,
                "sha256": sha256,
                "report_path": str(out_json)
            }
            return {
                "cached": True,
                "run_id": cached_run_id,
                "message": "Found in cache! No upload required.",
                "report": cached_data
            }
        except Exception as e:
            return {"cached": False, "error": str(e)}
    return {"cached": False}


@app.post("/api/v1/analyze")
async def analyze_apk(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    flowdroid_timeout_seconds: Optional[int] = Form(default=None),
):
    if not file.filename.endswith(".apk"):
        raise HTTPException(status_code=400, detail="File must be an APK.")
    if flowdroid_timeout_seconds is not None and not (10 <= flowdroid_timeout_seconds <= 7200):
        raise HTTPException(
            status_code=400,
            detail="flowdroid_timeout_seconds must be between 10 and 7200 seconds.",
        )
    
    run_id = str(uuid.uuid4())
    apk_path = UPLOADS_DIR / f"{run_id}.apk"
    
    with open(apk_path, "wb") as f:
        content = await file.read()
        f.write(content)
        
    # Calculate SHA-256
    sha256 = calculate_sha256(apk_path)
    cache_json = CACHE_DIR / f"{sha256}.json"
    
    # Check cache hit on upload
    if cache_json.exists():
        try:
            with open(cache_json, "r", encoding="utf-8") as f:
                cached_data = json.load(f)
            out_json = REPORTS_DIR / f"{run_id}_report.json"
            with open(out_json, "w", encoding="utf-8") as f:
                json.dump(cached_data, f, indent=2)
                
            analysis_jobs[run_id] = {
                "status": "success",
                "tier": "cache",
                "engine": cached_data.get("engine", "Cache"),
                "tier1_outcome": cached_data.get("tier1_outcome"),
                "stage": "Loaded from SHA-256 Cache (Instant)",
                "cached": True,
                "sha256": sha256,
                "app_label": cached_data.get("app_label"),
                "package_name": cached_data.get("package_name"),
                "report_path": str(out_json)
            }
            return {
                "run_id": run_id,
                "cached": True,
                "sha256": sha256,
                "app_label": cached_data.get("app_label"),
                "package_name": cached_data.get("package_name"),
                "engine": cached_data.get("engine"),
                "tier1_outcome": cached_data.get("tier1_outcome"),
                "message": "Analysis loaded instantly from cache!"
            }
        except Exception:
            pass
            
    # Prevent duplicate simultaneous runs of the exact same APK SHA-256
    with state_lock:
        existing_run_id = in_progress_sha256.get(sha256)
        if existing_run_id and existing_run_id not in cancelled_jobs:
            try:
                apk_path.unlink(missing_ok=True)
            except Exception:
                pass
            print(f"[*] Deduplicated duplicate upload for sha256 {sha256[:12]}... -> attached to {existing_run_id}")
            return {
                "run_id": existing_run_id,
                "cached": False,
                "message": "Already analyzing this APK — attached to active scan."
            }
        in_progress_sha256[sha256] = run_id

    # Cache Miss -> Queue single-tenant background execution
    effective_timeout = flowdroid_timeout_seconds if flowdroid_timeout_seconds is not None else get_default_flowdroid_timeout()
    analysis_jobs[run_id] = {
        "status": "queued",
        "sha256": sha256,
        "configured_timeout_seconds": effective_timeout,
    }
    background_tasks.add_task(run_analysis, run_id, str(apk_path), sha256, flowdroid_timeout_seconds)
    
    return {
        "run_id": run_id,
        "cached": False,
        "configured_timeout_seconds": effective_timeout,
        "message": "Analysis started.",
    }

@app.get("/api/v1/status/{run_id}")
def get_status(run_id: str):
    if run_id not in analysis_jobs:
        report_file = REPORTS_DIR / f"{run_id}_report.json"
        if report_file.exists():
            return {
                "status": "success",
                "engine": "Recovered",
                "stage": "Report ready on server",
                "report_path": str(report_file)
            }
        raise HTTPException(status_code=404, detail="Run ID not found")
    return analysis_jobs[run_id]

@app.get("/api/v1/report/{run_id}")
def get_report(run_id: str):
    if run_id not in analysis_jobs:
        report_file = REPORTS_DIR / f"{run_id}_report.json"
        if report_file.exists():
            with open(report_file, "r", encoding="utf-8") as f:
                return json.load(f)
        raise HTTPException(status_code=404, detail="Run ID not found")
    
    job = analysis_jobs[run_id]
    if job.get("status") != "success":
        raise HTTPException(status_code=400, detail="Report not ready or analysis failed")
        
    report_path = job.get("report_path")
    if not os.path.exists(report_path):
        raise HTTPException(status_code=404, detail="Report file missing")
        
    with open(report_path, "r", encoding="utf-8") as f:
        return json.load(f)


@app.post("/api/v1/cancel/{run_id}")
def cancel_analysis(run_id: str):
    cancelled_jobs.add(run_id)
    with state_lock:
        for digest, active_id in list(in_progress_sha256.items()):
            if active_id == run_id:
                in_progress_sha256.pop(digest, None)
    proc = active_processes.get(run_id)
    if proc is not None:
        _kill_process_tree(proc)
    if run_id in analysis_jobs:
        analysis_jobs[run_id] = {
            "status": "cancelled",
            "stage": "Analysis cancelled by user"
        }
    return {"run_id": run_id, "status": "cancelled"}


_JAVA_CACHE = None


def _validate_sha256(sha256: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", sha256 or ""):
        raise HTTPException(status_code=400, detail="Invalid SHA-256 identifier.")
    return sha256.lower()


def _get_runtime_env() -> dict:
    global _JAVA_CACHE
    if _JAVA_CACHE is None:
        java_path = shutil.which("java")
        java_version = None
        if java_path:
            try:
                proc = subprocess.run([java_path, "-version"], capture_output=True, text=True, timeout=3)
                line = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip().splitlines()[0]
                java_version = line[:80]
            except Exception:
                java_version = "detected"
        _JAVA_CACHE = {
            "java_found": bool(java_path),
            "java_path": java_path,
            "java_version": java_version,
        }
    return {
        "python_found": True,
        "python_executable": sys.executable,
        "python_version": platform.python_version(),
        **_JAVA_CACHE,
    }


def _get_runs_disk_bytes() -> int:
    runs_root = BASE_DIR / "runs"
    if not runs_root.exists():
        return 0
    total = 0
    for p in runs_root.rglob("*"):
        try:
            if p.is_file():
                total += p.stat().st_size
        except Exception:
            continue
    return total


def _load_cached_report(cf: Path, backfill_meta: bool = True):
    with open(cf, "r", encoding="utf-8") as f:
        rep = json.load(f)
    if backfill_meta and (not rep.get("app_label") or not rep.get("package_name")):
        apk_raw = rep.get("apk_path") or ""
        if apk_raw and os.path.exists(apk_raw):
            meta = extract_apk_metadata(apk_raw)
            changed = False
            if meta.get("app_label") and not rep.get("app_label"):
                rep["app_label"] = meta["app_label"]
                changed = True
            if meta.get("package_name") and not rep.get("package_name"):
                rep["package_name"] = meta["package_name"]
                changed = True
            if changed:
                try:
                    with open(cf, "w", encoding="utf-8") as wf:
                        json.dump(rep, wf, indent=2)
                except Exception:
                    pass
    return rep


def _format_cached_scan_row(cf: Path, rep: dict) -> dict:
    engine = rep.get("engine", "Unknown")
    findings_cnt = int(rep.get("definitive_leaks_count", len(rep.get("findings", []))))
    sbc = rep.get("static_sources_by_category") or summarize_static_sources_by_category(rep.get("findings", []))
    apk_raw = rep.get("apk_path") or ""
    apk_name = Path(apk_raw).name if apk_raw else "-"
    mtime_iso = datetime.fromtimestamp(cf.stat().st_mtime, tz=timezone.utc).isoformat()
    tier1_raw = rep.get("tier1_outcome")
    if not tier1_raw:
        tier1_raw = "success" if str(engine).lower() == "flowdroid" else "pre-v1.2 cache"
    return {
        "sha256": (rep.get("sha256") or cf.stem).lower(),
        "app_label": rep.get("app_label") or "Unnamed scan",
        "package_name": rep.get("package_name"),
        "apk_name": apk_name,
        "engine": engine,
        "tier1_outcome": tier1_raw,
        "static_coverage": rep.get("static_coverage") or ("full" if str(engine).lower() == "flowdroid" else "tier2_heuristic"),
        "static_coverage_reason": rep.get("static_coverage_reason") or "",
        "identified_sources": int(sbc.get("identified_sensitive_paths", 0)),
        "network_sink_paths": int(sbc.get("network_sink_paths", 0)),
        "findings_count": findings_cnt,
        "rules_version": rep.get("rules_version"),
        "scanned_at": rep.get("scanned_at") or mtime_iso,
        "cached": True,
    }


def _collect_dashboard_data(limit: int = 100) -> dict:
    timeout_sec = get_default_flowdroid_timeout()
    jobs = []
    active_count = 0
    for rid, job in reversed(list(analysis_jobs.items())):
        st = job.get("status", "unknown")
        if st in ("queued", "running"):
            active_count += 1
        jobs.append({
            "run_id": rid,
            "sha256": job.get("sha256", ""),
            "status": st,
            "tier": job.get("tier"),
            "engine": job.get("engine"),
            "tier1_outcome": job.get("tier1_outcome"),
            "configured_timeout_seconds": job.get("configured_timeout_seconds"),
            "stage": job.get("stage", ""),
            "app_label": job.get("app_label"),
            "package_name": job.get("package_name"),
            "cached": bool(job.get("cached", False)),
        })

    cached_files = sorted(
        CACHE_DIR.glob("*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    cached_reports = []
    flowdroid_count = 0
    fallback_count = 0
    total_findings = 0

    for cf in cached_files[:limit]:
        try:
            rep = _load_cached_report(cf, backfill_meta=True)
            row = _format_cached_scan_row(cf, rep)
            if str(row["engine"]).lower() == "flowdroid":
                flowdroid_count += 1
            elif str(row["engine"]).lower() == "fallback":
                fallback_count += 1
            total_findings += row["findings_count"]
            cached_reports.append(row)
        except Exception:
            continue

    env_info = _get_runtime_env()
    last_scan_at = cached_reports[0]["scanned_at"] if cached_reports else None

    return {
        "status": "scanning" if active_count > 0 else "running",
        "rules_version": RULES_VERSION,
        "configured_timeout_seconds": timeout_sec,
        "active_jobs_count": active_count,
        "jobs": jobs[:30],
        "cached_count": len(cached_files),
        "flowdroid_count": flowdroid_count,
        "fallback_count": fallback_count,
        "total_findings_count": total_findings,
        "last_scan_at": last_scan_at,
        "runs_dir": str(BASE_DIR / "runs"),
        "disk_used_bytes": _get_runs_disk_bytes(),
        **env_info,
        "cached_reports": cached_reports,
    }


@app.get("/", response_class=HTMLResponse)
def dashboard_home():
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="UI assets not found")
    return FileResponse(index_path, media_type="text/html")


@app.get("/api/v1/status")
def server_status():
    data = _collect_dashboard_data(limit=100)
    data.pop("cached_reports", None)
    data.pop("jobs", None)
    return data


@app.get("/api/v1/scans")
def list_scans():
    data = _collect_dashboard_data(limit=200)
    return {"scans": data["cached_reports"], "total": data["cached_count"]}


@app.get("/api/v1/scans/{sha256}")
def get_scan_report(sha256: str, download: bool = Query(default=False)):
    clean_sha = _validate_sha256(sha256)
    cache_json = CACHE_DIR / f"{clean_sha}.json"
    if not cache_json.exists():
        raise HTTPException(status_code=404, detail="Cached report not found")
    rep = _load_cached_report(cache_json, backfill_meta=True)
    if download:
        slug = re.sub(r"[^A-Za-z0-9._-]+", "_", rep.get("package_name") or clean_sha[:12])
        return JSONResponse(
            content=rep,
            headers={"Content-Disposition": f'attachment; filename="androidguard_{slug}.json"'},
        )
    return rep


@app.delete("/api/v1/cache/{sha256}")
def delete_cached_report(sha256: str):
    clean_sha = _validate_sha256(sha256)
    cache_json = CACHE_DIR / f"{clean_sha}.json"
    if not cache_json.exists():
        raise HTTPException(status_code=404, detail="Cached report not found")
    cache_json.unlink()
    return {"deleted": True, "sha256": clean_sha}


@app.get("/api/v1/dashboard/summary")
def dashboard_summary():
    return _collect_dashboard_data(limit=100)
