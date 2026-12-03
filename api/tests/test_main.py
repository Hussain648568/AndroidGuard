import pytest
from fastapi.testclient import TestClient
from api.main import app, analysis_jobs
import json
import os

client = TestClient(app)

def test_upload_apk_endpoint():
    # Create a dummy APK file content
    dummy_apk_content = b"PK\x03\x04Dummy APK Content for testing"
    
    # 1. Test POST /api/v1/analyze
    response = client.post(
        "/api/v1/analyze",
        files={"file": ("test_app.apk", dummy_apk_content, "application/vnd.android.package-archive")}
    )
    
    assert response.status_code == 200
    data = response.json()
    assert "run_id" in data
    assert "message" in data
    
    run_id = data["run_id"]
    
    # 2. Test GET /api/v1/status/{run_id}
    status_response = client.get(f"/api/v1/status/{run_id}")
    assert status_response.status_code == 200
    status_data = status_response.json()
    
    # Since background tasks run, it might be 'queued', 'running', or finished depending on event loop
    assert status_data["status"] in ["queued", "running", "success", "failed"]

def test_invalid_file_upload():
    dummy_txt_content = b"Not an APK"
    response = client.post(
        "/api/v1/analyze",
        files={"file": ("test.txt", dummy_txt_content, "text/plain")}
    )
    assert response.status_code == 400
    assert response.json()["detail"] == "File must be an APK."

def test_status_not_found():
    response = client.get("/api/v1/status/invalid-uuid-1234")
    assert response.status_code == 404

def test_cache_miss_and_check():
    # Random sha256 should miss
    res = client.get("/api/v1/cache/check/nonexistent_sha256_hash_12345")
    assert res.status_code == 200
    assert res.json()["cached"] is False


def test_cancel_analysis_endpoint():
    res = client.post("/api/v1/cancel/sample-run-id-123")
    assert res.status_code == 200
    data = res.json()
    assert data["run_id"] == "sample-run-id-123"
    assert data["status"] == "cancelled"


def test_static_coverage_and_tier1_outcome(tmp_path):
    import zipfile
    from api.coverage import assess_static_coverage, classify_tier1_failure

    assert classify_tier1_failure(1, stderr="java.lang.OutOfMemoryError: Java heap space") == "OOM"
    assert classify_tier1_failure(0, empty_xml=True) == "crash (empty XML output)"
    assert (
        classify_tier1_failure(1, stderr="Exception in thread \"main\" java.lang.RuntimeException: Bad DEX header\n\tat soot.Main.main(Main.java:1)")
        == 'crash (exit 1: Exception in thread "main" java.lang.RuntimeException: Bad DEX header)'
    )

    rn_apk = tmp_path / "rn_test.apk"
    with zipfile.ZipFile(rn_apk, "w") as zf:
        zf.writestr("assets/index.android.bundle", b"var x = 1;")
        zf.writestr("lib/arm64-v8a/libhermes.so", b"\x7fELF")

    cov = assess_static_coverage(
        apk_path=str(rn_apk),
        engine="Fallback",
        tier1_outcome="timeout 180s",
        configured_timeout_seconds=180,
        blind_spots=[{"flag": "native_method"}] * 2 + [{"flag": "reflection"}] * 30,
    )
    assert cov["rules_version"] == "v1.3.1-rules-frozen / b373848"
    assert cov["tier1_outcome"] == "timeout 180s"
    assert cov["configured_timeout_seconds"] == 180
    assert cov["static_coverage"] == "limited"
    assert "React Native / Hermes" in cov["static_coverage_reason"]


def test_static_sources_by_category_counts(tmp_path):
    from api.coverage import assess_static_coverage

    dummy_apk = tmp_path / "app.apk"
    dummy_apk.write_bytes(b"not-a-zip")

    findings = [
        {
            "source": {"target_signature": "Ljava/io/FileInputStream;->read([BII)I", "category": "UNKNOWN"},
            "sink": {"target_signature": "Ljava/io/OutputStream;->write(I)V", "category": "NETWORK"},
        },
        {
            "source": {"target_signature": "Ljava/io/InputStream;->read([BII)I", "category": "UNKNOWN"},
            "sink": {"target_signature": "Ljava/io/ByteArrayOutputStream;->write([BII)V", "category": "NETWORK"},
        },
        {
            "source": {"target_signature": "Landroid/content/res/Resources;->getString(I)Ljava/lang/String;", "category": "UNKNOWN"},
            "sink": {"target_signature": "Lokhttp3/OkHttpClient;->newCall(Lokhttp3/Request;)Lokhttp3/Call;", "category": "NETWORK"},
        },
        {
            "source": {"target_signature": "Landroid/location/Location;->getLatitude()D", "category": "UNKNOWN"},
            "sink": {"target_signature": "Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I", "category": "LOG"},
        },
    ]

    cov = assess_static_coverage(
        apk_path=str(dummy_apk),
        engine="Fallback",
        tier1_outcome="timeout 180s",
        configured_timeout_seconds=180,
        findings=findings,
    )
    sbc = cov["static_sources_by_category"]
    assert sbc["total_findings"] == 4
    assert sbc["network_sink_paths"] == 3
    assert sbc["identified_sensitive_paths"] == 1
    assert sbc["mapped"] == 1
    assert sbc["UNKNOWN"] == 2
    assert sbc["all_findings_mapped"] == 2
    assert sbc["all_findings_UNKNOWN"] == 2
    assert sbc["categories"] == {"Device Files & Storage": 1, "UNKNOWN": 2}


def test_dashboard_home_and_summary():
    home_res = client.get("/")
    assert home_res.status_code == 200
    assert "AndroidGuard Server" in home_res.text

    sum_res = client.get("/api/v1/dashboard/summary")
    assert sum_res.status_code == 200
    payload = sum_res.json()
    assert payload["rules_version"] == "v1.3.1-rules-frozen / b373848"
    assert payload["status"] in ("running", "scanning")
    assert isinstance(payload["configured_timeout_seconds"], int)
    assert isinstance(payload["disk_used_bytes"], int)
    assert isinstance(payload["jobs"], list)
    assert isinstance(payload["cached_reports"], list)


def test_server_status_and_ui_static_assets():
    ui_res = client.get("/ui/")
    assert ui_res.status_code == 200
    assert "AndroidGuard Server" in ui_res.text
    assert "Local network only" in ui_res.text

    css_res = client.get("/ui/styles.css")
    assert css_res.status_code == 200
    assert "--accent" in css_res.text

    js_res = client.get("/ui/app.js")
    assert js_res.status_code == 200
    assert "/api/v1/cache/" in js_res.text
    assert "t1TimeoutSelect" in ui_res.text
    assert "flowdroid_timeout_seconds" in js_res.text
    # Ensure fully offline UI (no external CDN URLs)
    assert "https://" not in ui_res.text and "https://" not in css_res.text


def test_flowdroid_timeout_default_1800_and_per_scan_override(tmp_path, monkeypatch):
    import api.main as api_main

    monkeypatch.delenv("FLOWDROID_TIMEOUT_SECONDS", raising=False)
    monkeypatch.setattr(api_main, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(api_main, "UPLOADS_DIR", tmp_path / "uploads")
    monkeypatch.setattr(api_main, "REPORTS_DIR", tmp_path / "reports")
    api_main.CACHE_DIR.mkdir()
    api_main.UPLOADS_DIR.mkdir()
    api_main.REPORTS_DIR.mkdir()
    monkeypatch.setattr(api_main, "run_analysis", lambda *args, **kwargs: None)

    st = client.get("/api/v1/status").json()
    assert st["configured_timeout_seconds"] == 1800

    res_default = client.post(
        "/api/v1/analyze",
        files={"file": ("default_timeout.apk", b"PK\x03\x04default", "application/vnd.android.package-archive")},
    )
    assert res_default.status_code == 200
    assert res_default.json()["configured_timeout_seconds"] == 1800

    res_custom = client.post(
        "/api/v1/analyze",
        files={"file": ("custom_timeout.apk", b"PK\x03\x04custom", "application/vnd.android.package-archive")},
        data={"flowdroid_timeout_seconds": "180"},
    )
    assert res_custom.status_code == 200
    assert res_custom.json()["configured_timeout_seconds"] == 180

    res_bad = client.post(
        "/api/v1/analyze",
        files={"file": ("bad_timeout.apk", b"PK\x03\x04bad", "application/vnd.android.package-archive")},
        data={"flowdroid_timeout_seconds": "5"},
    )
    assert res_bad.status_code == 400


def test_list_scans_and_single_report_download(tmp_path, monkeypatch):
    import api.main as api_main

    monkeypatch.setattr(api_main, "CACHE_DIR", tmp_path)
    sha = "a" * 64
    sample_report = {
        "sha256": sha,
        "app_label": "Sample App",
        "package_name": "com.example.sample",
        "engine": "Fallback",
        "tier1_outcome": "timeout 180s",
        "static_coverage": "limited",
        "static_coverage_reason": "Tier-2 Fallback; timeout 180s (timeout=180s); limited: Flutter native bundle",
        "definitive_leaks_count": 1,
        "rules_version": "v1.3.1-rules-frozen / b373848",
        "findings": [
            {
                "source": {"target_signature": "Landroid/location/Location;->getLatitude()D", "category": "LOCATION"},
                "sink": {"target_signature": "Ljava/io/OutputStream;->write(I)V", "category": "NETWORK"},
                "confidence": "HIGH",
                "link_level": "L1",
            }
        ],
    }
    (tmp_path / f"{sha}.json").write_text(json.dumps(sample_report), encoding="utf-8")

    scans_res = client.get("/api/v1/scans")
    assert scans_res.status_code == 200
    scans_payload = scans_res.json()
    assert scans_payload["total"] == 1
    assert scans_payload["scans"][0]["app_label"] == "Sample App"
    assert scans_payload["scans"][0]["package_name"] == "com.example.sample"
    assert scans_payload["scans"][0]["identified_sources"] == 1
    assert scans_payload["scans"][0]["network_sink_paths"] == 1

    get_res = client.get(f"/api/v1/scans/{sha}")
    assert get_res.status_code == 200
    assert get_res.json()["package_name"] == "com.example.sample"

    dl_res = client.get(f"/api/v1/scans/{sha}?download=1")
    assert dl_res.status_code == 200
    assert "attachment;" in dl_res.headers.get("content-disposition", "")

    assert client.get("/api/v1/scans/" + "b" * 64).status_code == 404
    assert client.get("/api/v1/scans/bad!id").status_code == 400


def test_delete_cached_report_by_sha256_and_status(tmp_path, monkeypatch):
    import api.main as api_main

    monkeypatch.setattr(api_main, "CACHE_DIR", tmp_path)
    sha = "c" * 64
    (tmp_path / f"{sha}.json").write_text(json.dumps({"sha256": sha, "engine": "FlowDroid", "findings": []}), encoding="utf-8")

    st_res = client.get("/api/v1/status")
    assert st_res.status_code == 200
    st = st_res.json()
    assert st["python_found"] is True
    assert "runs_dir" in st
    assert st["cached_count"] == 1

    del_res = client.delete(f"/api/v1/cache/{sha}")
    assert del_res.status_code == 200
    assert del_res.json() == {"deleted": True, "sha256": sha}
    assert not (tmp_path / f"{sha}.json").exists()

    assert client.delete(f"/api/v1/cache/{sha}").status_code == 404
    assert client.get(f"/api/v1/cache/check/{sha}").json()["cached"] is False
    assert client.delete("/api/v1/cache/not-valid!").status_code == 400


