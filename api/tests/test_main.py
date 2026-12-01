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
    assert "AndroidGuard Static Analysis Server" in home_res.text

    sum_res = client.get("/api/v1/dashboard/summary")
    assert sum_res.status_code == 200
    payload = sum_res.json()
    assert payload["rules_version"] == "v1.3.1-rules-frozen / b373848"
    assert isinstance(payload["configured_timeout_seconds"], int)
    assert isinstance(payload["jobs"], list)
    assert isinstance(payload["cached_reports"], list)


