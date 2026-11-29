import struct
import zipfile
import pytest

from fallback_analyzer.dex_scanner import DexScanner, scan_dex_bytes
from fallback_analyzer.linker import Linker
from fallback_analyzer.manifest import ManifestData, ManifestParser


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _build_synthetic_dex() -> bytes:
    """
    Constructs a valid minimal DEX 035 binary containing:
    - Skipped library class Landroidx/core/LibClass; calling TelephonyManager.getDeviceId()
    - Target app class Lcom/example/app/MainActivity; with:
        * exactHit()V -> invoke-virtual TelephonyManager.getDeviceId()
        * subclassHit()V -> invoke-virtual MyManager.getDeviceId()
        * reflectHit()V -> invoke-virtual java.lang.reflect.Method.invoke(...)
        * doNative()V -> ACC_NATIVE
    """
    strings = [
        "()Ljava/lang/Object;",
        "()Ljava/lang/String;",
        "()V",
        "(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;",
        "Landroid/telephony/TelephonyManager;",
        "Landroidx/core/LibClass;",
        "Lcom/example/MyManager;",
        "Lcom/example/app/MainActivity;",
        "Ljava/lang/Object;",
        "Ljava/lang/String;",
        "Ljava/lang/reflect/Method;",
        "V",
        "[Ljava/lang/Object;",
        "doNative",
        "exactHit",
        "getDeviceId",
        "invoke",
        "reflectHit",
        "subclassHit",
    ]
    # Sorted order guaranteed above; build string_data section
    str_data = bytearray()
    str_offsets = []
    header_size = 0x70
    str_id_off = header_size
    type_id_off = str_id_off + len(strings) * 4
    types_list = [
        strings.index("Landroid/telephony/TelephonyManager;"),
        strings.index("Landroidx/core/LibClass;"),
        strings.index("Lcom/example/MyManager;"),
        strings.index("Lcom/example/app/MainActivity;"),
        strings.index("Ljava/lang/Object;"),
        strings.index("Ljava/lang/String;"),
        strings.index("Ljava/lang/reflect/Method;"),
        strings.index("V"),
        strings.index("[Ljava/lang/Object;"),
    ]
    proto_id_off = type_id_off + len(types_list) * 4

    # Protos:
    # 0: ()V  (ret=V, params=0)
    # 1: ()Ljava/lang/String; (ret=String, params=0)
    # 2: (Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
    protos_meta = [
        (strings.index("()V"), 7, []),
        (strings.index("()Ljava/lang/String;"), 5, []),
        (strings.index("(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;"), 4, [4, 8]),
    ]

    # Method IDs (sorted by class_idx, name_idx, proto_idx):
    # 0: TelephonyManager (0) -> getDeviceId (15), proto 1
    # 1: LibClass (1) -> exactHit (14), proto 0
    # 2: MyManager (2) -> getDeviceId (15), proto 1
    # 3: MainActivity (3) -> doNative (13), proto 0
    # 4: MainActivity (3) -> exactHit (14), proto 0
    # 5: MainActivity (3) -> reflectHit (17), proto 0
    # 6: MainActivity (3) -> subclassHit (18), proto 0
    # 7: Method (6) -> invoke (16), proto 2
    method_ids = [
        (0, 1, strings.index("getDeviceId")),
        (1, 0, strings.index("exactHit")),
        (2, 1, strings.index("getDeviceId")),
        (3, 0, strings.index("doNative")),
        (3, 0, strings.index("exactHit")),
        (3, 0, strings.index("reflectHit")),
        (3, 0, strings.index("subclassHit")),
        (6, 2, strings.index("invoke")),
    ]
    method_id_off = proto_id_off + len(protos_meta) * 12
    class_def_off = method_id_off + len(method_ids) * 8

    # Two class_defs: LibClass (type 1), MainActivity (type 3)
    data_off = class_def_off + 2 * 32
    buf = bytearray(data_off)

    # Write string data
    cursor = data_off
    for s in strings:
        str_offsets.append(cursor)
        encoded = _encode_uleb128(len(s)) + s.encode("utf-8") + b"\x00"
        buf.extend(encoded)
        cursor += len(encoded)

    # Align to 4 bytes
    while cursor % 4 != 0:
        buf.append(0)
        cursor += 1

    # Write type_lists for protos that have params
    proto_param_offs = []
    for _, _, ptypes in protos_meta:
        if not ptypes:
            proto_param_offs.append(0)
        else:
            proto_param_offs.append(cursor)
            chunk = struct.pack("<I", len(ptypes)) + struct.pack(f"<{len(ptypes)}H", *ptypes)
            while len(chunk) % 4 != 0:
                chunk += b"\x00"
            buf.extend(chunk)
            cursor += len(chunk)

    def make_code_item(callee_mid: int) -> int:
        off = cursor
        # code_item header: reg=1, ins=1, outs=1, tries=0, debug=0, insns_size=4 units (35c + 10x)
        # 35c invoke-virtual {v0}, method@callee_mid -> 0x006e, callee_mid, 0x0000; then 0x000e return-void
        insns = struct.pack("<HHHH", 0x106E, callee_mid, 0x0000, 0x000E)
        item = struct.pack("<HHHHII", 1, 1, 1, 0, 0, 4) + insns
        buf.extend(item)
        return off

    code_lib = make_code_item(0)
    cursor = len(buf)
    code_exact = make_code_item(0)
    cursor = len(buf)
    code_reflect = make_code_item(7)
    cursor = len(buf)
    code_subclass = make_code_item(2)
    cursor = len(buf)

    # class_data_item for LibClass: 0 sf, 0 if, 0 dm, 1 vm (mid 1 -> code_lib)
    lib_class_data_off = cursor
    lib_cd = (
        _encode_uleb128(0) + _encode_uleb128(0) + _encode_uleb128(0) + _encode_uleb128(1)
        + _encode_uleb128(1) + _encode_uleb128(1) + _encode_uleb128(code_lib)
    )
    buf.extend(lib_cd)
    cursor += len(lib_cd)

    # class_data_item for MainActivity: 0 sf, 0 if, 0 dm, 4 vm (mids 3, 4, 5, 6)
    main_class_data_off = cursor
    main_cd = bytearray()
    main_cd.extend(_encode_uleb128(0) + _encode_uleb128(0) + _encode_uleb128(0) + _encode_uleb128(4))
    # mid 3: doNative (ACC_NATIVE=0x0100, code_off=0)
    main_cd.extend(_encode_uleb128(3) + _encode_uleb128(0x0101) + _encode_uleb128(0))
    # mid 4 (+1): exactHit
    main_cd.extend(_encode_uleb128(1) + _encode_uleb128(1) + _encode_uleb128(code_exact))
    # mid 5 (+1): reflectHit
    main_cd.extend(_encode_uleb128(1) + _encode_uleb128(1) + _encode_uleb128(code_reflect))
    # mid 6 (+1): subclassHit
    main_cd.extend(_encode_uleb128(1) + _encode_uleb128(1) + _encode_uleb128(code_subclass))
    buf.extend(main_cd)
    cursor += len(main_cd)

    file_size = len(buf)

    # Patch tables into header offsets
    for i, off in enumerate(str_offsets):
        struct.pack_into("<I", buf, str_id_off + i * 4, off)
    for i, tid in enumerate(types_list):
        struct.pack_into("<I", buf, type_id_off + i * 4, tid)
    for i, ((shorty, ret_t, _), p_off) in enumerate(zip(protos_meta, proto_param_offs)):
        struct.pack_into("<3I", buf, proto_id_off + i * 12, shorty, ret_t, p_off)
    for i, (c_i, p_i, n_i) in enumerate(method_ids):
        struct.pack_into("<HHI", buf, method_id_off + i * 8, c_i, p_i, n_i)

    # class_defs: LibClass (type_idx 1), MainActivity (type_idx 3)
    struct.pack_into("<8I", buf, class_def_off, 1, 1, 4, 0, 0xFFFFFFFF, 0, lib_class_data_off, 0)
    struct.pack_into("<8I", buf, class_def_off + 32, 3, 1, 4, 0, 0xFFFFFFFF, 0, main_class_data_off, 0)

    # Header
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", buf, 0x20, file_size)
    struct.pack_into("<I", buf, 0x24, 0x70)
    struct.pack_into("<I", buf, 0x28, 0x12345678)
    struct.pack_into("<6I", buf, 0x38, len(strings), str_id_off, len(types_list), type_id_off, len(protos_meta), proto_id_off)
    struct.pack_into("<4I", buf, 0x58, len(method_ids), method_id_off, 2, class_def_off)
    return bytes(buf)


def test_dex_scanner_parity_and_skip_packages(tmp_path):
    dex_bytes = _build_synthetic_dex()
    apk_path = tmp_path / "synthetic.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("classes.dex", dex_bytes)

    sources = {
        "Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;": {
            "category": "TELEPHONY",
            "original_soot_signature": "",
        }
    }
    sec_sources = {
        ("getDeviceId", "()Ljava/lang/String;"): {
            "category": "TELEPHONY",
            "original_soot_signature": "",
        }
    }

    scanner = DexScanner(sources, {}, sec_sources, {})
    results, dex_count = scanner.scan_apk(str(apk_path), workers=1)

    assert dex_count == 1
    for r in results:
        assert "androidx" not in r["class"]

    hits = [r for r in results if r["type"] == "hit"]
    flags = [r for r in results if r["type"] == "flag"]

    assert len(hits) == 2
    exact = next(h for h in hits if h["method"] == "exactHit()V")
    assert exact["match_type"] == "exact"
    assert exact["target_signature"] == "Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;"

    subclass = next(h for h in hits if h["method"] == "subclassHit()V")
    assert subclass["match_type"] == "name_descriptor"
    assert subclass["target_signature"] == "Lcom/example/MyManager;->getDeviceId()Ljava/lang/String;"

    flag_names = {f["flag"] for f in flags}
    assert flag_names == {"native_method", "reflection"}


def test_linker_priority_and_tie_breaking():
    class DummyMapper:
        def get_permissions_for_signature(self, signature):
            return []

    manifest = ManifestData(
        package_name="com.example",
        target_sdk=34,
        permissions=set(),
        components={"Lcom/example/MainActivity;"},
    )
    linker = Linker(manifest, DummyMapper(), enable_l4=True)

    src = {"kind": "source", "class": "Lcom/example/MainActivity;", "method": "m1", "target_signature": "S1"}
    # Notice L2 sink appears BEFORE L1 sink in list; L1 must still win, and first L1 wins ties.
    snk_l2 = {"kind": "sink", "class": "Lcom/example/MainActivity;", "method": "other", "id": "l2"}
    snk_l1_first = {"kind": "sink", "class": "Lcom/example/MainActivity;", "method": "m1", "id": "l1_first"}
    snk_l1_second = {"kind": "sink", "class": "Lcom/example/MainActivity;", "method": "m1", "id": "l1_second"}

    findings = linker.link([src, snk_l2, snk_l1_first, snk_l1_second])
    assert len(findings) == 1
    assert findings[0].link_level == "L1"
    assert findings[0].sink["id"] == "l1_first"


def test_manifest_parse_xml():
    xml_data = b'''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">
        <uses-sdk android:targetSdkVersion="34" />
        <uses-permission android:name="android.permission.INTERNET" />
        <application>
            <activity android:name=".MainActivity" />
        </application>
    </manifest>'''
    parsed = ManifestParser().parse_xml(xml_data)
    assert parsed.package_name == "com.example.demo"
    assert parsed.target_sdk == 34
    assert "android.permission.INTERNET" in parsed.permissions
    assert "Lcom/example/demo/MainActivity;" in parsed.components
