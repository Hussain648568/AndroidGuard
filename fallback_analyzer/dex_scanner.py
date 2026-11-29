import logging
import struct
import zipfile
from multiprocessing import Pool
from typing import Any, Dict, List, Optional, Sequence, Tuple

from fallback_analyzer.config import SKIP_PACKAGES

logger = logging.getLogger(__name__)

# Exact Dalvik opcode widths in 16-bit code units (0x00..0xff) per AOSP DEX format.
DALVIK_OP_WIDTHS: Tuple[int, ...] = (
    1, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 2, 3, 2, 2, 3, 5, 2, 2, 3, 2, 1, 1, 2,
    2, 1, 2, 2, 3, 3, 3, 1, 1, 2, 3, 3, 3, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1,
    1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3,
    3, 3, 3, 1, 3, 3, 3, 3, 3, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 4, 3, 3, 2, 2,
)

# Dalvik invoke-{virtual,super,direct,static,interface}{,/range} opcodes matching Smali INVOKE_PATTERN.
_INVOKE_OPCODES = frozenset((0x6E, 0x6F, 0x70, 0x71, 0x72, 0x74, 0x75, 0x76, 0x77, 0x78))
_ACC_NATIVE = 0x0100

_EVASION_PREFIXES = (
    ("Ldalvik/system/DexClassLoader;-><init>", "DexClassLoader"),
    ("Ldalvik/system/PathClassLoader;-><init>", "PathClassLoader"),
    ("Ljava/lang/reflect/Method;->invoke", "reflection"),
    ("Ljava/lang/System;->loadLibrary", "System.loadLibrary"),
    ("Ljava/lang/Runtime;->loadLibrary", "System.loadLibrary"),
)

_dex_worker_state: Tuple[Dict, Dict, Dict, Dict, Tuple[str, ...]] = ({}, {}, {}, {}, ())


def _init_dex_worker(
    sources: Dict,
    sinks: Dict,
    sec_sources: Dict,
    sec_sinks: Dict,
    skip_packages: Sequence[str],
):
    """Initializes read-only SuSi tables once per multiprocessing worker."""
    global _dex_worker_state
    _dex_worker_state = (sources, sinks, sec_sources, sec_sinks, tuple(skip_packages))


def _read_uleb128(buf: bytes, offset: int) -> Tuple[int, int]:
    """Decodes an unsigned LEB128 integer from DEX byte buffer."""
    result = 0
    shift = 0
    while True:
        byte = buf[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, offset
        shift += 7


def _match_evasion_flag(sig: str) -> Optional[str]:
    for prefix, flag_name in _EVASION_PREFIXES:
        if prefix in sig:
            return flag_name
    return None


def _match_susi(
    sig: str,
    method_name: str,
    descriptor: str,
    primary: Dict,
    secondary: Dict,
) -> Optional[Tuple[str, str]]:
    entry = primary.get(sig)
    if entry is not None:
        return entry["category"], "exact"
    entry = secondary.get((method_name, descriptor))
    if entry is not None:
        return entry["category"], "name_descriptor"
    return None


def _payload_step(blob: bytes, code_start: int, pc: int, hi: int) -> int:
    """Computes code-unit length of Dalvik switch/array data payloads at pc."""
    if hi == 1 and pc + 2 <= (len(blob) - code_start) // 2:
        size = struct.unpack_from("<H", blob, code_start + (pc + 1) * 2)[0]
        return max(1, size * 2 + 4)
    if hi == 2 and pc + 2 <= (len(blob) - code_start) // 2:
        size = struct.unpack_from("<H", blob, code_start + (pc + 1) * 2)[0]
        return max(1, size * 4 + 2)
    if hi == 3 and pc + 4 <= (len(blob) - code_start) // 2:
        elem_width, size = struct.unpack_from("<HI", blob, code_start + (pc + 1) * 2)
        return max(1, ((size * elem_width + 1) // 2) + 4)
    return 1


def scan_dex_bytes(
    blob: bytes,
    dex_name: str,
    sources: Dict,
    sinks: Dict,
    sec_sources: Dict,
    sec_sinks: Dict,
    skip_packages: Sequence[str],
) -> List[Dict[str, Any]]:
    """Scans a single DEX binary buffer in memory and emits hit/flag dicts matching Scanner."""
    if len(blob) < 0x70 or blob[:4] != b"dex\n":
        return []

    str_size, str_off, type_size, type_off, proto_size, proto_off = struct.unpack_from("<6I", blob, 0x38)
    meth_size, meth_off, class_size, class_off = struct.unpack_from("<4I", blob, 0x58)

    str_offs = struct.unpack_from(f"<{str_size}I", blob, str_off)
    str_cache: Dict[int, str] = {}

    def get_str(idx: int) -> str:
        cached = str_cache.get(idx)
        if cached is not None:
            return cached
        p = str_offs[idx]
        while blob[p] & 0x80:
            p += 1
        p += 1
        end = blob.index(0, p)
        val = blob[p:end].decode("utf-8", errors="replace")
        str_cache[idx] = val
        return val

    types = [get_str(i) for i in struct.unpack_from(f"<{type_size}I", blob, type_off)]
    proto_cache: Dict[int, str] = {}

    def get_proto(idx: int) -> str:
        cached = proto_cache.get(idx)
        if cached is not None:
            return cached
        _, ret_idx, params_off = struct.unpack_from("<3I", blob, proto_off + idx * 12)
        if params_off == 0:
            desc = f"(){types[ret_idx]}"
        else:
            cnt = struct.unpack_from("<I", blob, params_off)[0]
            param_idxs = struct.unpack_from(f"<{cnt}H", blob, params_off + 4)
            desc = "(" + "".join(types[i] for i in param_idxs) + ")" + types[ret_idx]
        proto_cache[idx] = desc
        return desc

    # Pre-match all referenced method_ids once per DEX before touching class bytecode.
    matched: Dict[int, Tuple[str, Optional[str], Optional[Tuple[str, str]], Optional[Tuple[str, str]]]] = {}
    for mid in range(meth_size):
        cls_idx, proto_i, name_idx = struct.unpack_from("<HHI", blob, meth_off + mid * 8)
        mname = get_str(name_idx)
        desc = get_proto(proto_i)
        sig = f"{types[cls_idx]}->{mname}{desc}"
        evasion = _match_evasion_flag(sig)
        src_match = _match_susi(sig, mname, desc, sources, sec_sources)
        snk_match = _match_susi(sig, mname, desc, sinks, sec_sinks)
        if evasion or src_match or snk_match:
            matched[mid] = (sig, evasion, src_match, snk_match)

    method_sig_cache: Dict[int, str] = {}

    def get_method_sig(mid: int) -> str:
        cached = method_sig_cache.get(mid)
        if cached is not None:
            return cached
        _, proto_i, name_idx = struct.unpack_from("<HHI", blob, meth_off + mid * 8)
        val = f"{get_str(name_idx)}{get_proto(proto_i)}"
        method_sig_cache[mid] = val
        return val

    results: List[Dict[str, Any]] = []
    blob_len = len(blob)

    for ci in range(class_size):
        c_idx, _, _, _, _, _, class_data_off, _ = struct.unpack_from("<8I", blob, class_off + ci * 32)
        if class_data_off == 0:
            continue

        cname = types[c_idx]
        cpath = cname[1:] if cname.startswith("L") else cname
        if any(pkg in cpath for pkg in skip_packages):
            continue

        virtual_file = f"{dex_name}!{cname}"
        p = class_data_off
        sf_sz, p = _read_uleb128(blob, p)
        if_sz, p = _read_uleb128(blob, p)
        dm_sz, p = _read_uleb128(blob, p)
        vm_sz, p = _read_uleb128(blob, p)
        for _ in range((sf_sz + if_sz) * 2):
            _, p = _read_uleb128(blob, p)

        for method_count in (dm_sz, vm_sz):
            cur_mid = 0
            for _ in range(method_count):
                diff, p = _read_uleb128(blob, p)
                acc, p = _read_uleb128(blob, p)
                code_off, p = _read_uleb128(blob, p)
                cur_mid += diff

                if acc & _ACC_NATIVE:
                    results.append({
                        "type": "flag",
                        "class": cname,
                        "flag": "native_method",
                        "file": virtual_file,
                        "line_no": cur_mid,
                    })

                if code_off == 0 or code_off + 16 > blob_len or not matched:
                    continue

                insns_sz = struct.unpack_from("<I", blob, code_off + 12)[0]
                code_start = code_off + 16
                if code_start + insns_sz * 2 > blob_len:
                    continue

                cur_meth: Optional[str] = None
                pc = 0
                while pc < insns_sz:
                    unit = struct.unpack_from("<H", blob, code_start + pc * 2)[0]
                    op = unit & 0xFF
                    if op == 0:
                        hi = unit >> 8
                        pc += _payload_step(blob, code_start, pc, hi) if hi in (1, 2, 3) else 1
                        continue

                    if op in _INVOKE_OPCODES and pc + 1 < insns_sz:
                        callee = struct.unpack_from("<H", blob, code_start + (pc + 1) * 2)[0]
                        entry = matched.get(callee)
                        if entry is not None:
                            if cur_meth is None:
                                cur_meth = get_method_sig(cur_mid)
                            target_sig, evasion_flag, src_match, snk_match = entry
                            if evasion_flag:
                                results.append({
                                    "type": "flag",
                                    "class": cname,
                                    "flag": evasion_flag,
                                    "file": virtual_file,
                                    "line_no": pc,
                                })
                            if src_match:
                                results.append({
                                    "type": "hit",
                                    "kind": "source",
                                    "class": cname,
                                    "method": cur_meth,
                                    "target_signature": target_sig,
                                    "category": src_match[0],
                                    "match_type": src_match[1],
                                    "file": virtual_file,
                                    "line_no": pc,
                                })
                            if snk_match:
                                results.append({
                                    "type": "hit",
                                    "kind": "sink",
                                    "class": cname,
                                    "method": cur_meth,
                                    "target_signature": target_sig,
                                    "category": snk_match[0],
                                    "match_type": snk_match[1],
                                    "file": virtual_file,
                                    "line_no": pc,
                                })
                    pc += DALVIK_OP_WIDTHS[op]

    return results


def _scan_dex_worker(task: Tuple[str, str]) -> List[Dict[str, Any]]:
    apk_path, dex_name = task
    sources, sinks, sec_sources, sec_sinks, skip_packages = _dex_worker_state
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            blob = zf.read(dex_name)
        return scan_dex_bytes(blob, dex_name, sources, sinks, sec_sources, sec_sinks, skip_packages)
    except Exception as exc:
        logger.warning(f"DEX scan error on {dex_name} in {apk_path}: {exc}")
        return []


class DexScanner:
    """Zero-disk in-memory DEX bytecode scanner mirroring Smali Scanner behavior."""

    def __init__(
        self,
        sources: Dict,
        sinks: Dict,
        sec_sources: Dict,
        sec_sinks: Dict,
        skip_packages: Sequence[str] = None,
    ):
        self.sources = sources
        self.sinks = sinks
        self.sec_sources = sec_sources
        self.sec_sinks = sec_sinks
        self.skip_packages = tuple(skip_packages if skip_packages is not None else SKIP_PACKAGES)

    def scan_apk(self, apk_path: str, workers: int = 1) -> Tuple[List[Dict[str, Any]], int]:
        """Scans all root classes*.dex entries in an APK and returns (results, dex_count)."""
        with zipfile.ZipFile(apk_path, "r") as zf:
            dex_names = sorted(n for n in zf.namelist() if n.endswith(".dex") and "/" not in n)
            if not dex_names:
                return [], 0

            pool_workers = min(max(1, workers), len(dex_names))
            if pool_workers == 1:
                results: List[Dict[str, Any]] = []
                for dn in dex_names:
                    results.extend(
                        scan_dex_bytes(
                            zf.read(dn),
                            dn,
                            self.sources,
                            self.sinks,
                            self.sec_sources,
                            self.sec_sinks,
                            self.skip_packages,
                        )
                    )
                return results, len(dex_names)

        results = []
        tasks = [(apk_path, dn) for dn in dex_names]
        with Pool(
            processes=pool_workers,
            initializer=_init_dex_worker,
            initargs=(self.sources, self.sinks, self.sec_sources, self.sec_sinks, self.skip_packages),
        ) as pool:
            for dex_results in pool.imap_unordered(_scan_dex_worker, tasks, chunksize=1):
                results.extend(dex_results)

        return results, len(dex_names)
