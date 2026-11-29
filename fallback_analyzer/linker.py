from collections import deque
from dataclasses import dataclass
from typing import List, Dict, Any, Optional, Tuple
from fallback_analyzer.manifest import ManifestData
from fallback_analyzer.permission_mapper import PermissionMapper

@dataclass
class Finding:
    source: Dict[str, Any]
    sink: Optional[Dict[str, Any]]
    link_level: str
    permission_required: List[str]
    permission_granted: bool
    flags: List[str]

class Linker:
    """Links source and sink hits based on structural proximity."""

    def __init__(self, manifest_data: ManifestData, permission_mapper: PermissionMapper, enable_l4: bool = False, max_hops: int = 3):
        self.manifest_data = manifest_data
        self.permission_mapper = permission_mapper
        self.enable_l4 = enable_l4
        self.max_hops = max_hops

    def _get_component_for_class(self, smali_class: str) -> Optional[str]:
        """Returns the manifest component that this class belongs to (handles inner classes)."""
        if smali_class in self.manifest_data.components:
            return smali_class
            
        # Check inner classes, e.g. Lcom/example/MainActivity$1; belongs to Lcom/example/MainActivity;
        for comp in self.manifest_data.components:
            # removing trailing ';' to append '$'
            base_comp = comp[:-1]
            if smali_class.startswith(base_comp + "$"):
                return comp
        return None

    def link(self, hits: List[Dict[str, Any]], call_edges: Dict[str, List[str]] = None) -> List[Finding]:
        """
        Links sources and sinks in O(S + K) using pre-indexed sink lookup maps.
        call_edges is an optional adjacency list for L4 linking: { 'Lpkg/Cls;->method()V': ['Lpkg/Cls2;->method2()V'] }
        """
        sources = [h for h in hits if h.get("kind") == "source"]
        sinks = [h for h in hits if h.get("kind") == "sink"]

        if not sources:
            return []

        comp_set = self.manifest_data.components
        has_dollar_comp = any("$" in c for c in comp_set)
        comp_cache: Dict[str, Optional[str]] = {}

        def resolve_comp(smali_class: str) -> Optional[str]:
            if smali_class in comp_cache:
                return comp_cache[smali_class]
            comp: Optional[str] = None
            if smali_class in comp_set:
                comp = smali_class
            elif not has_dollar_comp:
                dollar_idx = smali_class.find("$")
                if dollar_idx != -1:
                    outer = smali_class[:dollar_idx] + ";"
                    if outer in comp_set:
                        comp = outer
            else:
                comp = self._get_component_for_class(smali_class)
            comp_cache[smali_class] = comp
            return comp

        # Pre-index first sink at each structural proximity tier so order/ties match nested loop
        first_l1: Dict[Tuple[str, Optional[str]], Dict[str, Any]] = {}
        first_l2: Dict[str, Dict[str, Any]] = {}
        first_l3: Dict[str, Dict[str, Any]] = {}
        l4_sink_by_sig: Dict[str, Tuple[int, Dict[str, Any]]] = {}
        use_l4 = bool(self.enable_l4 and call_edges)

        for idx, snk in enumerate(sinks):
            snk_cls = snk["class"]
            snk_meth = snk["method"]
            l1_key = (snk_cls, snk_meth)
            if l1_key not in first_l1:
                first_l1[l1_key] = snk
            if snk_cls not in first_l2:
                first_l2[snk_cls] = snk
            snk_comp = resolve_comp(snk_cls)
            if snk_comp and snk_comp not in first_l3:
                first_l3[snk_comp] = snk
            if use_l4:
                sig = f"{snk_cls}->{snk_meth}"
                if sig not in l4_sink_by_sig:
                    l4_sink_by_sig[sig] = (idx, snk)

        perm_cache: Dict[str, Tuple[List[str], bool]] = {}
        findings = []

        for src in sources:
            target_sig = src["target_signature"]
            cached_perm = perm_cache.get(target_sig)
            if cached_perm is None:
                req_perms = self.permission_mapper.get_permissions_for_signature(target_sig)
                granted = (not req_perms) or any(p in self.manifest_data.permissions for p in req_perms)
                perm_cache[target_sig] = (req_perms, granted)
            else:
                req_perms, granted = cached_perm

            src_cls = src["class"]
            src_meth = src["method"]

            best_sink = first_l1.get((src_cls, src_meth))
            if best_sink is not None:
                best_level = "L1"
            else:
                best_sink = first_l2.get(src_cls)
                if best_sink is not None:
                    best_level = "L2"
                else:
                    src_comp = resolve_comp(src_cls)
                    best_sink = first_l3.get(src_comp) if src_comp else None
                    if best_sink is not None:
                        best_level = "L3"
                    elif use_l4:
                        best_sink = self._find_first_l4(src, l4_sink_by_sig, call_edges)
                        best_level = "L4" if best_sink is not None else "UNLINKED"
                    else:
                        best_level = "UNLINKED"

            findings.append(Finding(
                source=src,
                sink=best_sink,
                link_level=best_level,
                permission_required=req_perms,
                permission_granted=granted,
                flags=[]
            ))

        return findings

    def _find_first_l4(
        self,
        src: Dict,
        l4_sink_by_sig: Dict[str, Tuple[int, Dict[str, Any]]],
        edges: Dict[str, List[str]],
    ) -> Optional[Dict[str, Any]]:
        """BFS once from src method within max_hops to pick earliest matching L4 sink."""
        src_method_sig = f"{src['class']}->{src['method']}"
        if src_method_sig not in edges:
            return None

        best_match: Optional[Tuple[int, Dict[str, Any]]] = None
        queue = deque([(src_method_sig, 0)])
        visited = {src_method_sig}

        while queue:
            curr, depth = queue.popleft()
            hit = l4_sink_by_sig.get(curr)
            if hit is not None:
                if best_match is None or hit[0] < best_match[0]:
                    best_match = hit
            if depth < self.max_hops:
                for neighbor in edges.get(curr, ()):
                    if neighbor not in visited:
                        visited.add(neighbor)
                        queue.append((neighbor, depth + 1))

        return best_match[1] if best_match is not None else None
