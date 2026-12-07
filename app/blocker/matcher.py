"""
Hierarchical domain matcher — the heart of PyBlocker.

Blocking `example.com` stores exactly one entry. At query time the matcher
walks the label suffixes of the queried name:

    www.api.example.com -> www.api.example.com, api.example.com, example.com, com

Only exact-domain or proper-label-suffix matches count, therefore:

    example.com            matches rule 'example.com'   -> BLOCK
    www.example.com        matches rule 'example.com'   -> BLOCK
    foo.bar.example.com    matches rule 'example.com'   -> BLOCK
    notexample.com         no match                     -> ALLOW
    example.com.evil.com   no match (different tree)    -> ALLOW
    myexample.com          no match                     -> ALLOW
"""
from __future__ import annotations
import threading
from typing import Dict, List, Optional, Set

from ..core.types import MatchResult, RuleType
from .rules import RuleView, is_effective_now


class DomainMatcher:
    def __init__(self):
        self._lock = threading.RLock()
        self._static_global: Dict[str, Optional[int]] = {}   # domain -> rule_id (user rules)
        self._category_domains: Set[str] = set()             # enabled category domains (low-RAM set)
        self._static_clients: Dict[int, Dict[str, Optional[int]]] = {}
        self._dynamic: List[RuleView] = []   # time-based rules, evaluated per query
        self._system: Set[str] = set()       # policy-level blocks

    def rebuild(self, rules: List[RuleView], category_domains: Set[str],
                system_domains: Set[str]) -> None:
        static_g: Dict[str, Optional[int]] = {}
        static_c: Dict[int, Dict[str, Optional[int]]] = {}
        dynamic: List[RuleView] = []

        for rv in rules:
            if rv.rule_type is RuleType.FOREVER and rv.enabled and not rv.paused:
                if rv.scope == "client" and rv.client_id is not None:
                    static_c.setdefault(rv.client_id, {})[rv.domain] = rv.id
                else:
                    static_g[rv.domain] = rv.id
            else:
                dynamic.append(rv)

        cat_set = category_domains if isinstance(category_domains, set) else set(category_domains)
        with self._lock:
            self._static_global = static_g
            self._category_domains = cat_set
            self._static_clients = static_c
            self._dynamic = dynamic
            self._system = set(system_domains)

    @staticmethod
    def _suffixes(domain: str) -> List[str]:
        labels = domain.split(".")
        return [".".join(labels[i:]) for i in range(len(labels))]

    def match(self, domain: str,
              client_id: Optional[int] = None) -> Optional[MatchResult]:
        if not domain:
            return None
        suffixes = self._suffixes(domain)
        suffix_set = set(suffixes)

        with self._lock:
            system = self._system
            static_g = self._static_global
            cat_domains = self._category_domains
            client_set = (self._static_clients.get(client_id)
                          if client_id is not None else None)
            dynamic = list(self._dynamic)

        for s in suffixes:
            if s in system:
                return MatchResult(domain=s, rule_id=None, rule_type="system")
        for s in suffixes:
            if s in static_g:
                rid = static_g[s]
                return MatchResult(domain=s, rule_id=rid,
                                   rule_type="rule" if rid is not None else "category")
        if cat_domains:
            for s in suffixes:
                if s in cat_domains:
                    return MatchResult(domain=s, rule_id=None, rule_type="category")
        if client_set:
            for s in suffixes:
                if s in client_set:
                    rid = client_set[s]
                    return MatchResult(domain=s, rule_id=rid, scope="client",
                                       client_id=client_id,
                                       rule_type=("rule" if rid is not None
                                                  else "category"))
        for rv in dynamic:
            if rv.domain not in suffix_set:
                continue
            if rv.scope == "client" and rv.client_id != client_id:
                continue
            if not rv.enabled or rv.paused:
                continue
            if is_effective_now(rv):
                return MatchResult(domain=rv.domain, rule_id=rv.id,
                                   rule_type=rv.rule_type.value, scope=rv.scope,
                                   client_id=rv.client_id)
        return None

    def stats(self) -> dict:
        with self._lock:
            return {"static": len(self._static_global) + len(self._category_domains),
                    "dynamic": len(self._dynamic),
                    "system": len(self._system),
                    "client_scopes": len(self._static_clients)}
