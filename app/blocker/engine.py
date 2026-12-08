"""PyBlockerEngine: wires matcher, storage, cache, upstream, logging, DNS server."""
from __future__ import annotations
import errno
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, Optional

from dnslib import CNAME, DNSRecord, QTYPE, RR
from sqlalchemy import func

from ..core.config import PyBlockerConfig, load_config
from ..core.constants import DATA_DIR, DB_PATH
from ..core.exceptions import (AdminRequiredError, InvalidDomainError, RuleError,
                               ServerError)
from ..core.types import Action, Decision, MatchResult, RuleType, Scope
from ..dns import responses
from ..dns.cache import DnsCache
from ..dns.protocol import normalize_domain, qtype_name
from ..dns.safesearch import safesearch_target
from ..dns.server import DnsServer
from ..dns.upstream import UpstreamResolver, UpstreamError
from ..doh import detector as doh_detector
from ..logging.events import EventLog, QueryEvent
from ..logging.logger import logger
from ..logging.statistics import Statistics, today_counts
from ..storage.database import Database
from ..storage.migrations import migrate
from ..storage.models import Category, Client, Domain, Rule, Setting
from ..storage.repositories import (CategoryRepository, ClientRepository,
                                    LogRepository, RuleRepository,
                                    SettingsRepository)
from .blocklists import is_bypass_domain
from .keywords import is_adult_by_keyword
from .matcher import DomainMatcher
from .rules import build_view, compute_state, describe_schedule
from .scheduler import Maintenance


@dataclass
class ClientRef:
    id: int
    ip: str
    hostname: str
    seen: datetime


class PyBlockerEngine:
    def __init__(self, config: Optional[PyBlockerConfig] = None):
        self.config = config or load_config()
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.db = Database(DB_PATH)
        migrate(self.db)
        self.cache = (DnsCache(self.config.cache.max_entries)
                      if self.config.cache.enabled else None)
        self.upstream = UpstreamResolver(self.config.dns.upstream,
                                         timeout=self.config.dns.timeout)
        self.stats = Statistics()
        if self.config.logging.enabled:
            try:
                self.stats.seed(today_counts(self.db))
            except Exception as e:
                logger.warning("could not seed today stats: %s", e)
        self.events = EventLog(self.db,
                               retention_days=self.config.logging.retention_days,
                               enabled=self.config.logging.enabled)
        self.matcher = DomainMatcher()
        self.rules_repo = RuleRepository(self.db)
        self.clients_repo = ClientRepository(self.db)
        self.categories_repo = CategoryRepository(self.db)
        self.logs_repo = LogRepository(self.db)
        self.settings_repo = SettingsRepository(self.db)
        self._clients: Dict[str, ClientRef] = {}
        self._clients_lock = threading.Lock()
        self._server: Optional[DnsServer] = None
        self._protect_host_ip: Optional[str] = None
        self._reload_lock = threading.Lock()
        self._cat_domains: set = set()
        self._cat_sig = None
        self._rule_count = 0
        self._rules_signature = None
        self._logical_sig = None
        self.reload(force_categories=True)
        self.maintenance = Maintenance(self)
        self.maintenance.start()

    # ------------------------------------------------------------------ rules

    @staticmethod
    def _flush_os_dns_cache() -> None:
        """Best-effort flush of systemd-resolved cache so new blocks apply immediately."""
        import shutil
        import subprocess
        from ..network.firewall import is_admin
        if not is_admin():
            return
        exe = shutil.which("resolvectl")
        if not exe:
            return
        try:
            subprocess.run([exe, "flush-caches"], capture_output=True, timeout=2)
        except Exception:
            pass

    def _logical_signatures(self):
        """Fast O(1)/O(log N) metadata signature (never scans 1M+ domain rows)."""
        with self.db.session() as s:
            rule_sig = tuple(
                (r.id, r.domain_id, bool(r.enabled), bool(r.paused), r.updated_at)
                for r in s.query(Rule).order_by(Rule.id).all()
            )
            cat_sig = tuple(
                (c.id, bool(c.enabled))
                for c in s.query(Category).order_by(Category.id).all()
            )
            rev_row = s.get(Setting, "cat_rev")
            cat_rev = rev_row.value if rev_row is not None else None
        return rule_sig, (cat_sig, cat_rev)

    def _reload_locked(self, *, reload_categories: bool = False,
                       flush_os_cache: bool = False) -> None:
        """Must be called with self._reload_lock held. Never nests DB sessions."""
        rule_sig, cat_state = self._logical_signatures()
        need_cats = reload_categories or (cat_state != self._cat_sig)

        with self.db.session() as s:
            rows = (
                s.query(Rule, Domain.domain)
                .join(Domain, Rule.domain_id == Domain.id)
                .all()
            )
            views = [build_view(r, dom) for r, dom in rows]

        if need_cats:
            self._cat_domains = self.categories_repo.domains_for_enabled()
            self._cat_sig = cat_state

        self._rule_count = len(views)
        self.matcher.rebuild(views, self._cat_domains, system_domains=set())
        if self.cache:
            self.cache.clear()
        self._rules_signature = self._database_signature()
        self._logical_sig = (rule_sig, cat_state)
        if flush_os_cache:
            self._flush_os_dns_cache()

    def reload(self, *, force_categories: bool = False) -> None:
        """Reload rules (and enabled category domains only if categories changed)."""
        with self._reload_lock:
            self._reload_locked(reload_categories=force_categories, flush_os_cache=False)

    @staticmethod
    def _database_signature():
        paths = (DB_PATH, DB_PATH.with_name(f"{DB_PATH.name}-wal"),
                 DB_PATH.with_name(f"{DB_PATH.name}-shm"))
        return tuple((p.stat().st_mtime_ns, p.stat().st_size) if p.exists()
                     else None for p in paths)

    def _reload_if_changed(self) -> None:
        signature = self._database_signature()
        if signature == self._rules_signature:
            return
        # Non-blocking acquire avoids a thundering herd of concurrent UDP threads
        if not self._reload_lock.acquire(blocking=False):
            return
        try:
            signature = self._database_signature()
            if signature == self._rules_signature:
                return
            rule_sig, cat_state = self._logical_signatures()
            logical = (rule_sig, cat_state)
            if logical != self._logical_sig:
                self._reload_locked(
                    reload_categories=(cat_state != self._cat_sig),
                    flush_os_cache=True,
                )
            else:
                self._rules_signature = signature
        finally:
            self._reload_lock.release()

    def add_block(self, domain: str, rule_type, *, scope="global",
                  client_ip=None, start_at=None, end_at=None,
                  recurrence=None, note: str = "") -> int:
        domain = normalize_domain(domain)
        rt = RuleType(rule_type) if isinstance(rule_type, str) else rule_type
        sc = scope.value if isinstance(scope, Scope) else str(scope)
        client_id = None
        if sc == "client":
            if not client_ip:
                raise RuleError("client-scoped rule requires a client IP")
            client_id = self.clients_repo.get_or_create(client_ip)
        if start_at and end_at and end_at <= start_at:
            raise RuleError("end must be after start")
        rid = self.rules_repo.create_rule(domain, rt, scope=sc, client_id=client_id,
                                           start_at=start_at, end_at=end_at,
                                           recurrence=recurrence, note=note)
        self.reload()
        logger.info("rule #%d: block %s (%s, scope=%s)", rid, domain, rt.value, sc)
        return rid

    def remove_block(self, domain: str, rule_id: Optional[int] = None) -> int:
        """Removing the parent-domain rule unblocks the entire subdomain tree."""
        n = self.rules_repo.delete_rules_for_domain(domain, rule_id=rule_id)
        self.reload()
        return n

    def delete_rule(self, rule_id: int) -> bool:
        ok = self.rules_repo.delete_rule(rule_id)
        if ok:
            self.reload()
        return ok

    def set_rule_enabled(self, rule_id: int, enabled: bool) -> bool:
        ok = self.rules_repo.set_enabled(rule_id, enabled)
        if ok:
            self.reload()
        return ok

    def set_rule_paused(self, rule_id: int, paused: bool) -> bool:
        ok = self.rules_repo.set_paused(rule_id, paused)
        if ok:
            self.reload()
        return ok

    def list_rules(self, domain_filter: Optional[str] = None) -> list:
        with self.db.session() as s:
            q = (s.query(Rule, Domain, Client)
                 .join(Domain, Rule.domain_id == Domain.id)
                 .outerjoin(Client, Rule.client_id == Client.id))
            if domain_filter:
                q = q.filter(Domain.domain.like(f"%{domain_filter.lower()}%"))
            rows = q.order_by(Domain.domain).all()
        out = []
        for rule, dom, cli in rows:
            rv = build_view(rule, dom.domain)
            out.append({
                "id": rule.id, "domain": dom.domain, "type": rule.rule_type,
                "state": compute_state(rv).value,
                "scope": rule.scope, "client": cli.ip_address if cli else None,
                "schedule": describe_schedule(rv),
                "enabled": bool(rule.enabled), "paused": bool(rule.paused),
                "note": rule.note or "",
            })
        return out

    # ---------------------------------------------------------------- clients

    def _client_ref(self, ip: str) -> Optional[ClientRef]:
        with self._clients_lock:
            ref = self._clients.get(ip)
            if ref is None:
                try:
                    cid = self.clients_repo.get_or_create(ip)
                except Exception:
                    return None
                ref = ClientRef(id=cid, ip=ip, hostname="", seen=datetime.now())
                self._clients[ip] = ref
            ref.seen = datetime.now()
            return ref

    def list_clients(self) -> list:
        with self.db.session() as s:
            rows = s.query(Client).order_by(Client.ip_address).all()
        return [{"id": c.id, "ip": c.ip_address, "mac": c.mac_address or "",
                 "hostname": c.hostname or "", "description": c.description or "",
                 "last_seen": c.last_seen} for c in rows]

    def set_client_description(self, client_id: int, description: str) -> bool:
        return self.clients_repo.set_description(client_id, description)

    def forget_client(self, client_id: int) -> bool:
        ok = self.clients_repo.forget(client_id)
        if ok:
            self.reload()
        return ok

    # ------------------------------------------------------------- categories

    def list_categories(self) -> list:
        return self.categories_repo.list_with_counts()

    def toggle_category(self, category_id: int, enabled: bool) -> bool:
        ok = self.categories_repo.set_enabled(category_id, enabled)
        if ok:
            self.reload()
        return ok

    def import_category(self, name: str, path: str, description: str = "") -> int:
        from .categories import import_category_file
        return import_category_file(self, name, path, description)

    def sample_category_domains(self, category_id: int, limit: int = 10) -> list:
        return self.categories_repo.sample_domains(category_id, limit)

    # ------------------------------------------------------------------- logs

    def recent_logs(self, limit: int = 50, action: Optional[str] = None) -> list:
        return self.logs_repo.recent(limit=limit, action=action)

    def top_blocked(self, limit: int = 10) -> list:
        return self.logs_repo.top_blocked(limit)

    def per_client_stats(self) -> list:
        return self.logs_repo.per_client_stats()

    # --------------------------------------------------------------- decision

    def _is_family_allowlisted(self, domain: str) -> bool:
        allow = self.config.family.allowlist
        if not allow or not domain:
            return False
        allow_set = {d.strip().lower().rstrip(".") for d in allow if d and d.strip()}
        labels = domain.split(".")
        return any(".".join(labels[i:]) in allow_set for i in range(len(labels)))

    def decide(self, domain: str, client_ip: Optional[str] = None) -> Decision:
        """Apply allowlist, rule engine, keyword filter, and DoH policy."""
        if self._is_family_allowlisted(domain):
            return Decision(Action.ALLOW, reason="family-allowlist")
        ref = self._client_ref(client_ip) if client_ip else None
        cid = ref.id if ref else None
        m = self.matcher.match(domain, cid)
        if m:
            return Decision(Action.BLOCK, matched=m, reason=m.rule_type or "rule")
        if self.config.family.keyword_filter and is_adult_by_keyword(domain):
            return Decision(
                Action.BLOCK,
                matched=MatchResult(domain=domain, rule_id=None,
                                    rule_type="adult-keyword"),
                reason="adult-keyword",
            )
        if (self.config.family.strict_parental or self.config.family.block_bypass_proxies) and is_bypass_domain(domain):
            return Decision(
                Action.BLOCK,
                matched=MatchResult(domain=domain, rule_id=None,
                                    rule_type="bypass-proxy"),
                reason="bypass-proxy",
            )
        if self.config.doh.enabled and doh_detector.is_doh_endpoint(domain):
            if self.config.doh.mode == "block":
                return Decision(Action.BLOCK,
                                matched=MatchResult(domain=domain, rule_id=None,
                                                    rule_type="doh-policy"),
                                reason="doh-policy")
            return Decision(Action.ALLOW, doh_flagged=True, reason="doh-endpoint")
        return Decision(Action.ALLOW)

    # ------------------------------------------------------------- dns packet

    def _resolve_safesearch(self, request: DNSRecord, domain: str,
                            target: str, qtype: int, tcp: bool) -> bytes:
        # Block HTTPS (65) / SVCB (64) records with NODATA so browsers cannot
        # bypass SafeSearch via non-SafeSearch ipv4hint/ipv6hint or QUIC hints.
        if qtype in (64, 65):
            reply = request.reply()
            reply.header.rcode = 0  # NOERROR / NODATA
            return reply.pack()
        if qtype == QTYPE.CNAME:
            reply = request.reply()
            reply.add_answer(RR(request.q.qname, QTYPE.CNAME, ttl=300, rdata=CNAME(target)))
            return reply.pack()
        q = DNSRecord.question(target, qtype_name(qtype))
        resp = self.upstream.resolve(q.pack())
        if not tcp and len(resp) > 512:
            try:
                resp = self.upstream.resolve(q.pack(), use_tcp=True)
            except UpstreamError:
                pass
        up = DNSRecord.parse(resp)
        reply = request.reply()
        reply.header.rcode = up.header.rcode
        reply.add_answer(RR(request.q.qname, QTYPE.CNAME, ttl=300, rdata=CNAME(target)))
        for rr in up.rr:
            reply.add_answer(rr)
        return reply.pack()

    def process_packet(self, data: bytes, client_ip: str,
                       tcp: bool = False) -> Optional[bytes]:
        t0 = time.perf_counter()
        try:
            request = DNSRecord.parse(data)
        except Exception:
            return None
        try:
            self._reload_if_changed()
            qname = str(request.q.qname).rstrip(".").lower()
            qtype = int(request.q.qtype)
            domain = qname
            if domain:
                try:
                    domain = normalize_domain(domain)
                except InvalidDomainError:
                    domain = qname   # crafted/odd names still get matched as-is

            decision = self.decide(domain, client_ip) if domain \
                else Decision(Action.ALLOW)

            if decision.action is Action.BLOCK:
                kind = self.config.blocking.response
                reply = responses.blocked_reply(
                    request, kind,
                    self.config.blocking.sinkhole_ipv4,
                    self.config.blocking.sinkhole_ipv6)
                out = reply.pack()
                self._record(client_ip, domain, decision, qtype, t0, "block", kind)
                return out

            ss_target = (safesearch_target(domain, youtube_mode=self.config.family.youtube_restricted)
                         if (self.config.family.safesearch
                             and qtype in (QTYPE.A, QTYPE.AAAA, QTYPE.CNAME, 64, 65))
                         else None)
            key = (f"ss:{domain}" if ss_target else domain, qtype)
            cached = self.cache.get(key) if self.cache else None
            if cached is not None:
                out = responses.rewrite_id(cached, request.header.id)
                self._record(client_ip, domain, decision, qtype, t0, "allow",
                             "cache", cache_hit=True)
                return out

            try:
                if ss_target:
                    resp = self._resolve_safesearch(request, domain, ss_target, qtype, tcp)
                    if self.cache:
                        ttl = responses.extract_ttl(resp)
                        ttl = max(self.config.dns.min_ttl,
                                  min(ttl, self.config.dns.max_ttl))
                        self.cache.put(key, resp, ttl)
                    self._record(client_ip, domain, decision, qtype, t0, "allow",
                                 "safesearch")
                    return resp

                resp = self.upstream.resolve(data)
                if not tcp and len(resp) > 512:   # avoid truncation for UDP clients
                    try:
                        resp = self.upstream.resolve(data, use_tcp=True)
                    except UpstreamError:
                        pass
                if self.cache:
                    ttl = responses.extract_ttl(resp)
                    ttl = max(self.config.dns.min_ttl,
                              min(ttl, self.config.dns.max_ttl))
                    self.cache.put(key, resp, ttl)
                self._record(client_ip, domain, decision, qtype, t0, "allow",
                             "upstream")
                return resp    # upstream response echoes our request ID
            except UpstreamError as e:
                self.stats.bump("upstream_failures")
                logger.error("upstream failure: %s", e)
                self._record(client_ip, domain, decision, qtype, t0, "error",
                             "servfail")
                return responses.servfail_reply(request).pack()
        except Exception as e:
            logger.exception("query processing error: %s", e)
            try:
                return responses.servfail_reply(request).pack()
            except Exception:
                return None

    def _record(self, client_ip, domain, decision, qtype, t0, action,
                response_kind, cache_hit=False) -> None:
        latency = (time.perf_counter() - t0) * 1000.0
        self.stats.bump("requests")
        if action == "block":
            self.stats.bump("blocked")
        elif action == "allow":
            self.stats.bump("allowed")
        if cache_hit:
            self.stats.bump("cache_hits")
        if decision is not None and decision.doh_flagged:
            self.stats.bump("doh_flagged")
        with self._clients_lock:
            ref = self._clients.get(client_ip)
        matched = decision.matched.domain if (decision and decision.matched) else ""
        rule_id = decision.matched.rule_id if (decision and decision.matched) else None
        reason = (decision.reason if decision else "")[:32]
        self.events.push(QueryEvent(
            ts=datetime.now(), client_ip=client_ip,
            client_id=ref.id if ref else None,
            domain=domain, action=action, matched_domain=matched, rule_id=rule_id,
            reason=reason, response=response_kind[:32],
            query_type=qtype_name(qtype), latency_ms=round(latency, 2),
            cache_hit=cache_hit))

    # ----------------------------------------------------------------- server

    def is_running(self) -> bool:
        return self._server is not None and self._server.running

    def start_server(self, host: Optional[str] = None, port: Optional[int] = None) -> None:
        if self.is_running():
            return
        host = host or self.config.dns.listen.host
        port = int(port or self.config.dns.listen.port)
        try:
            self._server = DnsServer(self, host, port)
        except PermissionError as e:
            raise AdminRequiredError(
                f"binding {host}:{port} requires root/administrator "
                f"(or CAP_NET_BIND_SERVICE): {e}")
        except OSError as e:
            if e.errno == errno.EADDRINUSE:
                raise ServerError(
                    f"binding {host}:{port} failed because the address is already in use") from e
            raise ServerError(f"binding {host}:{port} failed: {e}") from e
        self._server.start()
        bound_desc = ", ".join(self._server.bound_hosts or [self._server.bound_host])
        logger.info("DNS server listening on %s:%s (udp+tcp)",
                    bound_desc, self._server.bound_port)

    def stop_server(self) -> None:
        if self._server:
            self._server.stop()
            self._server = None
            logger.info("DNS server stopped")

    def serve(self, host: Optional[str] = None, port: Optional[int] = None,
              protect_host: bool = False) -> None:
        """Foreground mode (used by `pyblocker serve` and system services)."""
        import signal

        stop_flag = threading.Event()
        prev_sigterm = None
        if threading.current_thread() is threading.main_thread():
            def _handle_term(signum, frame):
                stop_flag.set()
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_term)

        self.start_server(host=host, port=port)
        if protect_host and self._server:
            from ..network.firewall import is_admin
            from ..network.dns_config import set_host_dns
            if is_admin():
                hosts = self._server.bound_hosts or [self._server.bound_host]
                target = "127.0.0.1" if ("127.0.0.1" in hosts or "0.0.0.0" in hosts) else hosts[0]
                try:
                    set_host_dns(server=target)
                    self._protect_host_ip = target
                    logger.info("Host DNS directed to PyBlocker (%s)", target)
                except Exception as ex:
                    logger.warning("Could not configure host DNS: %s", ex)
        try:
            while self.is_running() and not stop_flag.is_set():
                stop_flag.wait(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)
            if self._protect_host_ip:
                from ..network.dns_config import restore_host_dns
                try:
                    restore_host_dns()
                    logger.info("Host DNS restored to default resolver")
                except Exception as ex:
                    logger.warning("Could not restore host DNS: %s", ex)
                self._protect_host_ip = None
            self.shutdown()

    # ----------------------------------------------------------------- status

    def status(self) -> dict:
        snap = self.stats.snapshot()
        req = snap.get("requests", 0)
        blocked = snap.get("blocked", 0)
        listen_str = (f"{self._server.bound_host}:{self._server.bound_port}"
                      if (self._server and self.is_running())
                      else f"{self.config.dns.listen.host}:{self.config.dns.listen.port}")
        return {
            "server_running": self.is_running(),
            "listen": listen_str,
            "upstreams": list(self.config.dns.upstream),
            "clients": len(self.list_clients()),
            "rules": self._rule_count,
            "requests_today": req,
            "blocked_today": blocked,
            "allowed_today": snap.get("allowed", 0),
            "block_rate": (blocked / req * 100.0) if req else 0.0,
            "cache": self.cache.stats() if self.cache else {"enabled": False},
            "matcher": self.matcher.stats(),
        }

    # ------------------------------------------------------------ reconfigure

    def update_config(self, cfg: PyBlockerConfig) -> None:
        self.config = cfg
        self.upstream = UpstreamResolver(cfg.dns.upstream, timeout=cfg.dns.timeout)
        if cfg.cache.enabled and self.cache is None:
            self.cache = DnsCache(cfg.cache.max_entries)
        elif not cfg.cache.enabled:
            self.cache = None
        self.reload()
        logger.info("configuration updated")

    def shutdown(self) -> None:
        self.stop_server()
        self.maintenance.stop()
        self.events.stop()
        self.db.close()
