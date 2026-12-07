"""Data-access repositories."""
from __future__ import annotations
import json
import time
from datetime import datetime, timedelta
from typing import Iterable, List, Optional

from sqlalchemy import case, desc, func, insert, select, update

from ..dns.protocol import normalize_domain
from .models import Category, Client, DNSLog, Domain, Rule, Setting


class RuleRepository:
    def __init__(self, db):
        self.db = db

    def create_rule(self, domain: str, rule_type, *, scope="global",
                    client_id=None, start_at=None, end_at=None, recurrence=None,
                    note="") -> int:
        domain = normalize_domain(domain)
        rt = rule_type.value if hasattr(rule_type, "value") else str(rule_type)
        with self.db.session() as s:
            d = s.query(Domain).filter_by(domain=domain).one_or_none()
            if not d:
                d = Domain(domain=domain)
                s.add(d)
                s.flush()
            rec_json = json.dumps(recurrence) if recurrence else None
            existing = s.query(Rule).filter_by(
                domain_id=d.id, scope=scope, client_id=client_id, rule_type=rt
            ).first()
            if existing and rt == "forever":
                existing.enabled = True
                existing.paused = False
                if note:
                    existing.note = note
                s.flush()
                return existing.id

            rule = Rule(domain_id=d.id, scope=scope, client_id=client_id,
                        rule_type=rt, start_at=start_at, end_at=end_at,
                        recurrence=rec_json,
                        note=note or "")
            s.add(rule)
            s.flush()
            return rule.id

    def delete_rules_for_domain(self, domain: str,
                                rule_id: Optional[int] = None) -> int:
        domain = normalize_domain(domain)
        with self.db.session() as s:
            d = s.query(Domain).filter_by(domain=domain).one_or_none()
            if not d:
                return 0
            q = s.query(Rule).filter(Rule.domain_id == d.id)
            if rule_id:
                q = q.filter(Rule.id == rule_id)
            rules = q.all()
            for r in rules:
                s.delete(r)
            remaining = s.query(Rule).filter(Rule.domain_id == d.id).count()
            if remaining == 0 and d.category_id is None:
                s.delete(d)   # orphaned user domain -> cleanup
            return len(rules)

    def delete_rule(self, rule_id: int) -> bool:
        with self.db.session() as s:
            r = s.get(Rule, rule_id)
            if not r:
                return False
            s.delete(r)
            return True

    def set_enabled(self, rule_id: int, enabled: bool) -> bool:
        with self.db.session() as s:
            r = s.get(Rule, rule_id)
            if not r:
                return False
            r.enabled = enabled
            return True

    def set_paused(self, rule_id: int, paused: bool) -> bool:
        with self.db.session() as s:
            r = s.get(Rule, rule_id)
            if not r:
                return False
            r.paused = paused
            return True


class ClientRepository:
    def __init__(self, db):
        self.db = db

    def get_or_create(self, ip: str, hostname: str = "", mac: str = "") -> int:
        with self.db.session() as s:
            c = s.query(Client).filter_by(ip_address=ip).one_or_none()
            if not c:
                c = Client(ip_address=ip, hostname=hostname, mac_address=mac)
                s.add(c)
                s.flush()
            elif hostname and not c.hostname:
                c.hostname = hostname
            elif mac and not c.mac_address:
                c.mac_address = mac
            return c.id

    def get_id(self, ip: str) -> Optional[int]:
        with self.db.session() as s:
            c = s.query(Client).filter_by(ip_address=ip).one_or_none()
            return c.id if c else None

    def set_description(self, client_id: int, description: str) -> bool:
        with self.db.session() as s:
            c = s.get(Client, client_id)
            if not c:
                return False
            c.description = description
            return True

    def forget(self, client_id: int) -> bool:
        with self.db.session() as s:
            c = s.get(Client, client_id)
            if not c:
                return False
            s.query(Rule).filter(Rule.client_id == client_id).delete()
            s.delete(c)
            return True

    def touch_all(self, ids: List[int]) -> None:
        if not ids:
            return
        with self.db.session() as s:
            now = datetime.now()
            for cid in ids:
                c = s.get(Client, cid)
                if c:
                    c.last_seen = now


class CategoryRepository:
    def __init__(self, db):
        self.db = db

    def list_with_counts(self) -> List[dict]:
        with self.db.session() as s:
            out = []
            for c in s.query(Category).order_by(Category.name).all():
                n = (s.query(func.count(Domain.id))
                     .filter(Domain.category_id == c.id).scalar())
                out.append({"id": c.id, "name": c.name,
                            "description": c.description or "",
                            "enabled": bool(c.enabled), "domains": int(n or 0)})
            return out

    @staticmethod
    def _bump_cat_rev(session) -> None:
        rev = str(time.time_ns())
        row = session.get(Setting, "cat_rev")
        if row is None:
            session.add(Setting(key="cat_rev", value=rev))
        else:
            row.value = rev

    def set_enabled(self, category_id: int, enabled: bool) -> bool:
        with self.db.session() as s:
            c = s.get(Category, category_id)
            if not c:
                return False
            c.enabled = enabled
            self._bump_cat_rev(s)
            return True

    def create(self, name: str, description: str = "") -> int:
        with self.db.session() as s:
            c = s.query(Category).filter_by(name=name).one_or_none()
            if c:
                return c.id
            c = Category(name=name, description=description)
            s.add(c)
            s.flush()
            return c.id

    def add_domains(self, category_id: int, domains: Iterable[str]) -> int:
        seen = set()
        batch = []
        for raw in domains:
            try:
                norm = normalize_domain(raw)
            except Exception:
                continue
            if norm not in seen:
                seen.add(norm)
                batch.append(norm)
        if not batch:
            return 0
        now = datetime.now()
        with self.db.session() as s:
            before = (
                s.query(func.count(Domain.id))
                .filter(Domain.category_id == category_id)
                .scalar()
                or 0
            )
            conn = s.connection()
            stmt = insert(Domain).prefix_with("OR IGNORE")
            for i in range(0, len(batch), 5000):
                chunk = batch[i:i + 5000]
                rows = [
                    {
                        "domain": dom,
                        "category_id": category_id,
                        "description": "",
                        "created_at": now,
                    }
                    for dom in chunk
                ]
                conn.execute(stmt, rows)
            # Assign category to any existing uncategorized (e.g. user-rule) domains
            for i in range(0, len(batch), 500):
                chunk = batch[i:i + 500]
                conn.execute(
                    update(Domain)
                    .where(Domain.category_id.is_(None), Domain.domain.in_(chunk))
                    .values(category_id=category_id)
                )
            after = (
                s.query(func.count(Domain.id))
                .filter(Domain.category_id == category_id)
                .scalar()
                or 0
            )
            self._bump_cat_rev(s)
        return int(after - before)

    def domains_for_enabled(self) -> set:
        with self.db.session() as s:
            ids = [c.id for c in
                   s.query(Category).filter(Category.enabled == True).all()]  # noqa: E712
            if not ids:
                return set()
            # Stream via core connection to avoid building a huge intermediate list
            res = s.connection().execute(
                select(Domain.domain).where(Domain.category_id.in_(ids))
            )
            return {row[0] for row in res}

    def sample_domains(self, category_id: int, limit: int = 10) -> List[str]:
        with self.db.session() as s:
            return [r[0] for r in s.query(Domain.domain)
                    .filter(Domain.category_id == category_id)
                    .order_by(Domain.domain).limit(limit).all()]

    def delete(self, category_id: int) -> bool:
        with self.db.session() as s:
            c = s.get(Category, category_id)
            if not c:
                return False
            s.query(Domain).filter(Domain.category_id == category_id).delete()
            s.delete(c)
            self._bump_cat_rev(s)
            return True


class LogRepository:
    def __init__(self, db):
        self.db = db

    def recent(self, limit: int = 100, action: Optional[str] = None) -> List[dict]:
        with self.db.session() as s:
            q = s.query(DNSLog).order_by(DNSLog.id.desc())
            if action:
                q = q.filter(DNSLog.action == action)
            rows = q.limit(limit).all()
        return [{"ts": r.timestamp, "client": r.client_ip, "domain": r.domain,
                 "action": r.action, "matched": r.matched_domain, "reason": r.reason,
                 "type": r.query_type, "latency": r.latency_ms}
                for r in reversed(rows)]

    def today_counts(self) -> dict:
        since = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        with self.db.session() as s:
            total = (s.query(func.count(DNSLog.id))
                     .filter(DNSLog.timestamp >= since).scalar())
            blocked = (s.query(func.count(DNSLog.id))
                       .filter(DNSLog.timestamp >= since,
                               DNSLog.action == "block").scalar())
        return {"requests": int(total or 0), "blocked": int(blocked or 0),
                "allowed": int(total or 0) - int(blocked or 0)}

    def top_blocked(self, limit: int = 10) -> List[tuple]:
        since = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        with self.db.session() as s:
            rows = (s.query(DNSLog.domain, func.count(DNSLog.id))
                    .filter(DNSLog.action == "block", DNSLog.timestamp >= since)
                    .group_by(DNSLog.domain)
                    .order_by(desc(func.count(DNSLog.id))).limit(limit).all())
        return [(r[0], int(r[1])) for r in rows]

    def per_client_stats(self, limit: int = 20) -> List[dict]:
        with self.db.session() as s:
            blk = func.sum(case((DNSLog.action == "block", 1), else_=0))
            rows = (s.query(DNSLog.client_ip, func.count(DNSLog.id), blk)
                    .filter(DNSLog.client_ip != "")
                    .group_by(DNSLog.client_ip)
                    .order_by(desc(func.count(DNSLog.id))).limit(limit).all())
        return [{"ip": r[0], "queries": int(r[1]), "blocked": int(r[2] or 0)}
                for r in rows]

    def prune(self, days: int) -> int:
        cutoff = datetime.now() - timedelta(days=days)
        with self.db.session() as s:
            return s.query(DNSLog).filter(DNSLog.timestamp < cutoff).delete()


class SettingsRepository:
    def __init__(self, db):
        self.db = db

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        with self.db.session() as s:
            row = s.get(Setting, key)
            return row.value if row is not None else default

    def set(self, key: str, value: str) -> None:
        with self.db.session() as s:
            row = s.get(Setting, key)
            if row is None:
                s.add(Setting(key=key, value=value))
            else:
                row.value = value

    def delete(self, key: str) -> bool:
        with self.db.session() as s:
            row = s.get(Setting, key)
            if row is None:
                return False
            s.delete(row)
            return True
