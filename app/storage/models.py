"""SQLAlchemy ORM models."""
from __future__ import annotations
from datetime import datetime

from sqlalchemy import (Boolean, Column, DateTime, Float, ForeignKey, Integer,
                        String, Text)
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class Category(Base):
    __tablename__ = "categories"
    id = Column(Integer, primary_key=True)
    name = Column(String(64), unique=True, nullable=False)
    description = Column(Text, default="")
    enabled = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.now)


class Domain(Base):
    __tablename__ = "domains"
    id = Column(Integer, primary_key=True)
    domain = Column(String(253), unique=True, nullable=False, index=True)
    description = Column(Text, default="")
    category_id = Column(Integer, ForeignKey("categories.id"), nullable=True, index=True)
    created_at = Column(DateTime, default=datetime.now)


class Rule(Base):
    __tablename__ = "rules"
    id = Column(Integer, primary_key=True)
    domain_id = Column(Integer, ForeignKey("domains.id"), nullable=False, index=True)
    scope = Column(String(16), default="global", nullable=False)   # global | client
    client_id = Column(Integer, ForeignKey("clients.id"), nullable=True)
    rule_type = Column(String(16), nullable=False)
    action = Column(String(8), default="block", nullable=False)
    enabled = Column(Boolean, default=True)
    paused = Column(Boolean, default=False)
    start_at = Column(DateTime, nullable=True)
    end_at = Column(DateTime, nullable=True)
    recurrence = Column(Text, nullable=True)   # JSON schedule spec
    note = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.now)
    updated_at = Column(DateTime, default=datetime.now, onupdate=datetime.now)


class Client(Base):
    __tablename__ = "clients"
    id = Column(Integer, primary_key=True)
    ip_address = Column(String(64), unique=True, nullable=False, index=True)
    mac_address = Column(String(32), default="")
    hostname = Column(String(128), default="")
    description = Column(Text, default="")
    created_at = Column(DateTime, default=datetime.now)
    last_seen = Column(DateTime, default=datetime.now)


class DNSLog(Base):
    __tablename__ = "dns_logs"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=datetime.now, index=True)
    client_id = Column(Integer, nullable=True)
    client_ip = Column(String(64), default="")
    domain = Column(String(253), default="", index=True)
    action = Column(String(8), default="allow")
    matched_domain = Column(String(253), default="")
    rule_id = Column(Integer, nullable=True)
    reason = Column(String(32), default="")
    response = Column(String(32), default="")
    query_type = Column(String(8), default="")
    latency_ms = Column(Float, default=0.0)


class Setting(Base):
    __tablename__ = "settings"
    key = Column(String(64), primary_key=True)
    value = Column(Text, default="")
