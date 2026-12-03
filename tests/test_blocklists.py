import time
from unittest.mock import patch

import app.blocker.engine as engine_mod
from app.blocker.blocklists import BUILTIN_ADULT_AD_NETWORKS, parse_list, update_lists
from app.blocker.engine import PyBlockerEngine
from app.core.types import Action


def _isolated_engine(tmp_path, monkeypatch):
    monkeypatch.setenv("PYBLOCKER_DATA", str(tmp_path))
    monkeypatch.setattr(engine_mod, "DATA_DIR", tmp_path)
    monkeypatch.setattr(engine_mod, "DB_PATH", tmp_path / "blocklist.db")
    return PyBlockerEngine()


def test_parse_list_formats():
    sample = """
    # Full line comment
    127.0.0.1 localhost
    0.0.0.0 broadcasthost
    0.0.0.0 bad-porn.example   # trailing comment
    127.0.0.1 ads.adult-net.org
    *.wildcard-adult.com
    ||adblock-adult.net^
    plain-adult.org
    invalidnoDot
    """
    parsed = parse_list(sample)
    assert "bad-porn.example" in parsed
    assert "ads.adult-net.org" in parsed
    assert "wildcard-adult.com" in parsed
    assert "adblock-adult.net" in parsed
    assert "plain-adult.org" in parsed
    assert "localhost" not in parsed
    assert "broadcasthost" not in parsed
    assert "invalidnoDot" not in parsed


def test_bulk_add_domains_performance_and_idempotency(tmp_path, monkeypatch):
    eng = _isolated_engine(tmp_path, monkeypatch)
    try:
        domains = [f"site-{i}.adult-test.example" for i in range(20_000)]
        cid = eng.categories_repo.create("adult-perf", "perf test")
        t0 = time.perf_counter()
        added1 = eng.categories_repo.add_domains(cid, domains)
        elapsed = time.perf_counter() - t0
        assert added1 == 20_000
        assert elapsed < 10.0

        # Re-importing the exact same domains must be idempotent
        added2 = eng.categories_repo.add_domains(cid, domains)
        assert added2 == 0
    finally:
        eng.shutdown()


def test_update_lists_mocked_download(tmp_path, monkeypatch):
    eng = _isolated_engine(tmp_path, monkeypatch)
    try:
        fake_hosts = "0.0.0.0 pornhub.com\n0.0.0.0 xvideos.com\n"
        with patch("app.blocker.blocklists.download", return_value=fake_hosts):
            res = update_lists(eng, names=["adult-stevenblack", "adult-ads"])
        assert res["adult-ads"] == len(BUILTIN_ADULT_AD_NETWORKS)
        assert res["adult-stevenblack"] == 2
        assert eng.decide("pornhub.com").action is Action.BLOCK
        assert eng.decide("cdn.xvideos.com").action is Action.BLOCK
        assert eng.decide("exoclick.com").action is Action.BLOCK
        assert eng.decide("google.com").action is Action.ALLOW

        # Cached file exists and re-run is idempotent
        assert (tmp_path / "lists" / "adult-stevenblack.txt").is_file()
        with patch("app.blocker.blocklists.download", side_effect=RuntimeError("offline")):
            res2 = update_lists(eng, names=["adult-stevenblack"])
        assert res2["adult-stevenblack"] == 0
    finally:
        eng.shutdown()
