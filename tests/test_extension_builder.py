import json

from app.extension.builder import MAX_REQUEST_DOMAINS, build_extension, reduce_suffixes


def test_reduce_suffixes():
    reduced = reduce_suffixes([
        "www.example.com",
        "api.v2.example.com",
        "example.com",
        "other.org",
        "invalid_domain!.com",
    ])
    assert reduced == ["example.com", "other.org"]


def test_extension_build_structure(tmp_path):
    domains = [f"adult-{i}.example" for i in range(6500)] + ["sub.adult-0.example"]
    res = build_extension(out_dir=tmp_path, domains_override=domains)
    assert res["domains"] == 6500

    manifest_path = tmp_path / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3

    resources = manifest["declarative_net_request"]["rule_resources"]
    assert len(resources) >= 3

    for rr in resources:
        rfile = tmp_path / rr["path"]
        assert rfile.is_file()
        rules = json.loads(rfile.read_text(encoding="utf-8"))
        ids = [r["id"] for r in rules]
        assert len(ids) == len(set(ids))
        for r in rules:
            req_doms = r.get("condition", {}).get("requestDomains", [])
            assert len(req_doms) <= MAX_REQUEST_DOMAINS

    kw_rules = json.loads((tmp_path / "rules" / "keywords.json").read_text(encoding="utf-8"))
    assert len(kw_rules) == 2
    assert kw_rules[0]["condition"]["regexFilter"].startswith("^https?://[^/]*(")

    ss_rules = json.loads((tmp_path / "rules" / "safesearch.json").read_text(encoding="utf-8"))
    assert len(ss_rules) >= 12
    assert any(r["action"].get("type") == "modifyHeaders" and r["action"]["requestHeaders"][0]["header"] == "Prefer" for r in ss_rules)
    assert any("brave" in r["condition"].get("regexFilter", "") for r in ss_rules)

    assert (tmp_path / "rules" / "meta.json").is_file()
    assert (tmp_path / "blocked.html").is_file()
    assert (tmp_path / "icons" / "icon128.png").is_file()
