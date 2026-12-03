"""Category management: import domain lists, toggle whole categories."""
from __future__ import annotations
from pathlib import Path


def import_category_file(engine, name: str, path: str, description: str = "") -> int:
    """Import a hosts/domain list file (one domain per line, '#' comments)."""
    p = Path(path).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"no such file: {p}")
    domains = []
    for line in p.read_text(errors="replace").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        cand = parts[-1] if len(parts) > 1 else parts[0]
        domains.append(cand)
    cat_id = engine.categories_repo.create(name, description)
    added = engine.categories_repo.add_domains(cat_id, domains)
    engine.reload()
    return added


def toggle_category(engine, category_id: int, enabled: bool) -> None:
    engine.categories_repo.set_enabled(category_id, enabled)
    engine.reload()
