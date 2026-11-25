"""Loader for the pinned CWE catalog (config/cwe-catalog.json)."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parents[1] / "config" / "cwe-catalog.json"


class Catalog:
    def __init__(self, data: dict):
        self.data = data
        self.version: str = data["version"]
        self._entries: dict = data["entries"]

    def get(self, cwe_id: int) -> dict | None:
        return self._entries.get(str(cwe_id))

    def is_view_1003_or_descendant(self, cwe_id: int) -> bool:
        seen: set[int] = set()
        stack = [cwe_id]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            e = self.get(cur)
            if not e:
                continue
            if e.get("in_view_1003"):
                return True
            stack.extend(e.get("parents", []))
        return False


@lru_cache(maxsize=None)
def _load(path: Path) -> Catalog:
    return Catalog(json.loads(path.read_text(encoding="utf-8")))


def load_catalog(path: Path | None = None) -> Catalog:
    return _load(Path(path) if path else DEFAULT_PATH)
