"""Ordered parts of this module. Edit the part files, not this loader."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_PARTS = Path(__file__).resolve().parent / "guard_parts"


def _load_parts() -> None:
    helper = Path(__file__).resolve().with_name("_part_loader.py").resolve()
    module = sys.modules.get("_ce_part_loader")
    if module is None or getattr(module, "__file__", None) != str(helper):
        spec = importlib.util.spec_from_file_location("_ce_part_loader", helper)
        if spec is None or spec.loader is None:
            raise ImportError(helper)
        module = importlib.util.module_from_spec(spec)
        _had = spec.name in sys.modules
        _prev = sys.modules.get(spec.name)
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            if _had:
                sys.modules[spec.name] = _prev
            else:
                sys.modules.pop(spec.name, None)
            raise
    globals()["_ce_load_module"] = module.load_module
    globals()["_ce_load_optional"] = module.load_optional
    globals()["_ce_load_cached"] = module.load_cached
    globals()["_ce_safe_home"] = module.safe_home
    module.load_parts(globals(), _PARTS, __name__)


_load_parts()
