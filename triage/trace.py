from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

TRACE_DIR = Path(__file__).resolve().parent.parent / "traces"


class Tracer:
    """Append-only JSONL trace per run: every step, input summary and output."""

    def __init__(self, run_id: str, enabled: bool = True):
        self.run_id = run_id
        self.enabled = enabled
        self.events: list[dict[str, Any]] = []
        self.path = TRACE_DIR / f"{run_id}.jsonl"

    def log(self, step: str, **data: Any) -> None:
        ev = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "run_id": self.run_id, "step": step, **data}
        self.events.append(ev)
        if self.enabled:
            TRACE_DIR.mkdir(exist_ok=True)
            with self.path.open("a") as f:
                f.write(json.dumps(ev, default=str) + "\n")
