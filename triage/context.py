"""Loads the fictional operating context: runbooks, prior incidents, health, deploys."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


@dataclass
class OpsContext:
    runbooks: list[dict[str, Any]]
    prior_incidents: list[dict[str, Any]]
    service_health: dict[str, Any]
    deployments: list[dict[str, Any]]

    @classmethod
    def load(cls, data_dir: Path = DATA_DIR) -> "OpsContext":
        def read(name: str) -> Any:
            return json.loads((data_dir / name).read_text())

        return cls(
            runbooks=read("runbooks.json"),
            prior_incidents=read("prior_incidents.json"),
            service_health=read("service_health.json"),
            deployments=read("deployments.json"),
        )
