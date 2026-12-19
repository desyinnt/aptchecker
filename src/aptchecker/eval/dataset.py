"""The labelled benchmark: one vulnerable contract per entry, with a vulnerability label."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from ..taxonomy import label_categories


@dataclass(frozen=True)
class Sample:
    id: str
    path: Path
    label: str
    description: str
    source: str  # swc | cve | solidifi
    reference: str
    functions: tuple[str, ...]

    @property
    def categories(self) -> frozenset[str]:
        return label_categories(self.label)


def load_dataset(root: str | Path = "data") -> list[Sample]:
    root = Path(root)
    labels = json.loads((root / "labels.json").read_text(encoding="utf-8"))
    samples = []
    for sid, meta in sorted(labels.items()):
        path = root / "contracts" / f"{sid}.sol"
        if not path.exists():
            raise FileNotFoundError(f"{path} is listed in labels.json but missing")
        samples.append(Sample(id=sid, path=path, label=meta["label"], description=meta.get("description", ""),
                              source=meta["source"], reference=meta.get("reference", ""),
                              functions=tuple(meta.get("functions", []))))
    return samples
