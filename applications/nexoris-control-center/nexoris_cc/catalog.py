"""Tool catalog: loading, validation and querying.

The catalog is the single source of truth for which tools NEXORIS knows about,
how each one is installed, and which Debian packages the privileged helper may
install. It is shared by the Control Center, the helper, the ISO build and the
documentation generator.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml
from jsonschema import Draft202012Validator

from nexoris_cc import paths

TIERS = ("core", "optional", "advanced", "container", "service", "hardware")
RISKS = ("passive", "active", "intrusive", "exploit")
METHODS = ("apt", "pipx", "go", "cargo", "git", "container", "release", "vendor")

# Debian policy: package names are lowercase alphanumerics plus + - . , at least 2 chars.
DEBIAN_PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9+.\-]+$")
TOOL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9\-]*$")

_install_schema = {
    "type": "object",
    "required": ["method"],
    "properties": {
        "method": {"enum": list(METHODS)},
        "package": {"type": "string", "pattern": DEBIAN_PACKAGE_RE.pattern},
        "spec": {"type": "string", "minLength": 1},
        "module": {"type": "string", "pattern": r"^[A-Za-z0-9._~/\-]+(/\.\.\.)?@[A-Za-z0-9._\-]+$"},
        "crate": {"type": "string", "pattern": r"^[A-Za-z0-9_\-]+$"},
        # Exact version pin (cargo), when the latest release does not build on Debian 13.
        "version": {"type": "string", "pattern": r"^[0-9]+\.[0-9]+\.[0-9]+$"},
        "repo": {"type": "string", "pattern": r"^https://[^\s]+\.git$"},
        "entry": {"type": "string"},
        "depth": {"type": "integer", "minimum": 1},
        "image": {"type": "string", "pattern": r"^[a-z0-9.\-]+(:[0-9]+)?/[a-z0-9._/\-]+(:[A-Za-z0-9._\-]+|@sha256:[0-9a-f]{64})$"},
        "compose": {"type": "string", "pattern": r"^https://"},
        "build": {"type": "string", "pattern": r"^https://"},
        "port": {"type": "integer", "minimum": 1, "maximum": 65535},
        "url": {"type": "string", "pattern": r"^https://"},
        "verify": {"type": "string"},
        # Automated release recipe (method release): see nexoris_cc.release.
        "github": {"type": "string", "pattern": r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$"},
        "assets": {
            "type": "array", "minItems": 1,
            "items": {
                "type": "object", "required": ["name", "binaries"], "additionalProperties": False,
                "properties": {
                    "name": {"type": "string", "pattern": r"^[A-Za-z0-9_.{}\-]+$"},
                    "binaries": {"type": "array", "minItems": 1,
                                 "items": {"type": "string", "pattern": r"^[A-Za-z0-9._\-]+$"}},
                },
            },
        },
        "checksums": {"type": "string", "pattern": r"^[A-Za-z0-9_.{}\-]+$"},
        "minisign": {"type": "string", "pattern": r"^RW[A-Za-z0-9+/]{54}$"},
    },
    "additionalProperties": False,
    "allOf": [
        {"if": {"properties": {"method": {"const": "apt"}}}, "then": {"required": ["package"]}},
        {"if": {"properties": {"method": {"const": "pipx"}}}, "then": {"required": ["spec"]}},
        {"if": {"properties": {"method": {"const": "go"}}}, "then": {"required": ["module"]}},
        {"if": {"properties": {"method": {"const": "cargo"}}}, "then": {"required": ["crate"]}},
        {"if": {"properties": {"method": {"const": "git"}}}, "then": {"required": ["repo"]}},
        {"if": {"properties": {"method": {"const": "release"}}}, "then": {"required": ["url", "verify"]}},
        # A release recipe needs assets and at least one verification.
        {"if": {"required": ["github"]}, "then": {
            "required": ["assets"], "anyOf": [{"required": ["checksums"]}, {"required": ["minisign"]}]}},
        {"if": {"properties": {"method": {"const": "vendor"}}}, "then": {"required": ["url"]}},
        {
            "if": {"properties": {"method": {"const": "container"}}},
            "then": {"oneOf": [{"required": ["image"]}, {"required": ["compose"]}, {"required": ["build"]}]},
        },
    ],
}

TOOL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": [
        "id", "name", "description", "homepage", "source", "license", "tier",
        "maintenance", "risk", "launcher", "binaries", "install", "docs",
    ],
    "properties": {
        "id": {"type": "string", "pattern": TOOL_ID_RE.pattern},
        "name": {"type": "string", "minLength": 1},
        "description": {"type": "string", "minLength": 10},
        "homepage": {"type": "string", "pattern": r"^https?://"},
        "source": {"type": "string", "pattern": r"^https?://"},
        "license": {"type": "string", "minLength": 2},
        "tier": {"enum": list(TIERS)},
        "maintenance": {"enum": ["active", "slow", "stale"]},
        "risk": {"enum": list(RISKS)},
        "launcher": {"enum": ["cli", "gui", "web"]},
        "also_in": {"type": "array", "items": {"type": "string"}},
        "binaries": {"type": "array", "items": {"type": "string", "pattern": r"^[A-Za-z0-9._\-]+$"}},
        "python_modules": {"type": "array", "items": {"type": "string"}},
        "dependencies": {"type": "array", "items": {"type": "string", "pattern": DEBIAN_PACKAGE_RE.pattern}},
        "install": _install_schema,
        "notes": {"type": "string"},
        "requires_hardware": {"type": "string"},
        "docs": {"type": "string", "pattern": r"^https?://"},
    },
    "additionalProperties": False,
}

FILE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["category", "tools"],
    "properties": {
        "category": {
            "type": "object",
            "required": ["id", "name", "description"],
            "properties": {
                "id": {"type": "string", "pattern": TOOL_ID_RE.pattern},
                "name": {"type": "string"},
                "description": {"type": "string"},
            },
            "additionalProperties": False,
        },
        "tools": {"type": "array", "minItems": 1, "items": TOOL_SCHEMA},
    },
    "additionalProperties": False,
}


class CatalogError(ValueError):
    """Raised when a catalog file is malformed or inconsistent."""


@dataclass(frozen=True)
class Category:
    id: str
    name: str
    description: str


@dataclass(frozen=True)
class Tool:
    id: str
    name: str
    category: str
    description: str
    homepage: str
    source: str
    license: str
    tier: str
    maintenance: str
    risk: str
    launcher: str
    binaries: tuple[str, ...]
    install: dict[str, Any]
    docs: str
    also_in: tuple[str, ...] = ()
    dependencies: tuple[str, ...] = ()
    python_modules: tuple[str, ...] = ()
    notes: str = ""
    requires_hardware: str = ""

    @property
    def method(self) -> str:
        return self.install["method"]

    @property
    def apt_packages(self) -> tuple[str, ...]:
        """Debian packages this tool installs, primary first."""
        if self.method != "apt":
            return ()
        return (self.install["package"], *self.dependencies)

    @property
    def needs_authorization_warning(self) -> bool:
        return self.risk in ("intrusive", "exploit")

    def in_category(self, category_id: str) -> bool:
        return self.category == category_id or category_id in self.also_in

    def matches(self, text: str) -> bool:
        text = text.strip().lower()
        if not text:
            return True
        haystack = " ".join((self.id, self.name, self.description, self.category, *self.also_in)).lower()
        return all(word in haystack for word in text.split())


@dataclass
class Catalog:
    categories: dict[str, Category] = field(default_factory=dict)
    tools: dict[str, Tool] = field(default_factory=dict)

    def __iter__(self):
        return iter(self.tools.values())

    def __len__(self) -> int:
        return len(self.tools)

    def get(self, tool_id: str) -> Tool | None:
        return self.tools.get(tool_id)

    def by_category(self, category_id: str) -> list[Tool]:
        return sorted((t for t in self if t.in_category(category_id)), key=lambda t: t.name.lower())

    def search(self, text: str = "", category: str | None = None, tiers: Iterable[str] | None = None) -> list[Tool]:
        tiers = set(tiers) if tiers else None
        result = [
            t for t in self
            if t.matches(text)
            and (category is None or t.in_category(category))
            and (tiers is None or t.tier in tiers)
        ]
        return sorted(result, key=lambda t: t.name.lower())

    def allowed_apt_packages(self) -> frozenset[str]:
        """Every Debian package the privileged helper is allowed to install or remove."""
        return frozenset(p for t in self for p in t.apt_packages)


def _validate_file(data: Any, source: Path) -> None:
    validator = Draft202012Validator(FILE_SCHEMA)
    errors = sorted(validator.iter_errors(data), key=lambda e: list(e.absolute_path))
    if errors:
        details = "; ".join(f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}" for e in errors[:5])
        raise CatalogError(f"{source.name}: {details}")


def load_catalog(directory: Path | None = None) -> Catalog:
    directory = directory or paths.catalog_dir()
    files = sorted(Path(directory).glob("*.yaml"))
    if not files:
        raise CatalogError(f"no catalog files in {directory}")
    catalog = Catalog()
    for path in files:
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
        _validate_file(data, path)
        cat = Category(**data["category"])
        if cat.id in catalog.categories:
            raise CatalogError(f"{path.name}: duplicate category id {cat.id!r}")
        catalog.categories[cat.id] = cat
        for raw in data["tools"]:
            if raw["id"] in catalog.tools:
                raise CatalogError(f"{path.name}: duplicate tool id {raw['id']!r}")
            tool = Tool(
                category=cat.id,
                binaries=tuple(raw.pop("binaries")),
                also_in=tuple(raw.pop("also_in", ())),
                dependencies=tuple(raw.pop("dependencies", ())),
                python_modules=tuple(raw.pop("python_modules", ())),
                **raw,
            )
            catalog.tools[tool.id] = tool
    unknown = {c for t in catalog for c in t.also_in if c not in catalog.categories}
    if unknown:
        raise CatalogError(f"also_in references unknown categories: {sorted(unknown)}")
    return catalog
