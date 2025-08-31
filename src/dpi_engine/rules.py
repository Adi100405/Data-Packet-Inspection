"""Traffic filtering rules for IPv4/CIDR, application types, and domain patterns."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path

from dpi_engine.models import AppType


class RuleError(ValueError):
    """Raised when a blocking rule is invalid or a rules file cannot be loaded."""

    def __init__(self, message: str, *, rule: str | None = None) -> None:
        super().__init__(message)
        self.rule = rule


@dataclass(frozen=True, slots=True)
class _IPRule:
    network: ipaddress.IPv4Network
    net_int: int
    mask_int: int


class RuleManager:
    """Evaluates packet/flow attributes against IP, App, and domain blocklists."""

    def __init__(self) -> None:
        self._ip_rules: list[_IPRule] = []
        self.blocked_apps: set[AppType] = set()
        self.blocked_domains: list[str] = []

    def add_ip(self, value: str) -> None:
        """Add an IPv4 address or CIDR block (e.g., '192.168.1.50' or '10.0.0.0/8')."""
        cleaned = value.strip()
        if not cleaned:
            raise RuleError("IP rule cannot be empty", rule=value)
        try:
            net = ipaddress.IPv4Network(cleaned, strict=False)
        except ValueError as exc:
            raise RuleError(
                f"Invalid IPv4 address or CIDR: {value!r}",
                rule=value,
            ) from exc
        if any(rule.network == net for rule in self._ip_rules):
            return
        self._ip_rules.append(
            _IPRule(
                network=net,
                net_int=int(net.network_address),
                mask_int=int(net.netmask),
            )
        )

    def add_app(self, name: str) -> None:
        """Add an AppType block rule by enum name or display value."""
        try:
            app = AppType.from_name(name)
        except ValueError as exc:
            raise RuleError(str(exc), rule=name) from exc
        self.blocked_apps.add(app)

    def add_domain(self, pattern: str) -> None:
        """Add a case-insensitive domain substring pattern."""
        cleaned = pattern.strip().lower()
        if not cleaned:
            raise RuleError("Domain pattern cannot be empty", rule=pattern)
        if cleaned not in self.blocked_domains:
            self.blocked_domains.append(cleaned)

    @classmethod
    def from_json(cls, path: str | Path) -> "RuleManager":
        """Load blocking rules from a JSON config file."""
        cfg_path = Path(path)
        try:
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise RuleError(f"Unable to read rules file {cfg_path}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise RuleError(f"Invalid JSON in rules file {cfg_path}: {exc}") from exc

        if not isinstance(raw, dict):
            raise RuleError(f"Rules file {cfg_path} must contain a JSON object")

        manager = cls()
        for key, adder in (
            ("blocked_ips", manager.add_ip),
            ("blocked_apps", manager.add_app),
            ("blocked_domains", manager.add_domain),
        ):
            entries = raw.get(key, [])
            if not isinstance(entries, list) or not all(isinstance(x, str) for x in entries):
                raise RuleError(f"Rule key {key!r} in {cfg_path} must be a list of strings")
            for entry in entries:
                adder(entry)
        return manager

    def match(
        self,
        src_ip: int,
        dst_ip: int,
        app_type: AppType,
        domain: str | None,
    ) -> str | None:
        """Return a block reason string if any rule matches, else None."""
        for rule in self._ip_rules:
            if (src_ip & rule.mask_int) == rule.net_int or (
                dst_ip & rule.mask_int
            ) == rule.net_int:
                return f"ip:{rule.network}"

        if app_type in self.blocked_apps:
            return f"app:{app_type.value}"

        if domain:
            lowered = domain.lower()
            for pattern in self.blocked_domains:
                if pattern in lowered:
                    return f"domain:{pattern}"

        return None

    def describe(self) -> list[str]:
        """Return human-readable descriptions of all active rules."""
        lines = [f"Blocked IP: {rule.network}" for rule in self._ip_rules]
        lines.extend(
            f"Blocked App: {app.value}"
            for app in sorted(self.blocked_apps, key=lambda a: a.value)
        )
        lines.extend(f"Blocked Domain: {dom}" for dom in self.blocked_domains)
        return lines
