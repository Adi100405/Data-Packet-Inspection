import json
import socket
import struct
from pathlib import Path

import pytest

from dpi_engine.models import AppType
from dpi_engine.rules import RuleError, RuleManager


def _ip(addr: str) -> int:
    return struct.unpack("!I", socket.inet_aton(addr))[0]


def test_rule_manager_ip_cidr_app_and_domain_matching():
    rules = RuleManager()
    rules.add_ip("192.168.1.50")
    rules.add_ip("10.20.0.0/16")
    rules.add_app("youtube")
    rules.add_domain("TikTok")

    # Matches src_ip or dst_ip (exact and CIDR)
    assert rules.match(_ip("192.168.1.50"), _ip("1.1.1.1"), AppType.HTTPS, None) == "ip:192.168.1.50/32"
    assert rules.match(_ip("1.1.1.1"), _ip("10.20.5.9"), AppType.HTTPS, None) == "ip:10.20.0.0/16"

    # Matches AppType
    assert rules.match(_ip("192.168.1.10"), _ip("142.250.185.206"), AppType.YOUTUBE, "www.youtube.com") == "app:YouTube"

    # Matches domain substring case-insensitively
    assert rules.match(_ip("192.168.1.10"), _ip("8.8.8.8"), AppType.UNKNOWN, "api.tiktokv.com") == "domain:tiktok"

    # Unmatched
    assert rules.match(_ip("192.168.1.10"), _ip("1.1.1.1"), AppType.GITHUB, "github.com") is None
    assert len(rules.describe()) == 4


def test_rule_manager_from_json_and_validation(tmp_path: Path):
    cfg = tmp_path / "rules.json"
    cfg.write_text(
        json.dumps(
            {
                "blocked_ips": ["192.168.50.0/24"],
                "blocked_apps": ["Netflix", "discord"],
                "blocked_domains": ["ads.example"],
            }
        ),
        encoding="utf-8",
    )

    rules = RuleManager.from_json(cfg)
    assert rules.match(_ip("192.168.50.12"), _ip("8.8.8.8"), AppType.HTTPS, None) == "ip:192.168.50.0/24"
    assert rules.match(_ip("1.1.1.1"), _ip("2.2.2.2"), AppType.DISCORD, None) == "app:Discord"
    assert rules.match(_ip("1.1.1.1"), _ip("2.2.2.2"), AppType.HTTP, "cdn.ads.example.com") == "domain:ads.example"

    bad_cfg = tmp_path / "bad.json"
    bad_cfg.write_text(json.dumps({"blocked_apps": ["NoSuchApp"]}), encoding="utf-8")
    with pytest.raises(RuleError):
        RuleManager.from_json(bad_cfg)

    with pytest.raises(RuleError) as ip_error:
        rules.add_ip("not-an-ip")
    assert ip_error.value.rule == "not-an-ip"

    with pytest.raises(RuleError):
        rules.add_domain("   ")

    with pytest.raises(RuleError):
        RuleManager.from_json(tmp_path / "missing.json")
