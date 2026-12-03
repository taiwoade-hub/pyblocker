from unittest.mock import patch
from typer.testing import CliRunner

from app.network.firewall import Firewall, is_admin
from app.network.dns_config import is_host_protected, current_resolvers
from app.main import app

runner = CliRunner()


def test_is_admin_returns_bool():
    assert isinstance(is_admin(), bool)


def test_doh_block_rules_reference_443():
    fw = Firewall(interface="eth0", dns_port=53)
    rules = fw.doh_block_rules(["1.1.1.1"])
    assert rules
    assert all("443" in r for r in rules)


def test_is_host_protected_logic():
    with patch("app.network.dns_config.current_resolvers", return_value=["10.224.226.226"]):
        assert not is_host_protected("127.0.0.1")

    with patch("app.network.dns_config.current_resolvers", return_value=["127.0.0.1", "10.224.226.226"]):
        assert is_host_protected("127.0.0.1")

    with patch("app.network.dns_config.current_resolvers", return_value=["10.11.13.226"]):
        assert is_host_protected("10.11.13.226")


def test_phone_guide_cli_command():
    result = runner.invoke(app, ["phone-guide"])
    assert result.exit_code == 0
    assert "MOBILE WI-FI FIREWALL SETUP" in result.output
    assert "Android" in result.output
    assert "iPhone" in result.output
    assert "DNS" in result.output


