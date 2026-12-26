import pytest
from typer.testing import CliRunner

from routerscope.cli.app import app
from routerscope.core import settings
from routerscope.intelligence import vulnerabilities as v
from routerscope.router import probe


def test_vulnerability_match(monkeypatch, tmp_path):
    cve = {"id": "CVE-0000-0001", "descriptions": [{"lang": "en", "value": "fictional"}],
           "metrics": {"cvssMetricV31": [{"cvssData": {"baseSeverity": "HIGH"}}]},
           "configurations": [{"nodes": [{"cpeMatch": [{
               "vulnerable": True, "criteria": "cpe:2.3:o:demo:router_firmware:1.0:*"}]}]}]}
    monkeypatch.setattr(v, "_get", lambda url: {"vulnerabilities": [{"cveID": cve["id"]}]}
                        if url == v.KEV else {"totalResults": 1, "vulnerabilities": [{"cve": cve}]})
    cpe, cache = "cpe:2.3:o:demo:router_firmware:1.0", tmp_path / "c.json"
    assert v.update(cpe, cache) == 1
    found, _ = v.match(cpe, cache)
    assert found[0].severity == "HIGH" and "KEV" in found[0].title
    assert v.match("", cache)[0] == []
    with pytest.raises(ValueError):
        v.update("cpe:2.3:o:demo:router:*", cache)


def test_settings_and_states(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "PATH", tmp_path / "s.json")
    settings.save("weak_dbm", "-65")
    assert settings.load()["weak_dbm"] == "-65"
    with pytest.raises(ValueError):
        settings.save("tls_ports", "0")
    assert probe.port_state("127.0.0.1", 1) == "closed"


def test_menu_opens_settings_and_exits(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "PATH", tmp_path / "s.json")
    result = CliRunner().invoke(app, input="12\n\n0\n")
    assert result.exit_code == 0 and "router_cpe" in result.output
