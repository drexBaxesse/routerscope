"""2.1.1: nested NVD logic, local patches, TLS binding, MAC matching."""
import json
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from routerscope.discovery import infrastructure
from routerscope.devices import scan
from routerscope.intelligence import vulnerabilities as v
from routerscope.security import tls
from routerscope.utils.mac import relation
from routerscope.wifi import scan as wireless

SSH = "cpe:2.3:a:openbsd:openssh:9.6:p1"
APP = {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*",
       "versionEndExcluding": "9.8"}


def req(product, part="o", version="-"):
    return {"vulnerable": False, "criteria": f"cpe:2.3:{part}:v:{product}:{version}"}


def node(*matches, operator="OR", negate=False, nodes=()):
    return {"operator": operator, "negate": negate, "cpeMatch": list(matches),
            "nodes": list(nodes)}


def result(*configs, os_name=""):
    return v.applicability({"configurations": list(configs)}, SSH, os_name)


def test_and_is_not_satisfied_by_one_match():
    config = node(operator="AND", nodes=[node(APP), node(req("special_appliance", "h"))])
    assert result(config) == "conditional"
    assert result(node(operator="AND", nodes=[node(APP), node(req("freebsd"))]),
                  os_name="Ubuntu") == "excluded"
    assert result(node(operator="AND", nodes=[node(APP), node(req("linux_kernel"))]),
                  os_name="Ubuntu") == "affected"


def test_nested_or_and_alternatives():
    either = node(operator="OR", nodes=[node(req("freebsd")), node(req("linux_kernel"))])
    tree = node(operator="AND", nodes=[node(APP), either])
    assert result(tree, os_name="Debian") == "affected"
    assert result(tree) == "conditional"
    deep = node(operator="AND", nodes=[node(APP), node(operator="AND", nodes=[
        node(req("linux_kernel")), node(req("addon", "a"))])])
    assert result(deep, os_name="Debian") == "conditional"
    assert result(deep, os_name="FreeBSD") == "excluded"
    assert result(deep, node(APP), os_name="FreeBSD") == "affected"  # another configuration


def test_negation():
    not_linux = node(req("linux_kernel"), negate=True)
    tree = node(operator="AND", nodes=[node(APP), not_linux])
    assert result(tree, os_name="Ubuntu") == "excluded"
    assert result(tree, os_name="FreeBSD") == "affected"
    assert result(tree) == "conditional"
    assert result(node(APP, negate=True)) == ""  # only listed under a negation


def test_patches_only_for_matching_local_package(monkeypatch):
    def fake(args, timeout=10):
        return "9.6p1" if "--qf" in args else "- fix CVE-2000-0001\n"

    monkeypatch.setattr(v, "run", fake)
    assert v.installed_fixes("openssh", "9.6p1") == {"CVE-2000-0001"}
    assert v.installed_fixes("openssh", "8.0p1") == frozenset()  # not the installed build


def test_remote_device_never_marked_patched(tmp_path):
    cache = tmp_path / "c.json"
    cache.write_text(json.dumps({"products": {"cpe:2.3:a:openbsd:openssh": {
        "total": 1, "updated": "x", "items": [{
            "id": "CVE-2000-0001", "severity": "HIGH", "exploited": False,
            "text": "sshd flaw", "configurations": [node(APP)]}]}}}))
    local = v.match(SSH, cache, "local:22", "banner", fixed=frozenset({"CVE-2000-0001"}))[0]
    remote = v.match(SSH, cache, "remote:22", "banner")[0]
    assert local[0].category == "Patched locally"
    assert remote[0].category == "Potentially applicable"


def certificate(name):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(1).not_valid_before(now)
            .not_valid_after(now + timedelta(days=1)).sign(key, hashes.SHA256())
            .public_bytes(serialization.Encoding.DER))


def run_tls(monkeypatch, answers):
    calls = []

    def fake(host, port, timeout, context):
        calls.append(context.verify_mode)
        answer = answers[len(calls) - 1]
        if isinstance(answer, Exception):
            raise answer
        return [answer], "TLSv1.3"

    monkeypatch.setattr(tls, "_handshake", fake)
    return tls.inspect("192.168.1.1", 443), calls


def test_tls_verdict_and_certificate_stay_together(monkeypatch):
    import ssl
    one, two = certificate("one"), certificate("two")
    good, calls = run_tls(monkeypatch, [one])
    assert good["Verification"] == "trusted" and calls == [ssl.CERT_REQUIRED]
    bad = ssl.SSLCertVerificationError("self-signed")
    bad.verify_message = "self-signed certificate"
    same, _ = run_tls(monkeypatch, [bad, one, bad, one])
    assert same["Verification"].startswith("FAILED")
    assert "not the same connection" in same["Certificate binding"]
    changed, _ = run_tls(monkeypatch, [bad, one, bad, two])
    assert changed["Verification"].startswith("INCONSISTENT")
    assert "fingerprints seen" in changed["Collection notes"]
    flipped, _ = run_tls(monkeypatch, [bad, one, two, one])
    assert flipped["Subject"] == "CN=two" and "INCONSISTENT" in flipped["Verification"]
    assert any("changes between" in f.title for f in tls.findings([], [changed]))


def test_mac_relationships():
    assert relation("aa:11:22:33:44:50", "aa:11:22:33:44:51") == "adjacent"
    assert relation("a8:11:22:33:44:50", "aa:11:22:33:44:50") == "adjacent"
    # the old slice matched these: same middle octets, different maker
    assert relation("00:11:22:33:44:50", "f4:11:22:33:44:99") == ""
    assert relation("00:11:22:33:44:50", "00:11:22:99:99:99") == "same vendor prefix"
    assert relation("", "00:11:22:33:44:50") == ""


def ap(bssid, ssid="net"):
    return wireless.AccessPoint(False, bssid, ssid, 1, 2412, 50, "WPA2")


def test_multiple_access_points():
    devices = [scan.Device("10.0.0.2", "00:11:22:33:44:50"),
               scan.Device("10.0.0.3", "00:11:22:77:00:01", "TP-Link"),
               scan.Device("10.0.0.4", "00:aa:bb:cc:dd:10")]
    points = [ap("00:11:22:33:44:51"), ap("00:aa:bb:cc:dd:10"), ap("f4:11:22:33:44:99")]
    found = {a["ip"]: a for a in infrastructure.identify(devices, {}, {}, points, None, set())}
    assert found["10.0.0.2"]["level"] == "Possible" and "not proof" in found["10.0.0.2"]["evidence"]
    assert "wireless observation" in found["10.0.0.4"]["evidence"]
    assert "10.0.0.3" not in found  # a vendor match alone says nothing
    assert wireless.groups([ap("00:11:22:33:44:50"), ap("00:11:22:33:44:51")])[1][3] == "SUSPECTED"
    assert wireless.groups([ap("00:11:22:33:44:50"), ap("f4:11:22:33:44:50")])[1][3] == "UNKNOWN"
