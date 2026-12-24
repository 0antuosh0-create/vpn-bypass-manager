import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from vpn_bypass_manager.adapters.arman_vpn import ArmanVpnAdapter
from vpn_bypass_manager.core.models import DomainRule, VerificationStage


def test_arman_offline_preserves_unrelated_settings(tmp_path):
    ud = tmp_path / "user-data"
    ud.mkdir()
    cfg_path = ud / "config.json"
    cfg_path.write_text(
        json.dumps({
            "version": 2,
            "accounts": {"order": [{"id": "acc1", "enabled": True}]},
            "routing": {
                "enabled": False,
                "region": "ir",
                "direct": ["geosite:ir", "geoip:ir", "geoip:private", "full:custom.local"],
            },
            "system_proxy": {"mode": "tun"},
        }),
        encoding="utf-8",
    )

    adapter = ArmanVpnAdapter(user_data_dir=ud)
    rules = [
        DomainRule(domain="ems.sbu.ac.ir", include_subdomains=True),
        DomainRule(domain="exact.example.org", include_subdomains=False),
    ]
    res = adapter.apply_rules(rules, previously_managed=set())
    assert res.success

    updated = json.loads(cfg_path.read_text(encoding="utf-8"))
    # Unrelated settings preserved
    assert updated["accounts"]["order"][0]["id"] == "acc1"
    # Default IR rules cleared when enabling routing from disabled state
    assert updated["routing"]["region"] == ""
    assert updated["routing"]["enabled"] is True
    assert "geoip:private" in updated["routing"]["direct"]
    assert "full:custom.local" in updated["routing"]["direct"]
    assert "domain:ems.sbu.ac.ir" in updated["routing"]["direct"]
    assert "full:exact.example.org" in updated["routing"]["direct"]

    # Now remove exact.example.org -> custom.local remains preserved
    res2 = adapter.apply_rules([rules[0]], previously_managed={"ems.sbu.ac.ir", "exact.example.org"})
    assert res2.success
    updated2 = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert "full:exact.example.org" not in updated2["routing"]["direct"]
    assert "full:custom.local" in updated2["routing"]["direct"]


def test_arman_live_api_and_verification(tmp_path):
    ud = tmp_path / "user-data"
    ud.mkdir()
    (ud / "local-api.token").write_text("testtoken123", encoding="utf-8")
    state = {
        "config": {
            "version": 2,
            "routing": {"enabled": True, "region": "", "direct": ["geoip:private"]},
            "system_proxy": {"mode": "tun"},
        }
    }
    (ud / "config.json").write_text(json.dumps(state["config"]), encoding="utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.headers.get("X-Local-Token") != "testtoken123":
                self.send_response(401)
                self.end_headers()
                return
            if self.path == "/api/settings":
                body = {"config": state["config"]}
            elif self.path == "/api/routing":
                body = {"enabled": True, "active": True, "updating": False, "direct": state["config"]["routing"]["direct"]}
            elif self.path == "/api/status":
                body = {"state": {"phase": "running"}, "system_proxy": "tun"}
            else:
                body = {}
            raw = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(raw)

        def do_PUT(self):
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            state["config"] = payload["config"]
            (ud / "config.json").write_text(json.dumps(state["config"]), encoding="utf-8")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"saved": True, "proxy_restarted": False}).encode("utf-8"))

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            target = payload.get("target", "")
            directs = state["config"]["routing"]["direct"]
            matched = None
            for d in directs:
                if d.startswith("domain:") and (target == d[7:] or target.endswith("." + d[7:])):
                    matched = d
            body = {"host": target, "route": "direct" if matched else "proxy", "rule": matched or ""}
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps(body).encode("utf-8"))

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        adapter = ArmanVpnAdapter(user_data_dir=ud, api_base=f"http://127.0.0.1:{srv.server_port}")
        rule = DomainRule(domain="ems.sbu.ac.ir", include_subdomains=True)
        res = adapter.apply_rules([rule], previously_managed=set())
        assert res.success
        assert "به‌صورت زنده" in res.message

        ver = adapter.verify_domain(rule, check_live_route=False)
        assert ver.stage == VerificationStage.LOADED_BY_CLIENT
        assert ver.saved_in_config and ver.loaded_by_client
        assert ver.subdomain_matched is True
        assert ver.unrelated_via_vpn is True
    finally:
        srv.shutdown()


def test_arman_v2_tun_programs_uses_object_schema_and_migrates_strings(tmp_path):
    from vpn_bypass_manager.core.models import DownloadAppRule

    ud = tmp_path / "user-data"
    ud.mkdir()
    cfg_path = ud / "config.json"
    cfg_path.write_text(
        json.dumps({
            "version": 2,
            "routing": {"enabled": True, "region": "", "direct": ["geoip:private"]},
            "system_proxy": {"mode": "tun"},
            "tun": {"programs": ["LegacyApp.exe", {"name": "KeepObj.exe", "enabled": False}]},
        }),
        encoding="utf-8",
    )
    adapter = ArmanVpnAdapter(user_data_dir=ud)
    res = adapter.apply_rules(
        enabled_rules=[DomainRule(domain="sbu.ac.ir")],
        previously_managed=set(),
        download_apps=[DownloadAppRule(exe_name="IDMan.exe", enabled=True)],
        previously_managed_apps=set(),
    )
    assert res.success
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert cfg["tun"]["programs"] == [
        {"name": "LegacyApp.exe"},
        {"name": "KeepObj.exe", "enabled": False},
        {"name": "IDMan.exe"},
    ]
    assert adapter.read_bypass_programs() == ["legacyapp.exe", "keepobj.exe", "idman.exe"]


def test_arman_tun_programs_edge_cases_null_tun_dupes_and_empty(tmp_path):
    from vpn_bypass_manager.core.models import DownloadAppRule

    ud = tmp_path / "user-data"
    ud.mkdir()
    cfg_path = ud / "config.json"
    cfg_path.write_text(
        json.dumps({
            "version": 3,
            "routing": None,
            "tun": None,
            "system_proxy": {"mode": "tun"},
        }),
        encoding="utf-8",
    )
    adapter = ArmanVpnAdapter(user_data_dir=ud)
    res = adapter.apply_rules(
        enabled_rules=[DomainRule(domain="digikala.com")],
        previously_managed=set(),
        download_apps=[DownloadAppRule(exe_name="IDMan.exe", enabled=True)],
        previously_managed_apps=set(),
    )
    assert res.success
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert cfg["tun"]["programs"] == [{"name": "IDMan.exe"}]

    # Mix duplicate dict + string + whitespace entry -> deduplicated and cleaned
    cfg["tun"]["programs"] = ["IDMan.exe", {"name": "IDMan.exe"}, "   ", {"name": "fdm.exe"}, "fdm.exe"]
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
    res2 = adapter.apply_rules(
        enabled_rules=[DomainRule(domain="digikala.com")],
        previously_managed={"digikala.com"},
        download_apps=[DownloadAppRule(exe_name="IDMan.exe", enabled=True)],
        previously_managed_apps={"IDMan.exe"},
    )
    assert res2.success
    cfg2 = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert cfg2["tun"]["programs"] == [{"name": "fdm.exe"}, {"name": "IDMan.exe"}]
