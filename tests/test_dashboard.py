import json
import threading
import urllib.error
import urllib.request

import pytest

from mcp_firewall import webapp
from mcp_firewall.dashboard import APP, actions


@pytest.fixture
def web(tmp_path):
    s = webapp.build(APP, actions(tmp_path))
    threading.Thread(target=s.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{s.server_port}"
    page = urllib.request.urlopen(url).read().decode()
    token = page.split('"token": "')[1].split('"')[0]

    def post(action, body, token=token, **headers):
        r = urllib.request.Request(f"{url}/api/{action}", json.dumps(body).encode(), {"X-Token": token, **headers})
        return json.load(urllib.request.urlopen(r))
    yield post
    s.shutdown()
    s.server_close()


def test_only_the_own_page_gets_an_answer(web):
    tab = APP["tabs"][0]["id"]
    for kw in ({"token": "wrong"}, {"Host": "evil.example"}):
        with pytest.raises(urllib.error.HTTPError) as e:
            web(tab, {}, **kw)
        assert e.value.code == 403
    with pytest.raises(urllib.error.HTTPError):
        web("nothing", {})


def test_empty_forms_say_what_is_missing(web):
    for tab in APP["tabs"]:
        r = web(tab["id"], {})
        assert r.get("error") or r["verdict"]
        assert "Traceback" not in json.dumps(r) and "Error:" not in r.get("error", "")


def test_uploads_stay_in_their_folder():
    with webapp.uploads([{"name": "../../a/b.txt", "data": "aGk="}, {"name": "b.txt", "data": ""}]) as f:
        assert [p.name for p in f] == ["b.txt", "b.txt"] and f[0].read_text() == "hi" and f[0] != f[1]
        where = f[0]
    assert not where.exists()


def test_simulation(web):
    r = web("simulate", {"example": True})
    assert [i["word"] for i in r["groups"][0]["items"]] == ["Allowed", "Allowed", "Blocked", "Allowed", "Blocked", "Blocked"]
    assert "policy" in web("simulate", {"policy": '{"tolls": {}}', "calls": "a"})["error"]


def test_poisoned_tools(web):
    assert web("tools", {"example": True})["verdict"]["title"] == "1 of 2 tools look poisoned"


def test_activity(web, tmp_path):
    from mcp_firewall.audit import Audit
    assert web("activity", {})["verdict"]["title"] == "No calls yet"
    log = Audit(tmp_path / "audit.jsonl", "demo")
    log({"event": "call", "tool": "a", "allowed": True, "arguments": {"x": 1}})
    log({"event": "call", "tool": "b", "allowed": False, "reason": "no", "owasp": "ASI02", "arguments": {}})
    r = web("activity", {})
    assert r["verdict"]["title"] == "1 of 2 calls blocked" and r["groups"][0]["items"][0]["title"] == "b"
    assert len(web("activity", {"show": "blocked"})["groups"][0]["items"]) == 1
    f = tmp_path / "audit.jsonl"
    f.write_text(f.read_text().replace('"x": 1', '"x": 2'))
    assert web("activity", {})["verdict"]["title"] == "The log was changed"
