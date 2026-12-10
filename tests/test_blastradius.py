import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from blastradius import build, choke_points, connect, incident, render_report


def make_db(tmp_path):
    store = tmp_path / "test.rl"
    result = build(store)
    assert result == {"nodes": 27, "relationships": 54}
    assert store.exists() and store.stat().st_size > 0
    return connect(store)


def test_incident_traces_agent_tool_package_path(tmp_path):
    db = make_db(tmp_path)
    result = incident(db, "http-client")
    names = {row["name"] for row in result["affected"]}
    assert {"Refund Agent", "Code Review Agent", "checkout-api"} <= names
    refund = next(r for r in result["affected"] if r["name"] == "Refund Agent")
    assert refund["path"][0] == "Refund Agent"
    assert refund["path"][-1] == "http-client"
    assert len(refund["path"]) == 3
    assert result["vulnerabilities"][0]["severity"] == 9.8
    assert result["affected"][0]["exposure_score"] >= result["affected"][-1]["exposure_score"]


def test_choke_points_rank_shared_package_first(tmp_path):
    db = make_db(tmp_path)
    rows = choke_points(db)
    assert rows[0]["package"] == "http-client"
    assert rows[0]["exposed_assets"] == 7
    assert rows[0]["max_severity"] == 9.8


def test_report_is_generated_from_graph(tmp_path):
    db = make_db(tmp_path)
    out = render_report(db, "http-client", tmp_path / "report.html")
    text = out.read_text()
    assert "Refund Agent" in text
    assert "CVE-DEMO-2026-001" in text
    assert "<svg" in text
