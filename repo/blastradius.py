#!/usr/bin/env python3
"""BlastRadius: trace AI-agent supply-chain exposure with Relate.

The graph lives in a persistent single-file Relate store. Every answer below
comes from Cypher executed in-process by relate-db; there is no server and no
paid API.
"""
from __future__ import annotations

import argparse
import html
import json
from collections import defaultdict
from pathlib import Path

import relate

ROOT = Path(__file__).resolve().parent
DEFAULT_STORE = ROOT / "store" / "blastradius.rl"
DEFAULT_DATA = ROOT / "data" / "sample_graph.json"


def connect(store: Path):
    store.parent.mkdir(parents=True, exist_ok=True)
    return relate.connect(str(store))


def build(store: Path = DEFAULT_STORE, data_path: Path = DEFAULT_DATA) -> dict:
    """Rebuild the persistent store from the bundled sample graph."""
    if store.exists():
        store.unlink()
    data = json.loads(data_path.read_text())
    db = connect(store)

    def create(label: str, props: dict) -> None:
        assignments = ", ".join(f"{k}: ${k}" for k in props)
        db.execute(f"CREATE (n:{label} {{{assignments}}})", props)

    for owner in data["owners"]:
        create("Owner", owner)
    for label, key in [("Service", "services"), ("Agent", "agents"),
                       ("Tool", "tools"), ("Package", "packages")]:
        for item in data[key]:
            item = dict(item)
            owner = item.pop("owner")
            create(label, item)
            db.execute(
                f"MATCH (n:{label} {{name: $name}}), (o:Owner {{name: $owner}}) "
                "CREATE (n)-[:OWNED_BY]->(o)",
                {"name": item["name"], "owner": owner},
            )
    for vuln in data["vulnerabilities"]:
        vuln = dict(vuln)
        package = vuln.pop("package")
        create("Vulnerability", vuln)
        db.execute(
            "MATCH (p:Package {name: $package}), "
            "(v:Vulnerability {name: $name}) CREATE (p)-[:AFFECTED_BY]->(v)",
            {"package": package, "name": vuln["name"]},
        )
    for src, dst in data["uses"]:
        db.execute(
            "MATCH (a {name: $src}), (b {name: $dst}) CREATE (a)-[:USES]->(b)",
            {"src": src, "dst": dst},
        )
    for src, dst in data["depends_on"]:
        db.execute(
            "MATCH (a {name: $src}), (b:Package {name: $dst}) "
            "CREATE (a)-[:DEPENDS_ON]->(b)",
            {"src": src, "dst": dst},
        )
    return stats(db)


def stats(db) -> dict:
    nodes = list(db.execute("MATCH (n) RETURN count(n) AS c"))[0]["c"]
    edges = list(db.execute("MATCH ()-[r]->() RETURN count(r) AS c"))[0]["c"]
    return {"nodes": nodes, "relationships": edges}


def incident(db, package: str) -> dict:
    """Who can reach a compromised package, by shortest connected path?"""
    vulns = list(db.execute(
        "MATCH (p:Package {name: $package})-[:AFFECTED_BY]->(v:Vulnerability) "
        "RETURN v.name AS id, v.severity AS severity, v.title AS title "
        "ORDER BY severity DESC", {"package": package}))
    severity = vulns[0]["severity"] if vulns else 5.0
    rows = list(db.execute(
        """
        MATCH (asset)-[:OWNED_BY]->(owner:Owner),
              path = shortestPath((asset)-[:USES|DEPENDS_ON*1..6]->(p:Package {name: $package}))
        WHERE asset:Agent OR asset:Service OR asset:Tool
        RETURN labels(asset)[0] AS kind, asset.name AS name,
               asset.criticality AS criticality, owner.name AS owner,
               owner.contact AS contact,
               [n IN nodes(path) | n.name] AS path, length(path) AS hops
        """, {"package": package}))
    for row in rows:
        # Transparent triage score: criticality and severity matter most;
        # fewer hops means more direct exposure.
        row["exposure_score"] = round(
            row["criticality"] * severity / row["hops"], 1)
    rows.sort(key=lambda r: (-r["exposure_score"], r["hops"], r["name"]))

    owners: dict[str, dict] = {}
    for row in rows:
        entry = owners.setdefault(row["owner"], {
            "owner": row["owner"], "contact": row["contact"], "assets": []})
        entry["assets"].append(row["name"])
    return {
        "package": package,
        "vulnerabilities": vulns,
        "affected": rows,
        "remediation_owners": sorted(owners.values(), key=lambda x: x["owner"]),
    }


def choke_points(db, limit: int = 10) -> list[dict]:
    """Packages whose failure reaches the most agents and services."""
    return list(db.execute(
        """
        MATCH (asset)-[:USES|DEPENDS_ON*1..6]->(p:Package)
        WHERE asset:Agent OR asset:Service
        OPTIONAL MATCH (p)-[:AFFECTED_BY]->(v:Vulnerability)
        RETURN p.name AS package, p.version AS version,
               count(DISTINCT asset) AS exposed_assets,
               collect(DISTINCT asset.name) AS assets,
               coalesce(max(v.severity), 0.0) AS max_severity
        ORDER BY exposed_assets DESC, max_severity DESC, package ASC
        LIMIT $limit
        """, {"limit": limit}))


def graph(db) -> dict:
    nodes = list(db.execute(
        "MATCH (n) RETURN labels(n)[0] AS kind, properties(n) AS props "
        "ORDER BY kind, props.name"))
    edges = list(db.execute(
        "MATCH (a)-[r]->(b) RETURN a.name AS src, type(r) AS rel, "
        "b.name AS dst ORDER BY src, rel, dst"))
    return {"nodes": nodes, "edges": edges}


def render_report(db, package: str, out: Path) -> Path:
    result = incident(db, package)
    g = graph(db)
    columns = ["Agent", "Service", "Tool", "Package", "Vulnerability", "Owner"]
    by_kind: dict[str, list[str]] = defaultdict(list)
    for node in g["nodes"]:
        by_kind[node["kind"]].append(node["props"]["name"])
    pos: dict[str, tuple[int, int]] = {}
    for col, kind in enumerate(columns):
        names = sorted(by_kind.get(kind, []))
        for row, name in enumerate(names):
            pos[name] = (90 + col * 190, 70 + row * 72)
    height = max(560, 110 + max(len(v) for v in by_kind.values()) * 72)
    affected = {r["name"] for r in result["affected"]} | {package}
    lines, circles = [], []
    for e in g["edges"]:
        if e["src"] in pos and e["dst"] in pos:
            x1, y1 = pos[e["src"]]
            x2, y2 = pos[e["dst"]]
            hot = e["src"] in affected and e["dst"] in affected
            lines.append(
                f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" '
                f'stroke="{"#dc2626" if hot else "#cbd5e1"}" '
                f'stroke-width="{"2.5" if hot else "1"}"/>')
    colors = {"Agent": "#7c3aed", "Service": "#2563eb", "Tool": "#0891b2",
              "Package": "#d97706", "Vulnerability": "#dc2626", "Owner": "#475569"}
    kind_of = {n["props"]["name"]: n["kind"] for n in g["nodes"]}
    for name, (x, y) in pos.items():
        circles.append(
            f'<circle cx="{x}" cy="{y}" r="17" fill="{colors[kind_of[name]]}"/>'
            f'<text x="{x}" y="{y + 34}" text-anchor="middle" font-size="11">'
            f'{html.escape(name)}</text>')
    rows = "".join(
        f"<tr><td>{r['exposure_score']}</td><td>{html.escape(r['kind'])}</td>"
        f"<td>{html.escape(r['name'])}</td><td>{html.escape(r['owner'])}</td>"
        f"<td>{html.escape(' → '.join(r['path']))}</td></tr>"
        for r in result["affected"])
    vuln_text = "; ".join(
        f"{v['id']} ({v['severity']}): {v['title']}"
        for v in result["vulnerabilities"]) or "No known vulnerability in sample data"
    out.write_text(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>BlastRadius — {html.escape(package)}</title>
<style>body{{font-family:system-ui,sans-serif;margin:32px;color:#0f172a}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #e2e8f0;padding:8px;text-align:left}}
.badge{{background:#fee2e2;padding:4px 8px;border-radius:999px}}</style></head>
<body><h1>BlastRadius: {html.escape(package)}</h1>
<p><span class="badge">{html.escape(vuln_text)}</span></p>
<p>Red paths are connected exposure found by Cypher in the persistent Relate store.</p>
<svg width="1120" height="{height}" viewBox="0 0 1120 {height}">
{''.join(lines)}{''.join(circles)}</svg>
<h2>Remediation order</h2>
<table><tr><th>Score</th><th>Kind</th><th>Asset</th><th>Owner</th><th>Shortest exposure path</th></tr>
{rows}</table>
<p>Generated by BlastRadius using Relate (embedded graph database, single-file store).</p>
</body></html>""")
    return out


def print_incident(result: dict) -> None:
    print(f"Incident package: {result['package']}")
    for v in result["vulnerabilities"]:
        print(f"  {v['id']} severity {v['severity']}: {v['title']}")
    print(f"Affected assets: {len(result['affected'])}")
    for r in result["affected"]:
        print(f"  [{r['exposure_score']:>5}] {r['kind']:<7} {r['name']} "
              f"(owner: {r['owner']}) via {' -> '.join(r['path'])}")
    print("Owners to page:")
    for o in result["remediation_owners"]:
        print(f"  {o['owner']} <{o['contact']}>: {', '.join(o['assets'])}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path, default=DEFAULT_STORE)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("build", help="rebuild the persistent Relate store")
    p_incident = sub.add_parser("incident", help="trace a compromised package")
    p_incident.add_argument("package", nargs="?", default="http-client")
    sub.add_parser("choke-points", help="rank shared dependency choke points")
    p_report = sub.add_parser("report", help="write an HTML report")
    p_report.add_argument("package", nargs="?", default="http-client")
    p_report.add_argument("--out", type=Path, default=ROOT / "report.html")
    sub.add_parser("demo", help="build, trace http-client, rank choke points, write report")
    args = parser.parse_args()

    if args.command == "build":
        print(json.dumps(build(args.store), indent=2))
        print(f"Persistent Relate store: {args.store}")
        return
    if args.command == "demo":
        print("Build:", build(args.store))
        db = connect(args.store)
        print_incident(incident(db, "http-client"))
        print("\nChoke points:")
        for row in choke_points(db):
            print(f"  {row['package']} {row['version']}: "
                  f"{row['exposed_assets']} agents/services exposed")
        print(f"\nReport: {render_report(db, 'http-client', ROOT / 'report.html')}")
        return

    if not args.store.exists():
        build(args.store)
    db = connect(args.store)
    if args.command == "incident":
        print_incident(incident(db, args.package))
    elif args.command == "choke-points":
        for row in choke_points(db):
            print(f"{row['package']} {row['version']}: "
                  f"{row['exposed_assets']} exposed — {', '.join(sorted(row['assets']))}")
    elif args.command == "report":
        print(render_report(db, args.package, args.out))


if __name__ == "__main__":
    main()
