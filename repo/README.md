# BlastRadius

**When a package is compromised, which AI agents can reach it — and who do you page first?**

BlastRadius imports a software supply-chain graph into Relate and answers incident-triage questions with connected paths instead of flat dependency lists. It traces `Agent → Tool → Package`, `Service → Tool → Package`, and transitive package dependencies, then ranks affected assets and groups them by owner.

## Use case

A critical vulnerability is announced in `http-client`. A package list only says the package exists. BlastRadius shows the operational blast radius:

- Which agents and services can reach the package?
- What is the shortest exposure path for each one?
- Which owner is responsible for each affected asset?
- Which shared packages are choke points across the whole system?
- What order should remediation follow?

The bundled data is a deterministic fictional sample with 4 owners, 4 services, 4 AI agents, 5 tools, 7 packages, and 3 demo vulnerabilities.

## How it uses Relate

- **Mode:** single file — `store/blastradius.rl`
- **Why this mode:** judges can inspect one persistent artifact; the app runs embedded in Python with no server, signup, network call, or paid API. The store can be copied with the repo and rebuilt deterministically from `data/sample_graph.json`.
- **What the graph models:**
  - Nodes: `Owner`, `Service`, `Agent`, `Tool`, `Package`, `Vulnerability`
  - Relationships: `OWNED_BY`, `USES`, `DEPENDS_ON`, `AFFECTED_BY`
- **Relate capabilities used:** embedded Python library (`relate-db`), Cypher variable-length traversal, `shortestPath`, aggregation for choke-point ranking, and a persistent single-file store.

Example Cypher from the incident query:

```cypher
MATCH (asset)-[:OWNED_BY]->(owner:Owner),
      path = shortestPath(
        (asset)-[:USES|DEPENDS_ON*1..6]->(p:Package {name: $package}))
WHERE asset:Agent OR asset:Service OR asset:Tool
RETURN asset.name, owner.name,
       [n IN nodes(path) | n.name] AS path, length(path) AS hops
```

## Setup and run

Prerequisite: Python 3.10+.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python blastradius.py demo
```

That rebuilds the store, traces `http-client`, ranks choke points, and writes `report.html`. Open `report.html` in a browser to see the graph and remediation order.

Individual commands:

```bash
.venv/bin/python blastradius.py build
.venv/bin/python blastradius.py incident http-client
.venv/bin/python blastradius.py incident auth-lib
.venv/bin/python blastradius.py choke-points
.venv/bin/python blastradius.py report http-client --out report.html
```

Run tests:

```bash
.venv/bin/pip install pytest
.venv/bin/python -m pytest -q
```

## Where the data lives

- Persistent Relate store: `store/blastradius.rl`
- Rebuild source: `data/sample_graph.json`
- Generated visual report: `report.html`

## AI use disclosure

AI coding assistance was used to draft and test this project during the hackathon. The sample data is fictional; vulnerability IDs are demo IDs, not real CVEs.

## License

MIT
