# Relate by Neo4j — submission copy

## Project title
BlastRadius

## Tagline
Trace which AI agents can reach a compromised package, and who to page first.

## Description
When a package vulnerability drops, a flat dependency list does not tell an incident team what is actually exposed. BlastRadius models owners, services, AI agents, tools, packages, and vulnerabilities as a connected graph in Relate. For a compromised package it finds every affected agent, service, and tool; shows the shortest exposure path (for example, Refund Agent → ticket-tool → http-client); ranks remediation by criticality, severity, and path length; groups assets by owner; and identifies shared dependency choke points across the system. It also generates a dependency-free HTML graph report from the Relate query results.

## How Relate is used
Relate runs embedded through the Python `relate-db` package with a persistent single-file store at `store/blastradius.rl`. Cypher variable-length traversal and `shortestPath` power incident tracing; aggregation powers choke-point ranking. No server, signup, network call, or paid API is required.

## Built with
Python, Relate (`relate-db`), Cypher, HTML/SVG

## Demo script (1–2 minutes)
1. 0:00–0:20 — Problem: a critical `http-client` vulnerability is announced; which agents are exposed?
2. 0:20–0:55 — Run `python blastradius.py demo`; show Refund Agent → ticket-tool → http-client and the ranked affected assets.
3. 0:55–1:20 — Show choke points: shared packages that expose the most agents/services.
4. 1:20–1:45 — Open `report.html`; show red exposure paths, owners, and remediation order.
5. 1:45–2:00 — Show persistent `store/blastradius.rl`, README setup, and GitHub topics `relate` + `relate-neo4j-hackathon`.

## AI use disclosure
AI coding assistance was used to draft and test the project during the hackathon. Sample data is fictional and vulnerability IDs are demo IDs.

## Remaining submission steps
1. Create public GitHub repo from `repo/`.
2. Add GitHub topics: `relate` (required) and `relate-neo4j-hackathon` (recommended).
3. Record/upload 1–2 minute demo video.
4. Submit on Devpost before 2026-12-11 18:00 PST with repo link, video link, and this copy.
