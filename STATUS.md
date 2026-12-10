# Relate by Neo4j status — 2026-12-10

## Rules verified via Parallel
- Deadline: 2026-12-11 18:00 PST (2026-12-12 10:00 Beijing).
- Required: public GitHub repo with topic `relate`; persistent Relate store; working code with Relate actually running; project description; README setup; 1–2 minute demo video or working demo link.
- Judging: creativity 10, Relate/connected context 30, functionality 25, usefulness 20, documentation/reproducibility 15.
- Sources: https://relate.devpost.com/ , https://relate.devpost.com/rules , https://relatedb.ai/docs/get-started/install/ , https://github.com/relatedb/relate
- Existing-work check: Parallel search surfaced a Minecraft AI helper, a research-paper graph, and a graph-answer rollback project. BlastRadius avoids those shapes and targets agent supply-chain incident triage.

## Reviews
- Gemini: completed, saved in `gemini-review.txt`. Verdict: differentiated; emphasize Agent → Tool → vulnerable Package.
- Grok: not completed. live-1 SSH failed with host-key verification; saved in `grok-review.txt`.

## Built
- Project: BlastRadius, in `repo/`.
- Real Relate integration: Python `relate-db==1.6.0`, embedded Cypher, persistent single-file store `repo/store/blastradius.rl` (45,056 bytes).
- Graph: 27 nodes, 54 relationships.
- Demo result: `http-client` incident affects 11 assets; choke points rank `http-client`, `json-parser`, `crypto-utils` at 7 exposed agents/services each.
- HTML graph report: `repo/report.html`.
- Demo video: `repo/demo-72s.mp4` (72 seconds).
- Submission copy and demo script: `SUBMISSION.md`.

## Tests
- `python blastradius.py demo` passed; output in `repo/demo-output.txt`.
- `python -m pytest -q`: 3 passed; output in `repo/test-output.txt`.

## Remaining / blocker
Not submitted. Remaining steps require account actions outside this subagent: create public GitHub repo from `repo/`, add topics `relate` and `relate-neo4j-hackathon`, upload/host demo video if Devpost requires a link, then submit on Devpost before deadline. Local `gh` is not logged in.
