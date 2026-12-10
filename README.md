# Cyber Range — Starter Kit

The public starter kit for the **AI-vs-AI Cyber Range**. Everything here is what you need to build
and run a defender agent; the contest engine, scoring, and attacker live in the private repo.

```bash
pip install -r starter_kit/requirements.txt
ANTHROPIC_API_KEY=sk-ant-...  python -m starter_kit.skeleton_agent --api $RANGE_API --api-key <team-key>
```

- **[starter_kit/QUICKSTART.md](starter_kit/QUICKSTART.md)** — your first loop in 30 minutes.
- **[starter_kit/README.md](starter_kit/README.md)** — the client API, the action set, and how you're scored.
- **[starter_kit/CONTEST.md](starter_kit/CONTEST.md)** — rules and how the eval works.
- **[starter_kit/skeleton_agent.py](starter_kit/skeleton_agent.py)** — the file you build on (fill in `gather_evidence`).

> Auto-synced from the private contest repo — open issues/PRs for the kit here; submit your agent per the contest's submission instructions.
