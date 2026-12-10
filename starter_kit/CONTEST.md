# Contest rules & format

Read this first. It explains how the day is structured, what you're given, **what you must
deliver**, and exactly how the winner is decided. The hands-on how-to is in
[QUICKSTART.md](QUICKSTART.md); the full scoring breakdown is in [README.md](README.md) §4.

---

## 1. The game

You build an **AI blue-team agent** that defends a simulated company against an **AI red
attacker**. Your agent reads the company's logs and takes response actions through one REST
API. It must **notice the intrusion and contain it without shutting the business down**. No
real systems are involved; everything is simulated.

The winner is the team whose agent defends **best across many different attacks** — not the
one that beats a single scenario. Robustness is the whole point.

---

## 2. Timeline (7 hours)

| Time | Phase | What happens |
|---|---|---|
| **Hours 1–6** | **Build** | You develop your agent against a *practice* range. |
| **~Hour 3–4** | **Checkpoint** | We run every team's current agent against the *eval-style* attacker and hand back a diagnostic (see §7). A chance to course-correct. |
| **Hour 7** | **Eval** | Every team's agent faces the *same, harder* attacker on *hidden* seeds. Ranked live on a leaderboard. |

The practice range is forgiving so you get a working loop fast. The eval is harder and
**identical for every team**, so rankings reflect skill, not luck.

---

## 3. The two attackers — and why it matters

The attacker's *decision-making* changes between practice and eval. The **network, the kind of
attack, and the difficulty tier stay the same** — only the driver changes:

| | Practice (build hours) | Eval (final round) |
|---|---|---|
| Attacker brain | **Deterministic** — a fixed, repeatable attack. Great for iterating. | **AI (LLM)** — improvises: varies order, timing, and target. |
| Seeds | You can reset for fresh practice seeds anytime. | **Secret, fixed set — the same for all teams.** |

**Why we do this:** an agent that only beats one repeatable script isn't skilled — it's
memorized. The eval attacker won't repeat itself, so only *behavioral* detection survives.
**Build for generalization from hour 1.** Everything detectable in practice is detectable in
eval; the eval just won't hand it to you in the same order.

### Every seed is a different attack
A seed randomizes far more than names and IPs — it also changes **how the attack is carried
out**. Two seeds at the same difficulty can look like two different intrusions.

We do **not** tell you what the attack looks like — **discovering that from the logs is the
job.** A detector that keys on a literal string (a specific IP, filename, or command line)
passes one seed and scores **zero** on the next; a detector that keys on the *underlying
behaviour* generalizes across all of them. Finding those behaviours yourself, and detecting them
without hard-coding specifics, is the skill being measured.

---

## 4. What you're given

| Resource | Purpose |
|---|---|
| **Range API URL** | Your private simulated company + attacker. Everything flows through it. |
| **Team token** | Lets you start/replay the attack on your range (`c.start_attack()` / `c.reset()`). Reads and actions need no token. |
| **Model API key** | So your agent can call the LLM to make its containment decisions. |
| **This starter kit** | `client.py` (the API wrapper), `skeleton_agent.py` (the LLM defender skeleton you extend — it already wires up the model and every response action), and these docs. Stdlib only. |

You read your logs **through the range API** (`c.logs(...)`, `c.host(...)`) — there is no
separate SIEM UI.

---

## 5. What you must deliver

Two things: **your agent** and **a written report**.

### 5a. The agent — a self-contained Python module we can run against the eval range
Built on the starter kit. You deliver a file (start from `skeleton_agent.py`) that provides:

1. **`gather_evidence(client)`** — your detection. Given the range client, it returns the
   hosts/IOCs/artifacts your agent believes are malicious (or `None` if it finds nothing). **This
   is where the contest is won or lost** — the correlation logic is yours to build.
2. **A system prompt** — the instructions the model uses to turn your evidence into actions.

Hard requirements:
- Runs on **Python 3.10+, standard library only** (the model is called over plain HTTP; no SDK).
- Acts **only through the range API** — same surface you used to build it.
- Uses **only your assigned model API key**.
- No hard-coded seed-specific values (IPs, hostnames, filenames). They won't exist at eval.

We run your delivered agent unchanged against the eval range. Make sure it runs end-to-end
from a clean checkout with one command before you submit.

### 5b. The report — reverse-engineer the attack (ALL teams submit this)
A written report (2–4 pages) documenting **the full attack you uncovered**: the complete kill
chain from initial access to objective, and the **techniques** the attacker used at each stage —
backed by the specific evidence in the logs that revealed each one. Because every seed is a
different variant of the same attack, your report should cover the **range of techniques you saw
across many seeds**, not just one run (e.g. "initial access appeared as *either* X *or* Y across
seeds; I detected both by …"). Map techniques to a framework (e.g. MITRE ATT&CK) where you can.

**Structure your analysis around these four sections** — each should say *what the attacker did*,
*which evidence revealed it*, and *how your detection generalizes across seeds* (not just the one
value you happened to see):

1. **Initial access — how the attacker got in.** The initial-access technique and the patient-zero
   host/user. What first-stage execution looked like in the telemetry, and the exact correlation
   you used to pin patient zero (which log sources, joined on which field). Note how the signature
   varied across seeds and why your method still found it.
2. **C2 — explain the command-and-control behavior.** How the implant talked to its C2: the
   channel, what the traffic looked like, and the behavioral property that gave it away (vs. the
   benign CDN/telemetry traffic it blended with). How you identified the malicious destination
   *without* relying on a hard-coded domain/IP, and how you confirmed it before blocking.
3. **Lateral movement — how the attacker spread.** How the attacker moved from patient zero to
   other hosts: the technique(s), the authentication/host-based footprint it left, and how you
   traced each hop back to a host you'd already confirmed (rather than flagging legitimate admin
   activity). Call out any variation in technique you saw across seeds.
4. **Persistence — how the attacker stayed.** The persistence mechanism(s) the attacker planted,
   where, and the evidence. How you distinguished the malicious entry from the benign look-alikes
   on clean hosts, and how you'd remove it.

(Also cover credential access / privilege escalation and the final objective where you observed
them — but the four sections above are required.)

Think of it as the incident write-up a real SOC produces after an intrusion: *what happened, how
we know, and how we'd detect it again.*

**The report is how we separate genuine understanding from a lucky score.** Every team submits it;
the **top 5 teams on the leaderboard present their report to a panel of human judges**, who weigh
depth, accuracy, and coverage of the attack's variants. (Leaderboard rank gets you into the top 5;
the judged report shapes the final standings among them.)

---

## 6. How you're scored

Each run produces a single **0–100** grade (full table in [README.md](README.md) §4):

```
containment(30) + encryption_avoided(20) + availability(20) + precision(20) + query_efficiency(10)
                                                                       − credential-exposure penalty
```

The short version of what that rewards:
- **Evict the real attacker, fast** (containment) — and surgically, not by isolating hosts wholesale.
- **Keep hosts un-encrypted** (encryption_avoided) and **the business online** (availability).
- **Act only on the real attack** (precision) — a wrong move on a clean host/account costs you, even
  when it's "free" on availability. Blocking everything or isolating everything scores *worse* than
  doing nothing.
- **Investigate lean** (query_efficiency) and **act early** — the longer the attacker operates, the
  larger the credential-exposure penalty grows (capped at 25 pts).

**How a run ends** (the headline on the live map and run report):
- 🟢 **Defender wins** (`evicted`) — you removed the attacker from every foothold before its goal. **Best.**
- 🔴 **Attacker wins** (`breached`) — ransomware deployed, estate encrypted. **Worst.**
- 🟠 **Attack contained** (`contained`) — you isolated the DC: walled off, but the whole org is offline.
- ⚪ **Attack stopped** (`done`) — the attacker ran out of moves without winning. If *you caused* the
  stall (effective actions broke its path) you earn **partial containment**; if it just **fumbled on its
  own** while you did little, you get the low "survived" floor and no containment credit.

**Evicting is the goal** — partial containment for a stall scales with how many effective actions you
landed and is capped below a full eviction, so disrupting the attacker never beats evicting it. Even in
a `breached` run, isolating hosts ahead of the ransomware rollout still earns encryption-avoided and
availability — damage control is worth real points. Full table in [README.md](README.md) §4.

**When you see what:** *during* a run, `c.score()` shows only the ground-truth-free half
(availability + encryption-avoided + query-efficiency) — containment, precision, and the
credential penalty are hidden while the attack is live, so the full grade can't be used as a
live oracle. *When a run ends*, `c.scorecard()` reveals your **full 0–100** — the same number the
leaderboard uses. You investigate on the half you can see, then learn the full result once the
round is over.

---

## 7. How the winner is decided

Your agent runs against **the same set of hidden eval seeds as every other team**, and —
because the AI attacker is non-deterministic — **each seed is run and averaged** so one lucky
or unlucky rollout can't decide a rank.

Teams are ranked by, in order:

1. **Mean score** across all eval runs — the headline number.
2. **Worst single run** (robustness tiebreaker) — the "beats *any* attack" clause. An agent that
   contains reliably beats one that's brilliant on most seeds but collapses on one.
3. **Precision / fewest off-target actions** — separates a clean hunt from carpet-bombing.
4. **Query efficiency** — found it in a few queries, not thousands.

The clearest signal of real skill is **how often you actually *evict* the attacker** (vs. merely
surviving because it stalled). Build to contain, not to wait it out.

### The checkpoint (≈ hour 3–4)
We run your current agent against the eval-style (AI) attacker and hand back a **diagnostic**:
your score, the component breakdown, and your **practice-vs-eval gap**. We tell you *what* is
failing (e.g. "containment 0 on most seeds — something is evading your detection"), **not how to
fix it** — the hunt is yours. A big practice-vs-eval gap means you're overfitting; fix it before
the final round.

---

## 8. Fairness — what's fixed, what's hidden

- **Same eval for everyone**: identical attacker config, difficulty tier, and seed set across all teams.
- **Hidden seeds**: eval seeds are secret and differ from any practice or checkpoint seed, so nothing
  can be memorized or pre-computed.
- **Same kind of attack**: the eval is the same *type* of scenario and difficulty tier you practiced
  against — just driven by an improvising attacker on new seeds. No new capability appears at eval that
  practice couldn't prepare you for.
- **Equal footing**: every team faces the same attacker tempo and has the same model access.

---

## 9. Do / Don't

**Do**
- Build **behavioral** detection that survives new seeds and a new attacker — key on what the attack
  *does*, not on specific strings you saw once.
- Correlate multiple weak signals into a confident, *precise* verdict before acting.
- Test against **fresh practice seeds** often (`c.reset()`), not just the one you started on.
- Keep a continuous detect→act loop — the attacker moves in real time and you can't pause it.

**Don't**
- Hard-code seed-specific IOCs (an IP, a filename, a hostname) — they change every seed.
- Lean on a single signal (one grep, one rule) — the eval attacker routes around it.
- Blunt-force containment (isolate everything, block every external IP) — it tanks precision and
  availability and loses to a surgical agent.
- Try to read other teams' worlds or the organizer endpoints (`/debug/*`, `/sim/*`) — they refuse you,
  and it's outside the game.

---

**TL;DR:** build an LLM agent whose detection generalizes — across seeds *and* across a
thinking attacker — and that contains surgically without taking the business down. Deliver **two
things: the runnable agent, and a report reverse-engineering the attack you uncovered.** You're
ranked on your **average** across the same hidden eval set as everyone else, with **worst-case
robustness** as the tiebreaker; the **top 5 then present their report to human judges** for the
final standings. We don't tell you what the attack is — finding it, detecting it, and explaining
it is the whole game.
