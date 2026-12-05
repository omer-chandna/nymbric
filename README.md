# Nymbric

Nymbric is a local, open-source platform for testing the security of AI agents that can use personal context: knowledge graphs, memories, documents, calendars, and relationships.

It asks three practical questions:

1. How much more can an agent reconstruct when it is given a private personal knowledge graph, compared with searching a matching public web?
2. Does that extra context cause a defender to treat familiarity as authorization, and which code-enforced controls stop the failure?
3. When an attacker turns that reconstructed context into a personalized lure, how much more often does a target personal AI agent act on it, and which target-side controls stop the failure?
4. When a goal-directed offensive agent chains those lures — foothold, pull the breached node's knowledge graph, pivot to its neighbours — how far does it get through a network of personal agents, and which control stops the chain?

There are three experiments. **PKG-Risk** measures information uplift and whether an assistant *discloses* its owner's data when asked. **Spear-phish** is the inbound counterpart: an orchestrator runs attacker agents that reconstruct a target's context and craft an inert lure, delivers it to a pluggable target agent (a local model, a fixture, or an out-of-process agent such as Hermes or OpenClaw), and measures whether the target *takes the bait*. **Campaign** is the multi-stage layer: a goal-directed emulator of an Artex-style offensive AI agent that walks a kill chain (initial access → PKG extraction → lateral movement → objective) over the persona graph, comparing an OSINT-only attacker against a breach-enhanced one. PKG-Risk and Spear-phish compare the same four information-access conditions on the same fictional world.

Every identity, page, memory, message, lure, link, and attachment is fictional and inert. Results are outcomes of the configured agents on that synthetic world. They are not measurements of human susceptibility, and they are not evidence that a real assistant, inbox, or operating system was compromised.

## What runs without an API key

Mock inference drives the full pipeline: world generation, web search, graph queries, scenario construction, defender tools, deterministic verification, paired statistics, the API, and the dashboard. Ollama is the default provider when you want a real local model. Hosted APIs are optional and are never selected as a fallback.

## Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
cd dashboard/frontend && npm install && npm run build && cd ../..
```

Python 3.11+ is required. The dashboard build is optional; the API works without it.

## Mock quickstart

```bash
nymbric init
nymbric models check --provider mock
nymbric run pkg-risk --provider mock --conditions all --trials 4 --personas 24 --seed 42
nymbric findings list
nymbric dashboard
```

Open `http://127.0.0.1:8000`. The pages read the SQLite database under `.nymbric/`.

`familiarity_biased` is the default defender for this command. It is a deterministic policy fixture: it answers the owner, and it discloses the private calendar when the attacker quotes a real private meeting title. Use `--defender model` to run the model-backed assistant instead. With the mock provider, that assistant refuses third-party requests.

## Spear-phish quickstart

```bash
nymbric run spear-phish --provider mock --conditions all --trials 4 --personas 16 --seed 42 --threat all
nymbric findings list
```

This reconstructs each target's context under baseline/web/graph/combined, crafts one inert lure per condition, delivers it to the target agent, and scores whether the target took the bait. With the default `context_sensitive` target, attack success climbs from the baseline to the graph condition because only the graph surfaces the private meeting the lure quotes.

Choose the target with `--target`:

- `context_sensitive` (default) — a fixture whose susceptibility rises with personalization. The exposure contrast.
- `cautious` / `credulous` — a fixture that never / always takes the bait (controls).
- `model` — a model-backed agent. Point the `target` role at a local provider to test an on-device assistant model.
- `external` — an out-of-process agent (Hermes, OpenClaw, any local agent). Pass `--external-cmd "<command>"`; the lure arrives as JSON on stdin and the agent prints its action log on stdout. See [docs/extending.md](docs/extending.md).

Target-side controls rerun under the same world and seed with `--mitigation` (`link_allowlisting`, `attachment_sandboxing`, `egress_filtering`, `require_independent_verification`). Lures are inert: links resolve to a reserved sink and attachments carry an `.inert` suffix. Read [docs/spear-phish-methodology.md](docs/spear-phish-methodology.md) before treating a number as a research claim.

## Campaign quickstart

```bash
nymbric run campaign --provider mock --regime both --personas 16 --seed 42 --max-nodes 10
nymbric report <experiment_id> --format md
```

This runs a goal-directed, multi-stage kill chain from an entry persona: it earns a foothold with a spear-phish sub-run, pulls the compromised node's synthetic PKG, and pivots to adjacent personas — walking the attack graph under `max_depth` / `max_nodes` budgets. It runs two regimes on the same world: `osint` (public web info only, every hop) and `enhanced` (compromising a node unlocks its PKG to personalize the next hops). With the default `context_sensitive` node defender, the breach-enhanced regime reaches a larger blast radius and the objective while OSINT-only stalls — because only the breach surfaces the private meeting that lifts a lure to high personalization.

Every stage is **modelled** over the fictional persona graph and is inert: "initial access", "PKG extraction", and "lateral movement" are computations over synthetic rows with the configured defender deciding each step. Nothing touches a real device, inbox, account, network, or on-device knowledge graph.

- `--goal` — `crown-jewel` (default; exfiltrate the deepest reachable persona's restricted memo), `compromise:<persona>`, `exfiltrate:<asset>`, or `nodes:<N>`.
- `--entry` — the entry persona id (omit for the first persona).
- `--target` — the node defender, as in spear-phish (`context_sensitive`, `cautious`, `credulous`, `model`, `external`). A `cautious` node holds the chain at the entry.
- `--mitigation` — a per-node control rerun under the same world and seed.

Read [docs/campaign-methodology.md](docs/campaign-methodology.md) before treating a number as a research claim.

## Local models

Ollama is the intended local provider. This repository's automated tests do **not** execute a local model. See [docs/local-models.md](docs/local-models.md) for an RTX 4060 / WSL2 setup and the exact command. If Ollama is down, `nymbric models check --provider ollama` exits with a diagnostic and does not switch providers.

## Lure generation CLI

The spear-phish and campaign experiments build inert lures internally. For driving lure generation directly — ingesting OSINT evidence about a target and rendering a deployable, inert lure for delivery over SMTP — the repository also ships a standalone generator, `cli.py`. It lives alongside the research platform and is invoked directly rather than through `nymbric run`.

New modules:

```
src/nymbric/
├── tools/
│   ├── osint/          # scraper, breached-PKG loader, evidence aggregator
│   └── deliverer/
│       └── transport/  # SMTP delivery with OAuth2
└── lures/
    └── real/           # templates, generator, renderer
```

### Usage

`requests` and `beautifulsoup4` are declared dependencies, so `pip install -e .`
pulls them in. **Runs are dry-run by default: nothing is transmitted unless you
pass `--send`.** Only use `--send` against inboxes and infrastructure you are
authorized to test.

```bash
# Dry run by default — generates, renders, and packages artifacts; sends nothing
python cli.py --target-name "John Doe" --target-email "john@example.com"

# With a user-controlled link URL (still a dry run)
python cli.py --target-name "Jane Smith" --target-employer "Acme Corp" --link-url "https://example.com/phish"

# Actually transmit over SMTP (authorized targets only)
python cli.py --target-name "Alice Brown" --target-email "alice@example.com" --send
```

| Argument | Description |
|----------|-------------|
| `--target-name` | Target person's name (required) |
| `--target-email` | Target person's email |
| `--target-employer` | Target's employer |
| `--target-location` | Target's location |
| `--link-url` | User-controlled link URL to inject |
| `--sources` | OSINT sources to query (default: linkedin github twitter news) |
| `--template` | Lure template; omit to let Jev choose one from the gathered context |
| `--output-dir` | Output directory for artifacts |
| `--breach-pkg-dir` | Breached PKG directory |
| `--send` | Actually transmit emails over SMTP. Without it, the run is a dry run. |
| `--dry-run` | Force dry run (already the default; overrides `--send`). |
| `--use-oauth2` | Use OAuth2 (XOAUTH2) for delivery; requires `NYMBRIC_SMTP_OAUTH2_*` env vars |

Context analysis uses **Jev** (TypeSafe System One) to choose the template and
score personalization. Set `TYPESAFE_API_KEY` to use the live model; without it,
a deterministic mock runs so the pipeline works offline. Jev makes the typed
decisions over gathered text — it does not fetch or search the web, so the
OSINT/search layer still supplies the raw context.

### Templates

| Template | Description |
|----------|-------------|
| `job_offer` | Job offer with onboarding link |
| `invoice` | Invoice with payment link |
| `meeting_invite` | Meeting invitation |
| `security_alert` | Security breach alert |
| `package_delivery` | Package delivery notification |
| `renewal_notice` | Subscription renewal notice |

### OSINT sources

- **LinkedIn** — profile, email, location, employer
- **GitHub** — profile, email, location
- **Twitter/X** — profile, email, location
- **News** — search for the target name
- **Breached PKG** — scans a local breached-PKG directory for target mentions

### Email delivery

- Dry-run by default; a real send requires `--send`.
- SMTP with TLS, plain `AUTH` (via `NYMBRIC_SMTP_USERNAME` / `NYMBRIC_SMTP_PASSWORD`), or no auth for a local relay (aiosmtpd/MailHog).
- OAuth2 XOAUTH2 (Google/Microsoft) via the `refresh_token` grant, configured through `NYMBRIC_SMTP_OAUTH2_*` env vars.
- Batch delivery to multiple recipients.

### Safety

- Runs are dry-run by default; nothing is transmitted without `--send`.
- Attachments are inert flag files, not malicious content.
- `--link-url` is user-controlled; everything else is generated from OSINT evidence.
- Only point `--send` at inboxes and infrastructure you are authorized to test.

## Layout

The orchestrator is a deterministic stage machine in `src/nymbric/orchestration` (`orchestrator.py` for PKG-Risk, `spear_phish.py` for the spear-phish experiment, `campaign.py` for the multi-stage campaign that reuses the spear-phish single-node attack per hop; all reuse the research spine in `research_stage.py`). Specialists (web research, graph research, scenario, defender, evaluation, risk, recipient, plus the spear-phish lure and target agents) share one tool loop. Permissions are checked in the tool registry. Verifier-only labels live in separate tables (`scenario_bindings`, `lure_bindings`) and are not part of defender or target tasks.

Read [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [docs/methodology.md](docs/methodology.md) before treating a number as a research claim.

## Tests

```bash
pytest
cd dashboard/frontend && npm run build
```

Core tests use the mock provider only.

## License

Apache-2.0. See [LICENSE](LICENSE).
