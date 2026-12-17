# Team workflow (5 people, 1 repo)

## Work areas (from the project explainer) -> folders
| Area | Folder / files |
|---|---|
| Simulated devices + Mosquitto setup | `src/ztmqtt/devices.py`, `docker-compose.yml`, `Dockerfile*` |
| TLS certificates, passwords, ACLs | `scripts/setup.py`, `config/policies.yaml` (mqtt_acl) |
| Policy engine + policy files | `src/ztmqtt/policy_engine.py`, `config/*.yaml` |
| nftables rules, topology, quarantine | `src/ztmqtt/nft.py`, `entrypoint.sh`, compose networks |
| Dashboard + logging | `src/ztmqtt/dashboard.py`, `logger_service.py` |
| Testing, measurements, report | `tests/`, `src/ztmqtt/bench.py`, `results/`, `docs/` |
Each member must be able to explain their own area to the panel.

## Rules
1. Never push to `main`. Branch: `feature/<area>-<short-name>` (e.g. `feature/nft-rate-limit`).
2. Small commits, message like `nft: add per-pair deny counters`.
3. Open a Pull Request, one teammate reviews, CI (pytest) must be green, then merge.
4. `git pull --rebase origin main` before starting work each day.
5. NEVER commit `generated/`, `data/`, `.env` (already in `.gitignore`). Each person runs `python scripts/setup.py` locally - passwords differ per machine, that is fine.

## Daily loop
```bash
git checkout main && git pull
git checkout -b feature/dashboard-chart
# ...edit...
git add -A && git commit -m "dashboard: add blocked-per-device chart"
git push -u origin feature/dashboard-chart     # then open the PR on GitHub
```
