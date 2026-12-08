# vmpulse

[![CI](https://github.com/leekh8/vmpulse/actions/workflows/ci.yml/badge.svg)](https://github.com/leekh8/vmpulse/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![license](https://img.shields.io/badge/license-MIT-green)

Read a VMware vSphere inventory, health-check every VM, and keep an external
roster (Google Sheets) in sync, so you stop maintaining the list by hand.

> **Status:** early WIP. Stage 1 (read-only inventory) and Stage 2 (VMware Tools health) are in place; Sheets sync is next.

## Why

A hand-maintained VM spreadsheet drifts the moment someone spins up a new guest.
vmpulse polls vCenter on a schedule, health-checks every VM, and will upsert the
result into your roster, so the list maintains itself.

## Stage 1: read-only inventory

**No dependencies.** Standard library only. It calls the vCenter REST API over
`urllib`, so there is nothing to `pip install`.

```bash
cp .env.example .env          # then fill in your vCenter details
python vcenter_inventory.py             # VM list + power state
python vcenter_inventory.py --details   # also resolve guest IP/hostname (needs VMware Tools)
python vcenter_inventory.py --tools     # also check VMware Tools on powered-on VMs
python vcenter_inventory.py --csv out.csv
```

### Example output

```text
name                          power_state   health     ip_address        vm_id
-------------------------------------------------------------------------------
db-prod-01                    POWERED_ON    running    192.0.2.21        vm-1042
web-prod-02                   POWERED_ON    running    192.0.2.22        vm-1043
build-runner-07               POWERED_OFF   stopped                      vm-1190

총 3대  |  running=2  stopped=1
```

Health states: `running` / `stopped` / `suspended` / `unknown`.

## Stage 2: VMware Tools health

`--tools` reads `GET /api/vcenter/vm/{vm}/tools` for every powered-on VM (one extra
request per VM) and adds three CSV columns: `tools_run_state`, `tools_version_status`
and `tools_health`. The columns are always present; they stay empty without `--tools`.

| `tools_health` | When |
|---|---|
| `OK` | Tools running and version `CURRENT`, `UNMANAGED`, `SUPPORTED_NEW` or not reported |
| `TOOLS_NOT_INSTALLED` | version status `NOT_INSTALLED` |
| `TOOLS_NOT_RUNNING` | run state `NOT_RUNNING` |
| `TOOLS_OUTDATED` | version status `SUPPORTED_OLD` |
| `TOOLS_UNSUPPORTED` | version status `TOO_OLD_UNSUPPORTED`, `TOO_NEW` or `BLACKLISTED` |
| `UNKNOWN` | request failed, or a missing or undocumented value |
| `N/A` | VM not powered on (not queried) |

The table then ends with a second summary line, e.g. `Tools  |  N/A=1  OK=2`.
A failed Tools request marks only that VM `UNKNOWN`; the run continues.

> Uses the vSphere 7.0 U2+ `/api` REST paths. Older vCenter uses `/rest/com/vmware/...`.

## Configuration

All environment-specific values live in `.env` (git-ignored). Nothing about any
particular environment is hard-coded; see `.env.example`.

| Variable | Default | Meaning |
|---|---|---|
| `VCENTER_HOST` | required | Hostname or IP, optional `:port`. No scheme, path or `user@` |
| `VCENTER_USER`, `VCENTER_PASSWORD` | required | A read-only vCenter account is enough. Surrounding quotes are stripped |
| `VCENTER_CA_FILE` | unset | PEM CA bundle to verify a private or self-signed vCenter certificate |
| `VCENTER_INSECURE` | `false` | `true` disables TLS verification (prints a warning). Prefer `VCENTER_CA_FILE` |

### Security behavior

- TLS certificate and hostname verification are on by default. Turning them off needs an explicit `VCENTER_INSECURE=true`.
- Credentials come from `.env` or the environment only, never from command-line arguments, and are never printed.
- Redirects are refused, because `urllib` would resend the `Authorization` and session headers to the new location.
- Every request has a 30 second timeout. The API session is deleted on exit, on success and on failure.
- VM IDs from the server are percent-encoded as a single path segment; `.`, `..` and IDs that cannot be encoded are skipped for that VM only.
- CSV cells that start with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'` so a VM name or guest hostname cannot run as a spreadsheet formula.

## Roadmap

- [x] Stage 1: read-only vCenter inventory + power-state health
- [x] Stage 2: VMware Tools health (run state + version status)
- [ ] Stage 3: Google Sheets upsert (manual columns preserved, missing VMs flagged not deleted)
- [ ] Stage 4: scheduled run (Task Scheduler / cron)

## License

MIT
