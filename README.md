# vmpulse

[![CI](https://github.com/leekh8/vmpulse/actions/workflows/ci.yml/badge.svg)](https://github.com/leekh8/vmpulse/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![license](https://img.shields.io/badge/license-MIT-green)

Read a VMware vSphere inventory (vCenter or a standalone ESXi host), health-check
every VM, and keep an external roster (Google Sheets) in sync, so you stop
maintaining the list by hand.

> **Status:** early WIP. Stage 1 (read-only inventory) and Stage 2 (VMware Tools health) are in place; Sheets sync is next.

## Why

A hand-maintained VM spreadsheet drifts the moment someone spins up a new guest.
vmpulse polls vCenter on a schedule, health-checks every VM, and will upsert the
result into your roster, so the list maintains itself.

## Stage 1: read-only inventory

**No dependencies.** Standard library only. It calls the vCenter REST API, or the
vSphere Web Services (vim25 SOAP) API on a standalone ESXi host, over `urllib`, so
there is nothing to `pip install`.

```bash
cp .env.example .env          # then fill in your vCenter or ESXi details
python vcenter_inventory.py             # VM list + power state
python vcenter_inventory.py --details   # also resolve guest IP/hostname (needs VMware Tools)
python vcenter_inventory.py --tools     # also check VMware Tools on powered-on VMs
python vcenter_inventory.py --csv out.csv
python vcenter_inventory.py --json out.json                # or --json - for stdout instead of the table
python vcenter_inventory.py --diff last.csv --csv last.csv # what changed since the last run, then update it
python vcenter_inventory.py --tools --fail-on-issues       # exit 3 if any VM needs attention (cron, monitoring)
python vcenter_inventory.py --env vc1.env --env esxi1.env   # several targets in one table
python vcenter_inventory.py --show-cert                     # print the server certificate, no login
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

## Standalone ESXi (vim25 SOAP)

A standalone ESXi host has no vSphere Automation REST API (`/api/vcenter/vm`). With
`VCENTER_API=auto` (the default) vmpulse first sends an unauthenticated
`RetrieveServiceContent` to `https://<host>/sdk` and reads `about.apiType`:

| `apiType` | Backend |
|---|---|
| `HostAgent` (ESXi) | vim25 SOAP |
| `VirtualCenter` | REST (`/api`) |
| `/sdk` answers with an HTTP error or something that is not SOAP | REST |

TLS, network and certificate pin errors are not treated as "not SOAP"; they stop
the run. Set `VCENTER_API=rest` or `soap` to skip the detection.

The SOAP flow is `SessionManager.Login`, `ViewManager.CreateContainerView`
(root folder, `VirtualMachine`, recursive), `PropertyCollector.RetrievePropertiesEx`
plus `ContinueRetrievePropertiesEx` while a `token` comes back, then `DestroyView`
and `Logout`. One property request returns every column, so `--details` and
`--tools` only decide which columns are filled. Records have the same columns and
verdicts as the REST backend; vim25 values are mapped first:

| vim25 property | Value | Column value |
|---|---|---|
| `runtime.powerState` | `poweredOn` / `poweredOff` / `suspended` | `POWERED_ON` / `POWERED_OFF` / `SUSPENDED` |
| `guest.toolsRunningStatus` | `guestToolsRunning` / `guestToolsNotRunning` / `guestToolsExecutingScripts` | `RUNNING` / `NOT_RUNNING` / `EXECUTING_SCRIPTS` |
| `guest.toolsVersionStatus2` | `guestToolsCurrent` | `CURRENT` (`OK`) |
| | `guestToolsUnmanaged` | `UNMANAGED` (`OK`) |
| | `guestToolsSupportedNew` | `SUPPORTED_NEW` (`OK`) |
| | `guestToolsSupportedOld`, `guestToolsNeedUpgrade` | `SUPPORTED_OLD` (`TOOLS_OUTDATED`) |
| | `guestToolsNotInstalled` | `NOT_INSTALLED` (`TOOLS_NOT_INSTALLED`) |
| | `guestToolsTooOld` | `TOO_OLD_UNSUPPORTED` (`TOOLS_UNSUPPORTED`) |
| | `guestToolsTooNew` | `TOO_NEW` (`TOOLS_UNSUPPORTED`) |
| | `guestToolsBlacklisted` | `BLACKLISTED` (`TOOLS_UNSUPPORTED`) |

`vm_id` is the managed object reference value. Values not in the table are kept as
they are and give `unknown` / `UNKNOWN`. `config.hardware.numCPU` and
`config.hardware.memoryMB` fill `cpu` and `memory_mib`; `guest.ipAddress` and
`guest.hostName` fill the guest columns.

> **Verification status:** the ESXi mode was checked only against mocked SOAP
> responses (shaped after the vSphere Web Services API reference) plus the real,
> unauthenticated `RetrieveServiceContent` call on an ESXi 7.0.3 host. A real login
> and property query against ESXi has not been run yet.

## Certificate pinning

ESXi hosts managed by vCenter usually carry a certificate issued by the vCenter
VMCA, and the VMCA root cannot be downloaded from the host, so `VCENTER_CA_FILE`
is not an option. Pin the leaf certificate instead:

```bash
python vcenter_inventory.py --show-cert 192.0.2.10   # or: --show-cert (reads VCENTER_HOST)
```

```text
host        192.0.2.10
subject     CN=192.0.2.10, ...
issuer      CN=CA, DC=vsphere, DC=local, ...
SAN         IP Address:192.0.2.10
notBefore   ...
notAfter    ...  (남은 N일)
SHA-256     3F:A2:...:9C

(Korean hint: compare this fingerprint through another channel before using it)
VCENTER_CERT_SHA256=3F:A2:...:9C
```

`--show-cert` only does a TLS handshake. It sends no HTTP request, does not log in
and does not need credentials. Compare the fingerprint through a separate channel
(for example `openssl x509 -in /etc/vmware/ssl/rui.crt -noout -fingerprint -sha256`
in the ESXi Shell) before you copy it into `.env`.

With `VCENTER_CERT_SHA256` set, every connection (detection, login, queries,
logout; REST and SOAP) completes the TLS handshake, compares the SHA-256 of the
presented leaf certificate with the pin, and closes the socket before any HTTP
request byte is sent to the server if they differ (an HTTPS proxy, if configured,
has already received its `CONNECT` line). The error shows the observed fingerprint. The pin
replaces chain and hostname checks, and takes precedence over `VCENTER_CA_FILE`
(not read when a pin is set) and `VCENTER_INSECURE`. Update it when the host certificate is renewed.

## Several vCenter or ESXi hosts

Give one settings file per target with `--env`, repeated:

```bash
python vcenter_inventory.py --env vc1.env --env esxi1.env --tools --csv all.csv
```

With more than one `--env`, each file is read on its own (shell environment
variables are not mixed in), a `vcenter` column is added and a per-host count line
is printed. A target that fails is reported and skipped; the others still run, and
the exit code is 1.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Inventory collected. With `--fail-on-issues`, also no VM needs attention |
| `1` | Configuration, connection, TLS or API error, or at least one `--env` target failed |
| `2` | Invalid command-line arguments (argparse) |
| `3` | `--fail-on-issues` and at least one VM needs attention |

A VM needs attention when its power state is unknown (`health=unknown`) or, with
`--tools`, its `tools_health` is anything other than `OK` or `N/A`. Powered-off VMs are
not issues. Without `--tools` only the power state is checked (a note is printed). A
target failure (`1`) takes precedence over issues (`3`). The table, CSV and JSON are
written before the exit code is set, and `--json` always carries `summary.issues`.

## What changed since the last run

`--diff PREV.csv` compares this run with a CSV written earlier by `--csv` and prints the
VMs that were added, removed or changed:

```text
지난 CSV 대비 (last.csv)  |  추가 1대  삭제 1대  변경 2대(2항목)
+ [192.0.2.10] vm-1201  build-runner-08
- [192.0.2.10] vm-1190  build-runner-07
~ [192.0.2.10] vm-1043  web-prod-02  power_state: POWERED_ON -> POWERED_OFF
~ [192.0.2.10] vm-1042  db-prod-01  tools_health: OK -> TOOLS_OUTDATED
```

- VMs are matched on `(vcenter, vm_id)`, so the same `vm-1042` on two vCenters stays two
  VMs. A CSV from an older version without the `vcenter` column is matched on `vm_id` alone;
  that is refused (with a note, the run continues) when the run has several `--env` targets.
  Added and removed count VMs; changed counts VMs, with the number of changed columns in brackets.
- Compared columns: `name`, `power_state`, `health`, `cpu`, `memory_mib`, and `tools_health`
  when both runs have it (a run without `--tools` leaves it empty and is not reported as a change).
  Guest IP and hostname are not compared.
- The previous file is read before connecting, so `--diff last.csv --csv last.csv` compares
  against the old content and then replaces it. A missing file is treated as the first run;
  a file without a `vm_id` column stops the run before any login.
- When some `--env` target fails, removals are not reported (its VMs would all look removed),
  and if `--csv` points at the same file as `--diff` the baseline is kept instead of being
  replaced by the partial result.
- A run that collects zero VMs does not write a CSV (existing behavior), so the baseline is
  not replaced in that case either.
- The diff is also included in `--json` output under `diff`. It does not change the exit code.

## JSON output

`--json PATH` writes a machine-readable report next to the table; `--json -` prints
it to stdout instead of the table (status lines still go to stderr), so it can be piped
into `jq` or a monitoring agent.

```json
{
  "tool": "vmpulse",
  "schema_version": 1,
  "generated_at": "2026-12-23T01:00:00+00:00",
  "targets": [
    {"env": "vc1.env", "host": "192.0.2.10", "ok": true, "vms": 3, "error": null}
  ],
  "summary": {"total": 3, "health": {"running": 2, "stopped": 1}, "tools_health": {}, "issues": 0},
  "vms": [{"vcenter": "192.0.2.10", "vm_id": "vm-1042", "name": "db-prod-01", "...": "..."}]
}
```

- `vms` has the same keys as the CSV columns. Values are not formula-escaped (JSON is not
  opened by a spreadsheet).
- With several `--env` files, a failed target is listed with `"ok": false` and its error,
  and the run still exits 1. With a single target, a failure exits 1 before any JSON is written.
- The output is ASCII only: non-ASCII and control characters are written as `\uXXXX`, so
  it is safe on any console code page and cannot carry terminal escape sequences.
- No credentials are included; a target is identified by its settings file path and host.
  `--json` must not name the `--csv` file or the `--diff` baseline.

## Configuration

All environment-specific values live in `.env` (git-ignored). Nothing about any
particular environment is hard-coded; see `.env.example`.

| Variable | Default | Meaning |
|---|---|---|
| `VCENTER_HOST` | required | vCenter or ESXi hostname or IP, optional `:port`. No scheme, path or `user@` |
| `VCENTER_USER`, `VCENTER_PASSWORD` | required | A read-only account is enough. Surrounding quotes are stripped |
| `VCENTER_API` | `auto` | `auto` detects through `/sdk` `about.apiType`; `rest` (vCenter) or `soap` (ESXi) forces a backend |
| `VCENTER_CA_FILE` | unset | PEM CA bundle to verify a private or self-signed vCenter certificate |
| `VCENTER_CERT_SHA256` | unset | SHA-256 fingerprint of the server leaf certificate (hex, colons optional, any case). Replaces chain and hostname checks |
| `VCENTER_INSECURE` | `false` | `true` disables TLS verification (prints a warning). Prefer `VCENTER_CA_FILE` or `VCENTER_CERT_SHA256` |

### Security behavior

- TLS certificate and hostname verification are on by default. They are replaced only by an explicit `VCENTER_CERT_SHA256` pin (checked before any HTTP request byte is sent to the server; with an HTTPS proxy, the proxy `CONNECT` line goes out first) or turned off by an explicit `VCENTER_INSECURE=true`.
- Credentials come from `.env` or the environment only, never from command-line arguments, and are never printed. On Linux and macOS a settings file that holds `VCENTER_PASSWORD` and is grants any permission to group or others prints a `chmod 600` warning (the run continues). If a server echoes the password back in an error, it is replaced with `***` before the message is printed or stored in `--json`. The SOAP session cookie is kept in memory only and is never printed.
- SOAP request XML escapes the user name, password and every server-provided value; characters XML 1.0 cannot carry are refused before sending. SOAP responses are parsed with DOCTYPE and entity declarations rejected, are capped at 16 MiB, and must carry the response element of the call that was made.
- Server-provided text shown on the terminal (VM names, guest IPs, HTTP status reasons, fault and error messages, certificate fields) has control characters replaced with `?`, so a VM named with an escape sequence cannot drive the terminal.
- REST (JSON) responses are capped at 16 MiB as well; a larger body stops the run instead of filling memory.
- Redirects are refused, because `urllib` would resend the `Authorization`, session and cookie headers to the new location.
- Every request has a 30 second timeout. Once a session exists, the tool tries to delete it on exit, on success and on failure (SOAP: `DestroyView` for the container view, then `Logout`). These cleanup calls are best effort: a failure is ignored, and the server also expires idle sessions.
- VM IDs from the server are percent-encoded as a single path segment; `.`, `..` and IDs that cannot be encoded are skipped for that VM only.
- CSV files are written to a temporary file in the same directory and then renamed into place, so a failed run never leaves a half-written file. On POSIX the file is created with mode `0600` (owner only), because the inventory lists internal IPs and hostnames.
- CSV cells that start with `=`, `+`, `-`, `@`, tab or CR are prefixed with `'` so a VM name or guest hostname cannot run as a spreadsheet formula.

## Roadmap

- [x] Stage 1: read-only vCenter inventory + power-state health
- [x] Stage 2: VMware Tools health (run state + version status)
- [x] Standalone ESXi through vim25 SOAP, certificate pinning, several targets per run
- [ ] Stage 3: Google Sheets upsert (manual columns preserved, missing VMs flagged not deleted)
- [x] Output for scheduled runs: `--json`, `--diff`, exit code `3` with `--fail-on-issues`
- [ ] Stage 4: scheduled run (Task Scheduler / cron)

## License

MIT
