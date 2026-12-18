# OIDF Conformance Tests

Runs the [OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite)
against rCIAM using the suite's own CI runner (`scripts/run-test-plan.py`).

```bash
tests/conformance/run.sh                       # all plans in plans.txt
tests/conformance/run.sh --plan 'oidcc-config-certification-test-plan'
tests/conformance/run.sh --keep                # leave stacks up; UI at https://localhost:8443
```

Options: `--verbose` (detailed failure info), `--no-parallel`, `--keep`, `--keep-volumes`,
`--plans FILE`, `--plan SPEC` (see `run.sh --help`).

Requires: docker (compose v2), git, openssl, curl, [uv](https://docs.astral.sh/uv/).
The runner's Python env (`.work/venv`) is created and populated by uv from `requirements.txt`.

## Logs and results (for humans and agents)
Every run tees output to the terminal and to `.work/logs/<timestamp>/` (symlink: `.work/logs/latest`):

| File | Contents |
|---|---|
| `run.log` | full script + runner output |
| `summary.txt` | args, suite/rCIAM commits, runner and script exit codes |
| `rciam.log`, `op-tls.log`, `suite-server.log`, `suite-httpd.log` | container logs (saved even on failure) |
| `results/` | runner export per plan |
| `failures/` (`--verbose` only) | `failures-summary.md`/`.json` plus the full suite log of every non-passing test |

`--verbose` also passes `--verbose` to the OIDF runner, which prints details of unexpected
failures/warnings and a ready-to-paste expected-failures template.

## How it works
- `docker-compose.conformance.yml` overlays the root compose file: adds the `conformance` tenant
  (`bootstrap.d/10-conformance.yaml`) and a Caddy TLS front-end (`https://op.rciam.test`).
- The suite runs as a separate compose project, joined to the shared `rciam-conformance` network
  and given a JVM truststore containing the generated self-signed cert (`.work/`, git-ignored).
- Browser login is automated by the suite itself via the `browser` block in `configs/rciam.json`.
- `run.sh` exits non-zero if the runner reports unexpected failures.

## Adding profiles
1. Uncomment/add a plan spec in `plans.txt` (optionally `spec | other-config.json`).
2. Add any needed clients/users/settings to `bootstrap.d/10-conformance.yaml`.
3. Triage results: genuine gaps go in `expectations/expected-failures.json` (and
   `expected-skips.json`) using the runner's format, so CI only fails on regressions.
   Shrink these files as gaps are fixed.

## Notes / to verify
- **Pin the suite**: `OIDF_SUITE_REF` defaults to a placeholder tag; set it to a real release tag
  and keep it updated deliberately.
- This was written without network access and has not yet been run end to end. The runner CLI
  flags, Python requirements and the suite compose service name (`server`) should be checked
  against the pinned suite version on first run.
- Redirect URIs assume alias `rciam` (`/test/a/rciam/callback`) and suite URL `https://localhost:8443`.
- Test credentials in this directory are for the throwaway conformance stack only.
