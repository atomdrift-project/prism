# prism

Prism is the read-mostly web frontend for the Atomdrift malware-analysis
pipeline and powers [lab.atomdrift.org](https://lab.atomdrift.org/). It renders
hopper's sample feed, analysis details, source views, and AI-assisted reports;
it does not maintain its own authoritative sample database.

This repository is for operators running the Atomdrift lab stack. To scan files
locally, install [Atomdrift Scan](https://github.com/atomdrift-project/scan).

## Architecture

```text
browser ──► prism ──► hopper PostgreSQL (verdict schema, read-only)
                 ├──► hopper API (sample bytes, rescans, and uploads)
                 ├──► Beamline API (browser uploads and analysis)
                 └──► Atomdrift Scan server (optional escalation)
```

Prism reads hopper's verdict schema directly, through hopper's `store`
package, so its pages never wait on hopper's API; its sessions are read-only to
the server, and every write goes through the API. Where the API answers a
question (a file's verdict, the sightings ledger), prism asks the same library
function the API does, so a page and an API answer agree.

Prism caches rendered data locally but treats hopper as the source of truth.
Browser uploads are disabled by default. When enabled, Prism sends raw file
bytes to the public Beamline API at `https://api.isotope13.ai`; the resulting
artifact and report are rendered through Hopper's normal result path.

## Requirements

- Go 1.26 or newer
- Network access to hopper PostgreSQL and hopper's HTTP API
- Beamline API access and Hopper's HTTP API if uploads are enabled
- An Atomdrift Scan HTTP service only if local escalation is enabled
- A persistent cache directory for production deployments

## Build and test

```bash
make build
make test
make lint
```

The database tests create hopper's verdict schema in a disposable PostgreSQL
database and skip without one; hopper's throwaway cluster serves:

```bash
PRISM_TEST_PG_DSN="$(../hopper/scripts/test-pg.sh)" make test
```

## Run locally

```bash
HOPPER_DSN='postgres://hopper@localhost:5432/hopper?sslmode=disable' \
HOPPER_API_ADDR='localhost:8081' \
./prism --listen 127.0.0.1 --port 8080
```

Open <http://127.0.0.1:8080/>. Leave uploads disabled until Hopper, Beamline,
and the CSRF key are configured.

`/v2/fallout.atom` and `/v2/malware.atom` carry the newest 50 entries of each
list. `/v2/review.atom` does the same for the Review queue, the catches that fell
short of Fallout, and `/v2/review-purl.atom` for those with a PURL. An entry
leaves the queue when it reaches Fallout or is cleared.

Each entry has our confidence, the sensitivity level (S0 strictest to S9) and
false-positive rate it was detected at, its objectives and its strongest traits,
in the summary and as categories, with links to its page and full JSON analysis.
A reviewed file has no confidence: the review settled it. Only the Review feeds
name who else sighted a file, by code.

The feed data is [CC0](https://creativecommons.org/publicdomain/zero/1.0/). The
unversioned paths keep serving the original entry format to existing
subscribers.

`make run` reads from the hopper master (`hopper-db`, password in `~/.pgpass`).
`make dev` uses the production hopper endpoints defined by the Makefile. Read
those settings before running it: browsing is read-only, but rescan and upload
actions can change production state.

## Configuration

Flags override matching environment variables.

| Flag | Environment | Default | Purpose |
| --- | --- | --- | --- |
| `--listen` | `LISTEN_ADDR` | all interfaces | HTTP listen address |
| `--port` | `PORT` | `8080` | HTTP port |
| `--db` | `HOPPER_DSN` / `FALLOUT_DB` | production-style hopper DSN | Hopper PostgreSQL connection |
| `--schema` | `HOPPER_SCHEMA` | `verdict` | Schema holding hopper's verdict tables |
| `--hopper-api-addr` | `HOPPER_API_ADDR` | `hopper-api:8081` | Hopper file, rescan, and upload API |
| `--beamline-api-addr` | `BEAMLINE_API_ADDR` | `https://api.isotope13.ai` | Beamline upload/analysis API |
| `--beamline-token-file` | `BEAMLINE_TOKEN` | `~/.tok/beamline` | Beamline bearer token, an internal team's, tried in that order; the deploy scripts install the operator's `~/.tok/beamline`. Files uploads as the website's and enables false-positive reports; without it uploads are filed as `api` and reports are off |
| `--uploads` | `PRISM_UPLOADS` | off | Enable browser uploads |
| `--public` | — | off | Public branding and secure-cookie behavior |
| `--no-cache` | — | off | Disable persistent cache storage |
| `--rate-limit` | — | `20` | Requests per client window; `0` disables |
| `--rate-window` | — | `5m` | Rate-limit window |
| `--bot-delay` | — | `2s` | Delay applied to detected bots/scrapers before handling; `0` disables |
| `--bot-concurrency` | — | `4` | Max concurrent handlers for detected bots; `0` disables |
| `--anon-rate-limit` | — | `25` | Aggregate requests/sec across unverified browser-like visitors before challenge; `0` disables |
| `--log-level` | `LOG_LEVEL` | `info` | Log verbosity (`debug`, `info`, `warn`, `error`) |
| — | `PRISM_CSRF_KEY_FILE` | — | File containing the upload/action HMAC key; also signs sign-in sessions |
| — | `PRISM_SSO_KEY_FILE` / `PRISM_SSO_KEY` | `~/.tok/lab-sso` | The console's `LAB_SSO_KEY`, tried in that order; the deploy scripts install the operator's `~/.tok/lab-sso`. Without it, downloads that need sign-in are disabled |
| — | `CONSOLE_ORIGIN` | `https://console.atomdrift.com` | Where download sign-in happens |
| — | `CACHE_DIR` | OS cache directory | Persistent cache location |

## Rescan and false-positive reports

The menu beside a result's title enables Rescan (shortcut `r`) 30 minutes
after the latest analysis. On a hostile page with a Beamline token configured,
the menu shows both Rescan and Appeal. Appeal is available immediately, and
Rescan is disabled during the 30-minute wait. Confirming an appeal reports the
sample to Beamline (`POST /v1/appeal`) for priority review, shows the outcome,
and rescans if Rescan is enabled. Both actions are CSRF-protected and rate-limited.

## Downloads of uploads

A file that only website or API uploads brought in, itself or inside an
archive, downloads only for someone signed in, so lab is no file host. Anyone
may download it when it is a type researchers come for and nothing was
unpacked from it: native code, bytecode, scripts, source, build files,
manifests and lockfiles, signatures (`openTypes` in `signin.go`, by filefacts
type, each with a size cap). Archives, documents, media, Windows executables
and bare data stay behind sign-in.

Download sends a visitor who must sign in to `/_/signin`, then to the console
(`CONSOLE_ORIGIN/auth/lab`), which vouches for them by pseudonym and sends
them back to `/_/auth` on the host they came from (sha256.is, or any other the
console's `LAB_ORIGINS` lists; one it does not list cannot sign in); a 30-day
`prism_id` cookie keeps them signed in on that host. When
hopper cannot answer, sign-in is required. Every decision is logged as
`download gate`, with the pseudonym. Without the console's
key, files that need sign-in do not download at all. To set it up:

1. `(umask 077; openssl rand -hex 32 > ~/.tok/lab-sso)`, once; copy that file to
   every machine that deploys prism or the console.
2. Deploy the console first, or sign-in leads to a 404.
3. `make deploy`.

## Viewed-sample escalation

When a browser waits on an unanalyzed sample, Prism asks hopper to promote it
ahead of the ordinary backlog.

Escalation is deduplicated, rate-limited, and triggered through the browser's
wait channel rather than an ordinary detail-page request. This prevents
crawlers from promoting the entire feed.

## Metrics and profiling

`/_/metrik` (Prometheus) and `/_/pprof/` answer only direct requests from a
loopback or private address. Through Cloudflare, or any other proxy, they are
404.

## Deployment

```bash
make deploy
```

Deployment scripts support hardened systemd services on Linux and Bastille
jails on FreeBSD. They encode Atomdrift's production assumptions, including
Cloudflare Tunnel, hopper hostnames, credentials, and cache paths. Review the
selected script and supply secrets through its documented credential mechanism
before running it.

Prism handles malware downloads, database access, rescan actions, and optional
uploads. Keep it behind an authenticated/restricted hopper network and a
properly configured public reverse proxy; do not expose hopper PostgreSQL or
the hopper API directly.
