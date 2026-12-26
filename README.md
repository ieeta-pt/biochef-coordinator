# biochef-coordinator

The BioChef Coordinator. It carries jobs from members to the nodes, whose agents fetch them by polling, and encrypted results back. It also passes a node its study documents from the studies registry, and the node's signed decisions to it. It keeps signed documents byte for byte, and reads no job payload or result.

The API is described in [openapi.json](openapi.json). Once the service is running, it is browsable at http://localhost:8000/docs.

Every call to the researcher API (`/api/v1`) carries the member's ID token from their identity provider, LS Login by default, as `Authorization: Bearer`. The token must come from the editor's login: its `nonce` is `biochef.login.` followed by 43 base64url characters. `COORDINATOR_OIDC_ISSUERS` and `COORDINATOR_OIDC_AUDIENCE` say which issuers to trust and the editor's client id. The editor is on another address, so its origin has to be in `COORDINATOR_CORS_ORIGINS`, or the browser blocks its calls.

## How it works

| API | Who calls it | What for |
|---|---|---|
| `/api/v1` | the editor, for a member | submit, list, follow and cancel jobs, read their results, see the nodes |
| `/api/agent/v1` | each node's agent | poll for tasks, answer them, send results, read study documents, send decisions |

Studies, acceptances and workflows are in the studies registry, which the editor reaches itself. The coordinator reads them there when a node asks, over mutual TLS, and keeps no copy.

**Nodes.** The proxy in front checks that a client holds the key of its certificate, and sets `BioChef-Node-Certificate` to that certificate, as base64 of its DER. It must replace whatever the client sends under that name. The coordinator refuses a certificate that has expired, and finds the node by its SHA-256 in the signed site list. A node only ever sees its own work. The coordinator starts without a list and takes the first one it finds. When the list it holds expires, it goes on telling nodes apart by it and logs that it expired.

**Jobs.** Every well-formed job is queued, one task for each node; the node checks it against its study. A job sent again unchanged is the same job. Another one under the same `request_id` is refused.

**When contact is lost**, nothing runs twice on its own:

| What happened | What the coordinator does |
|---|---|
| A node is offline | Its tasks wait in the queue until their `not_after` |
| A poll comes late, with a task in `active` | The task is still the node's, and so is its result |
| The answer that carried a task got lost | The next poll brings the same attempt again, 10 times at most |
| A node accepted a task and leaves it out of 3 polls in a row, with no result | The task fails with `lost_by_node`, and the member sends a new job |
| The coordinator is down | Agents keep their results and send them once it is back |
| A node leaves the site list | Its tasks fail with `not_on_site_list` |

**Following a job.** `GET /api/v1/studies/{study_id}/jobs` lists the caller's own jobs in a study, newest first, 50 at a time by default and at most 100 (`limit`), and those submitted before a moment (`before`, a date and time with its zone, the `submitted_at` of the last one) to read further back. Other members' jobs are neither listed nor counted. An agent may say in its polls and events which step a run is on, `{number, of, since}`. It is the first step that has not finished, since steps can run at the same time, so its number only goes up and a late poll never moves it back. Once a run fails it is the step that failed. It stays at barrier 1 and once the result is in. The node and the editor count the steps in the same order: each after those that feed it and, among those that could come next, the one with the lowest id first. An agent that never says it leaves the field out. A change of step alone is a new event on `/jobs/{job_id}/events`. A withheld result's signed statement may say why, as one code in `withheld_because`: `output_rules`, `manager`, `airlock`, `keys_not_listed` or `unreadable`.

**Results.** The member who submitted the job reads them. The other members do too when the study version says `all_members`, which is looked up at every read. To anyone else the job does not exist.

**What is kept.** A task's sealed token goes when the task ends, or at its `not_after`. A job and its results go 30 days after its last task ended.

## Run it

You need Docker. Copy the example settings, then start Postgres and the service:

```sh
cp .env.example .env
docker compose --env-file .env -f infra/docker/compose.yaml up --build
```

The service answers on http://localhost:8000, and `GET /healthz` reports whether it can reach its database. It brings the database up to date as it starts. This setup has no studies registry and no site list, so no node can call it: the whole platform is `make up` in [biochef-infra](https://github.com/ieeta-pt/biochef-infra).

## Develop

You need [uv](https://docs.astral.sh/uv/) and Docker. uv installs Python 3.12 and the dependencies:

```sh
cp .env.example .env
uv sync
docker compose --env-file .env -f infra/docker/compose.yaml up -d db   # Postgres only
uv run uvicorn coordinator.main:app --reload      # http://localhost:8000
```

| Task | Command |
|---|---|
| Run the tests, with Postgres up | `uv run pytest` |
| Lint and format | `uv run ruff check --fix && uv run ruff format` |
| Write a migration after changing `db.py` | add one to `src/coordinator/migrations/versions` |
| Regenerate `openapi.json` after changing the API | `uv run python -m coordinator.openapi` |

Settings are environment variables starting with `COORDINATOR_`, or lines in `.env`; [.env.example](.env.example) lists them. Never commit `.env`. The tests make a database of their own on the server `COORDINATOR_TEST_DATABASE_URL` names, the one above by default, and drop it.

The image is built from [infra/docker/dockerfile/coordinator.Dockerfile](infra/docker/dockerfile/coordinator.Dockerfile), with the repository as its context.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
