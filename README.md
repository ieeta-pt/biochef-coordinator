# biochef-coordinator

The BioChef Coordinator. It stores studies, each node's approvals and jobs, which agents fetch by polling. It relays signed and encrypted documents, and reads no job payload or result.

The API is described in [openapi.json](openapi.json). Once the service is running, it is browsable at http://localhost:8000/docs.

Every call to the researcher API (`/api/v1`) carries the member's ID token from their identity provider, LS Login by default, as `Authorization: Bearer`. The token must come from the editor's login: its `nonce` is `biochef.login.` followed by 43 base64url characters. `COORDINATOR_OIDC_ISSUERS` and `COORDINATOR_OIDC_AUDIENCE` say which issuers to trust and the editor's client id.

## Run it

You need Docker. Copy the example settings, then start Postgres and the service:

```sh
cp .env.example .env
docker compose --env-file .env -f infra/docker/compose.yaml up --build
```

The service answers on http://localhost:8000, and `GET /healthz` reports whether it can reach its database.

If you started it before the Docker files moved to `infra/docker`, stop that stack once, because it still holds port 5432. Your data stays, since the database's volume keeps its name:

```sh
docker compose -p biochef-coordinator down
```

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
| Run the tests | `uv run pytest` |
| Lint and format | `uv run ruff check --fix && uv run ruff format` |
| Regenerate `openapi.json` after changing the API | `uv run python -m coordinator.openapi` |

Settings are environment variables starting with `COORDINATOR_`, or lines in `.env`; [.env.example](.env.example) lists them. Never commit `.env`.

The image is built from [infra/docker/dockerfile/coordinator.Dockerfile](infra/docker/dockerfile/coordinator.Dockerfile), with the repository as its context. The whole platform, with this image, is `make up` in [biochef-infra](https://github.com/ieeta-pt/biochef-infra).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
