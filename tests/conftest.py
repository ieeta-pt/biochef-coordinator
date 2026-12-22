"""The service as it runs, with a real Postgres behind it and two fakes beside it: the
registry the site list is published to, and the studies registry, which takes only the
coordinator's certificate. Everything in them is synthetic."""

import base64
import hashlib
import json
import os
import secrets
import ssl
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import unquote

import psycopg
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from fastapi import Header
from fastapi.testclient import TestClient
from sqlalchemy.engine import make_url

from coordinator import jobs, main, sites
from coordinator.auth import current_member
from coordinator.main import app
from tests.documents import CERTIFICATES

# The database of infra/docker/compose.yaml, with the settings of .env.example.
SERVER = os.environ.get(
    "COORDINATOR_TEST_DATABASE_URL",
    "postgresql+psycopg://coordinator:change-me@localhost:5432/coordinator",
)


def certificate(folder, name):
    """A self-signed certificate for localhost, and its key, as files."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    made = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    files = folder / f"{name}.pem", folder / f"{name}-key.pem"
    files[0].write_bytes(made.public_bytes(serialization.Encoding.PEM))
    files[1].write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return files


class Fake:
    """An HTTP server that answers from `answers`, (method, path) to (status, body)."""

    def __init__(self, context=None):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                path = unquote(self.path)
                fake.calls.append((self.command, path, json.loads(body) if body else None))
                status, sent = fake.answers.get((self.command, path), (404, {"detail": "none"}))
                sent = sent if isinstance(sent, bytes) else json.dumps(sent).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(0 if status == 204 else len(sent)))
                self.end_headers()
                if status != 204:
                    self.wfile.write(sent)

            do_GET = do_POST = answer

            def log_message(self, *args):
                pass

        self.answers, self.calls = {}, []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        if context is not None:
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


class ListRegistry(Fake):
    """Where the site list is published, as an OCI registry serves it."""

    def __init__(self):
        super().__init__()
        self.key = Ed25519PrivateKey.generate()
        self.version = 0

    def publish(self, nodes=None, *, version=None, days=30, key=None, raw=None):
        self.version = version or self.version + 1
        expires_at = datetime.now(UTC) + timedelta(days=days)
        nodes = CERTIFICATES if nodes is None else nodes
        document = {
            "v": "biochef.site-list.v1",
            "version": self.version,
            "expires_at": expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "nodes": [{"node": n, "certificate": c} for n, c in nodes.items()],
        }
        # Spaces and a newline a parser would lose: agents check the bytes.
        raw = raw or json.dumps(document, indent=3).encode() + b"\n"
        signature = base64.urlsafe_b64encode((key or self.key).sign(raw)).rstrip(b"=")
        layers = []
        for kind, data in ((sites.LIST_LAYER, raw), (sites.SIGNATURE_LAYER, signature)):
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            layers.append({"mediaType": kind, "digest": digest, "size": len(data)})
            self.answers["GET", f"/v2/{sites.REPOSITORY}/blobs/{digest}"] = (200, data)
        self.answers["GET", f"/v2/{sites.REPOSITORY}/manifests/latest"] = (200, {"layers": layers})
        return raw, signature.decode()


@pytest.fixture(scope="session")
def database():
    """A database of its own on that server, dropped at the end."""
    server = make_url(SERVER)
    plain = server.set(drivername="postgresql").render_as_string(hide_password=False)
    name = f"coordinator_test_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(plain, autocommit=True, connect_timeout=5)
    except psycopg.OperationalError as failure:
        pytest.exit(f"The tests need Postgres (see README.md, Develop): {failure}", 1)
    admin.execute(f"CREATE DATABASE {name}")
    yield server.set(database=name).render_as_string(hide_password=False)
    admin.execute(f"DROP DATABASE {name} WITH (FORCE)")
    admin.close()


@pytest.fixture(scope="session")
def service(database, tmp_path_factory):
    folder = tmp_path_factory.mktemp("keys")
    server, server_key = certificate(folder, "studies")
    client, client_key = certificate(folder, "coordinator")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(server, server_key)
    context.load_verify_locations(client)
    context.verify_mode = ssl.CERT_REQUIRED
    studies, lists = Fake(context), ListRegistry()
    public = folder / "site-list.pem"
    public.write_bytes(
        lists.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    settings = {
        "DATABASE_URL": database,
        "OIDC_AUDIENCE": "biochef-editor",
        "CORS_ORIGINS": '["https://editor.example"]',
        "STUDIES_URL": f"https://localhost:{studies.port}",
        "STUDIES_CLIENT_CERT_FILE": client,
        "STUDIES_CLIENT_KEY_FILE": client_key,
        "STUDIES_CA_FILE": server,
        "SITE_LIST_REGISTRY": f"http://127.0.0.1:{lists.port}",
        "SITE_LIST_PUBLIC_KEY_FILE": public,
        # Each test looks for the list itself.
        "SITE_LIST_REFRESH_SECONDS": 3600,
    }

    def member(x_member: str = Header("https://login.example/#ana")) -> str:
        """These tests are not about the login: the caller says who they are."""
        return x_member

    with pytest.MonkeyPatch.context() as patch:
        for name, value in settings.items():
            patch.setenv(f"COORDINATOR_{name}", str(value))
        patch.setattr(main, "SWEEP_EVERY_S", 3600)
        patch.setattr("coordinator.researcher.EVENTS_EVERY_S", 0.02)
        patch.setitem(app.dependency_overrides, current_member, member)
        lists.publish()
        with TestClient(app) as http:
            yield SimpleNamespace(
                http=http, lists=lists, studies=studies, settings=app.state.settings
            )


class Clock:
    """What jobs.py takes for the time."""

    def __init__(self):
        self.ahead = timedelta()

    def __call__(self):
        return datetime.now(UTC) + self.ahead

    def pass_(self, **length):
        self.ahead += timedelta(**length)


@pytest.fixture
def world(service, monkeypatch):
    """The service with nothing in it: both nodes on the list, and no study anywhere."""
    with psycopg.connect(
        make_url(service.settings.database_url)
        .set(drivername="postgresql")
        .render_as_string(hide_password=False)
    ) as connection:
        connection.execute("TRUNCATE jobs, nodes, site_list CASCADE")
    clock = Clock()
    monkeypatch.setattr(jobs, "now", clock)
    app.state.settings = service.settings.model_copy()
    service.studies.answers.clear()
    service.studies.calls.clear()
    service.lists.publish()
    app.state.sites.current = app.state.sites._manifest = None
    service.http.portal.call(app.state.sites.refresh)
    for node in CERTIFICATES:
        service.studies.answers["GET", f"/internal/v1/nodes/{node}/pending"] = (
            200,
            {"pending_approvals": [], "acceptances": []},
        )
    return SimpleNamespace(**vars(service) | {"clock": clock, "settings": app.state.settings})
