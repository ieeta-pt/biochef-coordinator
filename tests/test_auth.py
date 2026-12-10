"""The researcher API takes a member's ID token, checked against a fake issuer on localhost."""

import base64
import hmac
import json
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi import HTTPException
from fastapi.testclient import TestClient

from coordinator.auth import current_member, member_from
from coordinator.main import app

AUDIENCE = "biochef-editor"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())
NONCE = "biochef.login." + secrets.token_urlsafe(32)
JWK = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key())) | {"kid": "k1"}


@pytest.fixture(scope="module")
def issuer():
    """An issuer that publishes a discovery document and its keys, and beside it others that
    are broken one way each."""
    server = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
    url = f"http://127.0.0.1:{server.server_port}"

    def named(name, issuer=None):
        return {"issuer": f"{url}/{issuer or name}/", "jwks_uri": f"{url}/{name}/jwks"}

    served = {
        "/oidc/.well-known/openid-configuration": named("oidc"),
        "/oidc/jwks": {"keys": [JWK]},
        "/liar/.well-known/openid-configuration": named("oidc"),
        "/garbled/.well-known/openid-configuration": named("garbled"),
        "/garbled/jwks": b"not json",
        "/keyless/.well-known/openid-configuration": named("keyless"),
        "/keyless/jwks": {"keys": []},
        "/listed/.well-known/openid-configuration": [named("listed")],
    }

    class Issuer(BaseHTTPRequestHandler):
        def do_GET(self):
            body = served.get(self.path)
            self.send_response(404 if body is None else 200)
            self.end_headers()
            self.wfile.write(body if isinstance(body, bytes) else json.dumps(body).encode())

        def log_message(self, *args):
            pass

    server.RequestHandlerClass = Issuer
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"{url}/oidc/"
    server.shutdown()


def token(issuer, key=KEY, kid="k1", typ="JWT", alg="RS256", **claims):
    now = int(time.time())
    body = {"iss": issuer, "sub": "d4e5f6@lifescience-ri.eu", "aud": AUDIENCE, "iat": now}
    body = {**body, "exp": now + 3600, "nonce": NONCE, **claims}
    body = {name: value for name, value in body.items() if value is not None}
    return jwt.encode(body, key, algorithm=alg, headers={"kid": kid, "typ": typ})


def hmac_forgery(issuer):
    """HS256 with the issuer's published key as the secret, under that key's kid."""
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","kid":"k1"}').rstrip(b"=")
    signed = header + b"." + token(issuer).split(".")[1].encode()
    secret = KEY.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    signature = base64.urlsafe_b64encode(hmac.digest(secret, signed, "sha256")).rstrip(b"=")
    return (signed + b"." + signature).decode()


def refused(issuer, value, issuers=None):
    with pytest.raises(HTTPException) as failure:
        member_from(value, issuers or [issuer], AUDIENCE)
    return failure.value


def test_a_valid_id_token_names_the_member_by_issuer_and_sub(issuer):
    assert member_from(token(issuer), [issuer], AUDIENCE) == f"{issuer}#d4e5f6@lifescience-ri.eu"


@pytest.mark.parametrize(
    "claims, reason",
    [
        ({"aud": "someone-else"}, "Audience"),
        ({"iss": "https://elsewhere.example/"}, "issuer this coordinator trusts"),
        ({"exp": int(time.time()) - 60}, "expired"),
        ({"iat": int(time.time()) + 60}, "not yet valid"),
        ({"exp": None}, '"exp"'),
        ({"iat": None}, '"iat"'),
        ({"sub": None}, '"sub"'),
        ({"azp": "another-client"}, "another client"),
        ({"aud": [AUDIENCE, "another-client"]}, "no azp"),
        ({"key": OTHER_KEY}, "Signature verification failed"),
        ({"kid": "k9"}, "no key the issuer publishes"),
        ({"typ": "at+jwt"}, "access token"),
        ({"scope": "openid ga4gh_passport_v1"}, "access token"),
        ({"nonce": None}, "login nonce"),
        ({"nonce": secrets.token_urlsafe(32)}, "login nonce"),
        ({"nonce": NONCE + "="}, "login nonce"),
    ],
    ids=[
        "another audience",
        "an untrusted issuer",
        "expired",
        "issued in the future",
        "no exp",
        "no iat",
        "no sub",
        "issued to another client",
        "several audiences and no azp",
        "signed with another key",
        "a key the issuer does not publish",
        "an access token by its type",
        "an access token by its scope",
        "no nonce",
        "the nonce of a member's keys",
        "a login nonce with padding",
    ],
)
def test_a_token_that_does_not_check_out_is_refused_with_its_reason(issuer, claims, reason):
    failure = refused(issuer, token(issuer, **claims))
    assert failure.status_code == 401 and reason in failure.detail
    assert failure.headers == {"WWW-Authenticate": "Bearer"}


def test_a_token_for_several_audiences_passes_when_azp_names_the_editor(issuer):
    member_from(token(issuer, aud=[AUDIENCE, "another-client"], azp=AUDIENCE), [issuer], AUDIENCE)


@pytest.mark.parametrize(
    "claims",
    [{"iat": int(time.time()) + 10}, {"exp": int(time.time()) - 10}],
    ids=["issued just ahead of this clock", "expired just now"],
)
def test_a_clock_a_few_seconds_off_the_providers_is_tolerated(issuer, claims):
    member_from(token(issuer, **claims), [issuer], AUDIENCE)


def test_something_that_is_not_a_jwt_is_refused(issuer):
    assert refused(issuer, "not.a.jwt").status_code == 401


@pytest.mark.parametrize(
    "forge",
    [
        lambda issuer: token(issuer, key=EC_KEY, alg="ES256"),
        lambda issuer: token(issuer, key=None, alg="none"),
        hmac_forgery,
    ],
    ids=["ES256 under an RSA key", "none", "HS256 keyed with the published key"],
)
def test_a_token_whose_header_names_another_algorithm_than_its_key_is_a_401(issuer, forge):
    assert refused(issuer, forge(issuer)).status_code == 401


@pytest.mark.parametrize(
    "name",
    ["liar", "garbled", "keyless", "listed"],
    ids=[
        "a discovery document naming another issuer",
        "a key set that is not JSON",
        "an empty key set",
        "a discovery document that is not an object",
    ],
)
def test_an_issuer_that_cannot_vouch_for_its_tokens_is_a_logged_503(issuer, name, caplog):
    broken = issuer.replace("/oidc/", f"/{name}/")
    assert refused(issuer, token(broken), issuers=[broken]).status_code == 503
    assert broken in caplog.text


def test_an_issuer_that_cannot_be_reached_is_a_logged_503(caplog):
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        gone = f"http://127.0.0.1:{free.getsockname()[1]}/oidc/"
    assert refused(gone, token(gone)).status_code == 503
    assert gone in caplog.text


@pytest.fixture
def client(issuer, monkeypatch):
    """The app with the login in place: tests/test_api.py replaces it for its own tests."""
    monkeypatch.delitem(app.dependency_overrides, current_member, raising=False)
    settings = SimpleNamespace(oidc_issuers=[issuer], oidc_audience=AUDIENCE)
    monkeypatch.setattr(app.state, "settings", settings, raising=False)
    return TestClient(app)


def test_a_researcher_call_without_an_id_token_is_a_401_problem(client):
    response = client.get("/api/v1/sites")
    assert response.status_code == 401
    assert response.headers["content-type"] == "application/problem+json"
    assert response.headers["www-authenticate"] == "Bearer"


def test_a_researcher_call_with_an_id_token_reaches_the_route(client, issuer):
    response = client.get("/api/v1/sites", headers={"Authorization": f"Bearer {token(issuer)}"})
    assert response.status_code == 200, response.text


def test_the_agent_api_takes_no_id_token(client):
    assert client.get("/api/agent/v1/site-list").status_code == 200
