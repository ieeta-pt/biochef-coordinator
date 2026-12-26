"""What is not about jobs: who a node is, the site list, the study documents, and the edge."""

import base64
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from coordinator import sites
from coordinator.main import app
from coordinator.models import StudyVersion
from tests.documents import (
    CERTIFICATES,
    DIGEST,
    SHOWN,
    SIGNATURE,
    STUDY_ID,
    acceptance,
    fingerprint,
    node_certificate,
    node_decision,
    shown,
    study,
)
from tests.test_jobs import Agent, Researcher, submitted

ANA, BRUNO, CARLA = (f"https://login.example/#{name}" for name in ("ana", "bruno", "carla"))
VERSION = f"/studies/{STUDY_ID}/versions/3"


@pytest.fixture
def a(world):
    return Agent(world, "node-a")


def refresh(world):
    world.http.portal.call(app.state.sites.refresh)


# Who is calling


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"BioChef-Node-Certificate": ""},
        {"BioChef-Node-Certificate": CERTIFICATES["node-a"]},
        shown(node_certificate()),
        shown(node_certificate(ends=-0.01)),
    ],
    ids=["none", "empty", "a fingerprint", "unknown", "expired"],
)
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/site-list"),
        ("POST", "/poll"),
        ("GET", VERSION),
        ("GET", VERSION + "/joining"),
        ("GET", VERSION + "/acceptances"),
        ("GET", f"/workflows/{DIGEST}"),
        ("POST", "/approvals"),
        ("POST", "/tasks/tk_1/attempts/1/decision"),
        ("POST", "/tasks/tk_1/attempts/1/events"),
        ("PUT", "/tasks/tk_1/attempts/1/partial"),
        ("POST", "/tasks/tk_1/attempts/1/commit"),
    ],
)
def test_a_certificate_that_is_not_on_the_list_gets_nothing(world, headers, method, path):
    answer = world.http.request(method, "/api/agent/v1" + path, headers=headers)
    assert answer.status_code == 403
    assert answer.headers["content-type"] == "application/problem+json"
    assert world.studies.calls == []


@pytest.mark.parametrize(
    ("dates", "why"),
    [({"ends": -0.01}, "has expired"), ({"starts": 0.01}, "not valid yet"), ({}, None)],
    ids=["expired", "not valid yet", "in date"],
)
def test_a_node_on_the_list_is_known_only_while_its_certificate_is_in_date(world, dates, why):
    der = node_certificate(**dates)
    world.lists.publish({"node-a": fingerprint(der)})
    refresh(world)
    answer = world.http.get("/api/agent/v1/site-list", headers=shown(der))
    assert answer.status_code == (403 if why else 200)
    assert why is None or why in answer.json()["detail"]


@pytest.mark.parametrize(
    "header",
    [
        "not base64!",
        "\xe9",
        "AAAA",
        shown(SHOWN["node-a"] + b"\0")["BioChef-Node-Certificate"],
        shown(SHOWN["node-a"])["BioChef-Node-Certificate"][:-8],
        "A" * (sites.MAX_CERTIFICATE + 4),
    ],
    ids=["text", "not ascii", "other bytes", "more bytes", "cut short", "too large"],
)
def test_what_is_not_a_certificate_is_refused_and_breaks_nothing(world, header):
    answer = world.http.get(
        "/api/agent/v1/site-list",
        headers={"BioChef-Node-Certificate": header.encode("latin-1")},
    )
    assert answer.status_code == 403
    assert answer.json()["detail"] == "The proxy passed on no certificate."


# The site list


def test_the_site_list_is_served_byte_for_byte_with_its_signature(world, a):
    raw, signature = world.lists.publish()
    refresh(world)
    answer = a.call("GET", "/site-list")
    assert answer.content == raw
    assert answer.headers["BioChef-Signature"] == signature
    assert a.poll()["site_list_version"] == world.lists.version


def test_without_a_site_list_the_service_runs_and_takes_the_first_one_signed(world, a):
    app.state.sites.current = app.state.sites._manifest = None
    assert world.http.get("/healthz").status_code == 200
    assert Researcher(world, ANA).call("GET", "/sites").json() == []
    assert a.call("GET", "/site-list").status_code == 503
    refresh(world)
    assert a.call("GET", "/site-list").status_code == 200


@pytest.mark.parametrize(
    ("published", "why"),
    [
        ({"key": Ed25519PrivateKey.generate()}, "not signed"),
        ({"days": -1}, "expired"),
        ({"version": 1}, "older"),
        ({"raw": b'{"v": "biochef.other.v1"}'}, "not a site list"),
        ({"raw": b"[1]"}, "not a site list"),
    ],
    ids=["forged", "expired", "older", "another document", "not a document"],
)
def test_a_bad_list_is_not_taken_and_the_one_held_stays(world, a, published, why):
    raw, _ = world.lists.publish()
    refresh(world)
    world.lists.publish(**published)
    with pytest.raises(sites.BadSiteList, match=why):
        refresh(world)
    assert a.call("GET", "/site-list").content == raw


def test_a_registry_without_a_list_or_out_of_reach_changes_nothing(world, a):
    world.lists.answers.clear()
    with pytest.raises(sites.httpx2.HTTPError):
        refresh(world)
    a.poll()


def test_a_list_that_expires_while_held_still_says_who_is_calling(world, a):
    held = app.state.sites.current
    app.state.sites.current = sites.SiteList(
        held.raw,
        held.signature,
        held.version,
        sites.datetime.min.replace(tzinfo=sites.UTC),
        held.names,
        held.by_certificate,
    )
    assert app.state.sites.current.expired()
    a.poll()


def test_the_list_held_survives_a_restart_and_a_change_of_key_drops_it(world):
    held = app.state.sites.current
    app.state.sites.current = None
    world.http.portal.call(app.state.sites.load)
    assert app.state.sites.current == held
    other = sites.Sites(
        app.state.sites.url,
        Ed25519PrivateKey.generate().public_key(),
        app.state.engine,
        app.state.sites.http,
        10,
    )
    world.http.portal.call(other.load)
    assert other.current is None


def test_a_node_that_leaves_the_list_is_refused_at_once(world, a):
    a.poll()
    world.lists.publish({"node-b": CERTIFICATES["node-b"]})
    refresh(world)
    assert a.call("GET", "/site-list").status_code == 403


# Study documents, from the studies registry


def test_study_documents_pass_through_byte_for_byte(world, a):
    at = "/internal/v1/nodes/node-a" + VERSION
    answers = {
        VERSION: (at, json.dumps(study(), indent=3)),
        VERSION + "/joining": (at + "/joining", '{"draft": {},  "join_requests": []}'),
        VERSION + "/acceptances": (
            at + "/acceptances",
            json.dumps([{"acceptance": acceptance(sealed_tokens={}), "sealed_token": None}]),
        ),
        f"/workflows/{DIGEST}": (f"/internal/v1/nodes/node-a/workflows/{DIGEST}", '{"a":  1}'),
    }
    for path, (behind, body) in answers.items():
        assert a.call("GET", path).status_code == 404
        world.studies.answers["GET", behind] = (200, body.encode())
        answer = a.call("GET", path)
        assert (answer.status_code, answer.text) == (200, body)
        assert answer.headers["content-type"] == "application/json"


def test_the_documented_study_version_is_what_the_registry_serves():
    StudyVersion.model_validate(study())


def test_a_poll_lists_what_waits_at_the_registry_with_one_entry_per_version(world, a):
    waiting = {"kind": "study", "study_id": STUDY_ID, "version": 3, "digest": DIGEST}
    world.studies.answers["GET", "/internal/v1/nodes/node-a/pending"] = (
        200,
        {
            "pending_approvals": [waiting],
            "acceptances": [
                {"study_id": STUDY_ID, "version": version, "member": member}
                for version, member in ((3, "m-01"), (3, "m-03"), (2, "m-01"))
            ],
        },
    )
    polled = a.poll()
    assert polled["pending_approvals"] == [waiting]
    assert [entry["version"] for entry in polled["acceptances"]] == [3, 2]


@pytest.mark.parametrize(
    "answer", [b"not json", {}, {"pending_approvals": [{}], "acceptances": []}]
)
def test_a_list_from_the_registry_that_is_not_one_does_not_stop_the_jobs(world, a, answer):
    world.studies.answers["GET", "/internal/v1/nodes/node-a/pending"] = (200, answer)
    submitted(Researcher(world, ANA).submit("node-a"))
    polled = a.poll()
    assert polled["tasks"] and polled["pending_approvals"] == []


# Studies ended before their date

PROPOSER_KEY = {
    "x": "TDYkbDdmrN8dVGq-05tmyy1CFLOea4m90BTOCvQXY4U",
    "y": "8hTUUHdFFadsn3zjZnVv4MhH16nRo6f8GOisdK4ZzO0",
}
"""The public signing key of the proposer of the shared test vectors' study."""
MEMBER_KEY = {
    "x": "iUzxk6_veg35znRAG_lTLd9GmlHMrN1ps_B2wC19XXc",
    "y": "NpFEO-o1-zz1jc_fNGdcCuGSEKWjiELpwXV1Jtn2V5o",
}
"""The other member's, which did not sign the end."""
VECTOR_END = {
    "schema": "biochef.study-end.v1",
    "study_id": "sha256:cf60705b38cc6ff3b2be5edc530111985d72658472573986a8c8eba6fefa4e61",
    "version": 1,
    "ends_at": "2027-01-15T18:00:00Z",
    "at": "2027-01-15T18:00:00Z",
    "signature": {
        "alg": "ES256",
        "sig": "Ak0Hj76Aab2aWmTuAOp7WayD5sNKaApkCUl2OKlM9Esr2zpc"
        "--gbMS2QYwsaQPVldYNqYNrCmCXdluve2emIbQ",
    },
}
"""The study end of the shared test vectors, as the proposer signed it."""


def end(**changes):
    return {
        "schema": "biochef.study-end.v1",
        "study_id": STUDY_ID,
        "version": 3,
        "ends_at": "2026-12-01T09:30:00.000Z",
        "at": "2026-12-01T09:29:58.5+00:00",
        "signature": {"alg": "ES256", "key": None, "sig": SIGNATURE},
    } | changes


def pending(world, node, **listed):
    world.studies.answers["GET", f"/internal/v1/nodes/{node}/pending"] = (
        200,
        {"pending_approvals": [], "acceptances": []} | listed,
    )


def es256_valid(key, document):
    """What the node does with an end: the proposer's ES256 signature over its RFC 8785 form,
    without the signature."""
    public = ec.EllipticCurvePublicNumbers(
        *(int.from_bytes(base64.urlsafe_b64decode(key[c] + "="), "big") for c in "xy"),
        ec.SECP256R1(),
    ).public_key()
    raw = base64.urlsafe_b64decode(document["signature"]["sig"] + "==")
    signature = encode_dss_signature(int.from_bytes(raw[:32]), int.from_bytes(raw[32:]))
    unsigned = {k: v for k, v in document.items() if k != "signature"}
    try:
        public.verify(signature, rfc8785.dumps(unsigned), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def test_an_end_reaches_the_node_as_the_registry_gave_it_and_no_other_node(world, a):
    sent = end()
    pending(world, "node-a", ends=[sent])
    assert a.poll()["study_ends"] == [sent]
    assert Agent(world, "node-b").poll()["study_ends"] == []


def test_a_registry_without_ends_gives_none(world, a):
    assert a.poll()["study_ends"] == []


@pytest.mark.parametrize(
    "listed",
    [
        None,
        "an end",
        [None],
        [{}],
        [end(schema="biochef.study-draft.v1")],
        [end(study_id="b" * 64)],
        [end(version=0)],
        [end(version="3")],
        [end(ends_at="2026-12-01T09:30:00")],
        [end(signature={"alg": "ES256", "sig": "short"})],
    ],
)
def test_ends_that_are_not_ends_are_left_out(world, a, listed):
    waiting = {"kind": "study", "study_id": STUDY_ID, "version": 3, "digest": DIGEST}
    pending(world, "node-a", pending_approvals=[waiting], ends=listed)
    polled = a.poll()
    assert polled["study_ends"] == [] and polled["pending_approvals"] == [waiting]


def test_of_two_ends_the_node_gets_the_good_one_its_approvals_and_its_tasks(world, a, caplog):
    waiting = {"kind": "study", "study_id": STUDY_ID, "version": 3, "digest": DIGEST}
    good, bad = end(), end(study_id=DIGEST, by="the coordinator")
    pending(world, "node-a", pending_approvals=[waiting], ends=[bad, good])
    submitted(Researcher(world, ANA).submit("node-a"))
    polled = a.poll()
    assert polled["study_ends"] == [good]
    assert polled["pending_approvals"] == [waiting] and polled["tasks"]
    assert "an end that is not one" in caplog.text


def test_with_a_bad_list_from_the_registry_the_ends_still_come(world, a):
    sent = end()
    pending(world, "node-a", pending_approvals=[{}], ends=[sent])
    polled = a.poll()
    assert polled["study_ends"] == [sent] and polled["pending_approvals"] == []


@pytest.mark.parametrize("registry", ["down", "failing"])
def test_without_the_registry_tasks_and_cancels_go_on(world, a, monkeypatch, registry):
    ana = Researcher(world, ANA)
    canceled = submitted(ana.submit("node-a"))
    held = a.take()
    ana.call("POST", f"/jobs/{canceled}/cancel")
    submitted(ana.submit("node-a", request_id="rq_2"))
    if registry == "down":
        monkeypatch.setattr(
            app.state.studies.http, "_base_url", sites.httpx2.URL("https://localhost:1")
        )
    else:
        world.studies.answers["GET", "/internal/v1/nodes/node-a/pending"] = (500, b"")
    polled = a.poll(held)
    assert polled["control"] == [{"type": "cancel", "task_id": held["task_id"], "attempt": 1}]
    assert polled["tasks"] and polled["study_ends"] == []


def test_the_vector_end_reaches_the_node_and_its_signature_checks(world, a):
    pending(world, "node-a", ends=[VECTOR_END])
    (received,) = a.poll()["study_ends"]
    assert received == VECTOR_END
    assert es256_valid(PROPOSER_KEY, received)
    assert not es256_valid(MEMBER_KEY, received)
    assert not es256_valid(PROPOSER_KEY, received | {"ends_at": "2027-01-15T18:00:01Z"})


def approval(**changes):
    return {"decision_id": 1, "decision": node_decision(**changes), "signature": SIGNATURE}


def test_a_decision_reaches_the_registry_as_the_node_signed_it(world, a):
    world.studies.answers["POST", "/internal/v1/decisions"] = (204, b"")
    assert a.call("POST", "/approvals", approval()).status_code == 204
    assert world.studies.calls == [("POST", "/internal/v1/decisions", approval())]


@pytest.mark.parametrize(
    ("theirs", "ours"),
    [(404, 404), (409, 409), (422, 422), (400, 503), (401, 503), (500, 503), (503, 503)],
)
def test_a_node_hears_what_the_registry_said_of_its_decision(world, a, theirs, ours):
    world.studies.answers["POST", "/internal/v1/decisions"] = (theirs, {"detail": "why"})
    assert a.call("POST", "/approvals", approval()).status_code == ours


def test_a_node_sends_no_decision_for_another(world, a):
    assert a.call("POST", "/approvals", approval(node="node-b")).status_code == 422
    assert world.studies.calls == []


def test_without_the_registry_jobs_go_on_and_its_documents_say_try_again(world, a, monkeypatch):
    submitted(Researcher(world, ANA).submit("node-a"))
    monkeypatch.setattr(
        app.state.studies.http, "_base_url", sites.httpx2.URL("https://localhost:1")
    )
    assert a.take()
    answer = a.call("GET", VERSION)
    assert answer.status_code == 503 and answer.headers["retry-after"]
    assert a.call("POST", "/approvals", approval()).status_code == 503


# Who reads results


def shared(world, recipients="all_members", node="node-b"):
    """The registry's answers about a study whose members are ana, bruno and, only for its
    results, carla. Only this node is named by the version."""

    def person(login, key):
        token = sites_token(f"https://login.example/{'' if login != 'eve' else 'else'}", login)
        return {"ls_aai_id": login, "result_key": key, "binding_token": token}

    document = study(result_recipients=recipients)
    keys = [f"age1{name}" for name in ("ana", "bruno", "carla")]
    for member, key in zip(document["members"], keys, strict=True):
        member["result_key"] = key
    at = f"/internal/v1/nodes/{node}" + VERSION
    world.studies.answers["GET", at] = (200, document)
    world.studies.answers["GET", at + "/joining"] = (
        200,
        {
            "draft": {"proposer": person("ana", keys[0])},
            "join_requests": [
                person("bruno", keys[1]),
                person("carla", keys[2]),
                # Accepted once, and not in this version.
                person("dora", "age1dora"),
            ],
        },
    )


def sites_token(issuer, login):
    import jwt

    return jwt.encode({"iss": issuer, "sub": login}, "x" * 32, algorithm="HS256")


def test_every_member_reads_the_results_when_the_version_says_so(world):
    shared(world)
    job = submitted(Researcher(world, ANA).submit("node-a", "node-b"))
    for member in (BRUNO, CARLA):
        for path in ("", "/partials"):
            assert Researcher(world, member).call("GET", f"/jobs/{job}{path}").status_code == 200
        assert Researcher(world, member).call("POST", f"/jobs/{job}/cancel").status_code == 404
    outsiders = (
        "https://login.example/#dora",
        "https://login.example/#eve",
        "https://elsewhere.example/#bruno",
    )
    for outsider in outsiders:
        for path in ("", "/events", "/partials"):
            assert Researcher(world, outsider).call("GET", f"/jobs/{job}{path}").status_code == 404


def test_only_the_submitter_reads_them_when_the_version_says_so(world):
    shared(world, "submitter")
    job = submitted(Researcher(world, ANA).submit("node-b"))
    assert Researcher(world, BRUNO).call("GET", f"/jobs/{job}/partials").status_code == 404
    assert Researcher(world, ANA).call("GET", f"/jobs/{job}/partials").status_code == 200


def test_without_the_registry_only_the_submitter_reads(world, monkeypatch):
    shared(world)
    job = submitted(Researcher(world, ANA).submit("node-b"))
    monkeypatch.setattr(
        app.state.studies.http, "_base_url", sites.httpx2.URL("https://localhost:1")
    )
    assert Researcher(world, BRUNO).call("GET", f"/jobs/{job}/partials").status_code == 503
    assert Researcher(world, ANA).call("GET", f"/jobs/{job}/partials").status_code == 200


# The edge


def preflight(world, path, origin="https://editor.example"):
    return world.http.options(
        path,
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )


def test_the_editor_may_call_the_researcher_api_from_the_browser(world):
    answer = preflight(world, f"/api/v1/studies/{STUDY_ID}/jobs")
    assert answer.status_code == 200
    assert answer.headers["access-control-allow-origin"] == "https://editor.example"
    assert "access-control-allow-credentials" not in answer.headers
    answer = world.http.get("/api/v1/sites", headers={"Origin": "https://editor.example"})
    assert answer.headers["access-control-allow-origin"] == "https://editor.example"


def test_no_other_page_and_no_other_api_may_be_called_from_a_browser(world):
    other = preflight(world, "/api/v1/sites", "https://other.example")
    agent = preflight(world, "/api/agent/v1/poll")
    for answer in (other, agent):
        assert "access-control-allow-origin" not in answer.headers


def test_several_instances_can_migrate_at_once(database):
    import asyncio

    from coordinator import db

    with ThreadPoolExecutor(3) as pool:
        list(pool.map(lambda _: asyncio.run(db.migrate(database)), range(3)))


def test_openapi_json_describes_the_api_this_app_serves():
    # Regenerate it with: uv run python -m coordinator.openapi
    committed = (Path(__file__).parents[1] / "openapi.json").read_text()
    assert json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n" == committed
