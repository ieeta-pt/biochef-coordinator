"""A job's life, from its submission to its results, through both APIs."""

import base64
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor

import pytest
import rfc8785
from sqlalchemy import text

from coordinator import jobs
from coordinator.main import app
from tests.documents import (
    CERTIFICATES,
    SEALED,
    SEALED_DIGEST,
    SIGNATURE,
    STUDY_ID,
    request_refusal,
    statement,
    task,
)

ANA, BRUNO = "https://login.example/#ana", "https://login.example/#bruno"
CIPHERTEXT = b"age-encryption.org/v1 of a result"
ACCEPTED = {"verdict": "accepted"}


class Researcher:
    """The editor's side, as one member."""

    def __init__(self, world, member):
        self.world, self.headers = world, {"X-Member": member}

    def call(self, method, path, body=None):
        return self.world.http.request(method, f"/api/v1{path}", json=body, headers=self.headers)

    def submit(self, *nodes, request_id="rq_1", study_id=STUDY_ID, **fields):
        requests = [task(node, request_id=request_id, **fields) for node in nodes]
        if "token_digest" in fields:
            for request in requests:
                request["sealed_token"] = {"enc": "age-x25519", "ciphertext": SEALED}
        body = {"request_id": request_id, "tasks": requests}
        return self.call("POST", f"/studies/{study_id}/jobs", body)

    def job(self, job_id):
        answer = self.call("GET", f"/jobs/{job_id}")
        assert answer.status_code == 200, answer.text
        return answer.json()

    def state(self, job_id, node="node-a"):
        found = next(t for t in self.job(job_id)["tasks"] if t["node"] == node)
        return found["state"], found.get("reason")


class Agent:
    """One node's agent, which lists in each poll what it holds."""

    def __init__(self, world, node):
        self.world, self.node = world, node
        self.headers = {"BioChef-Node-Certificate": CERTIFICATES[node]}

    def call(self, method, path, body=None, **options):
        headers = self.headers | options.pop("headers", {})
        return self.world.http.request(
            method, f"/api/agent/v1{path}", json=body, headers=headers, **options
        )

    def poll(self, *held, state="running", free=4, accepting=True, agent_state="alive"):
        active = [{k: t[k] for k in ("task_id", "attempt", "lease_id")} for t in held]
        answer = self.call(
            "POST",
            "/poll",
            {
                "api_version": "1",
                "agent": {
                    "version": "0.1.0",
                    "profile": "tre",
                    "runner": "apptainer",
                    "signing_mode": "strict",
                    "state": agent_state,
                },
                "site_list_version": 1,
                "capacity": {"slots_total": 4, "slots_free": free, "accepting": accepting},
                "active": [entry | {"state": state} for entry in active],
            },
        )
        assert answer.status_code == 200, answer.text
        return answer.json()

    def on(self, held, what, body=None, method="POST", **options):
        path = f"/tasks/{held['task_id']}/attempts/{held['attempt']}/{what}"
        return self.call(method, path, body, **options)

    def take(self):
        """The one task waiting, accepted."""
        (held,) = self.poll()["tasks"]
        assert self.on(held, "decision", ACCEPTED).status_code == 204
        return held

    def upload(self, held, data=CIPHERTEXT, digest=None):
        digest = digest or base64.b64encode(hashlib.sha256(data).digest()).decode()
        headers = {
            "Content-Digest": f"sha-256=:{digest}:",
            "Content-Type": "application/octet-stream",
        }
        return self.on(held, "partial", method="PUT", content=data, headers=headers)

    def signed(self, held, decision="released", data=CIPHERTEXT, **predicate):
        request = held["job_request"]
        named = {k: request[k] for k in ("request_id", "study_id", "study_version")}
        named |= {k: request[k] for k in ("study_digest", "workflow_digest", "node")}
        named |= {"task_id": held["task_id"], "attempt": held["attempt"]}
        if decision == "released":
            named["ciphertext_digest"] = "sha256:" + hashlib.sha256(data).hexdigest()
            named["ciphertext_size"] = len(data)
        return {"statement": statement(decision, **named | predicate), "signature": SIGNATURE}

    def deliver(self, held):
        assert self.upload(held).status_code == 204
        answer = self.on(held, "commit", self.signed(held))
        assert answer.status_code == 200, answer.text


@pytest.fixture
def ana(world):
    return Researcher(world, ANA)


@pytest.fixture
def bruno(world):
    return Researcher(world, BRUNO)


@pytest.fixture
def a(world):
    return Agent(world, "node-a")


@pytest.fixture
def b(world):
    return Agent(world, "node-b")


def submitted(answer):
    assert answer.status_code == 201, answer.text
    return answer.json()["job_id"]


def rows(world, query):
    async def run():
        async with app.state.engine.connect() as connection:
            return (await connection.execute(text(query))).all()

    return world.http.portal.call(run)


def sweep(world):
    async def run():
        async with app.state.sessions.begin() as session:
            return await jobs.sweep(session, app.state.sites.current, app.state.settings)

    return world.http.portal.call(run)


# From submission to results


def test_a_job_runs_on_two_nodes_and_its_submitter_gets_both_results(ana, a, b):
    job = submitted(ana.submit("node-a", "node-b"))
    assert {t["state"] for t in ana.job(job)["tasks"]} == {"queued"}
    for node in (a, b):
        (held,) = node.poll()["tasks"]
        assert held["job_request"]["node"] == node.node
        assert ana.state(job, node.node) == ("leased", None)
        assert node.on(held, "decision", ACCEPTED).status_code == 204
        assert ana.state(job, node.node) == ("running", None)
        (lease,) = node.poll(held, state="barrier_1")["leases"]
        assert lease["valid"] and lease["lease_id"] == held["lease_id"]
        assert ana.state(job, node.node) == ("barrier_1", None)
        node.deliver(held)
        assert ana.state(job, node.node) == ("partial_delivered", None)
    assert ana.job(job)["state"] == "complete"
    partials = ana.call("GET", f"/jobs/{job}/partials").json()
    assert [p["node"] for p in partials] == ["node-a", "node-b"]
    assert all(base64.b64decode(p["ciphertext"]) == CIPHERTEXT for p in partials)


def test_what_a_member_signed_reaches_the_node_byte_for_byte(ana, a):
    sent = task("node-a", not_after="2099-12-01T00:00:00.000+00:00", token_digest=SEALED_DIGEST)
    sent["sealed_token"] = {"enc": "age-x25519", "ciphertext": SEALED}
    submitted(
        ana.call("POST", f"/studies/{STUDY_ID}/jobs", {"request_id": "rq_1", "tasks": [sent]})
    )
    (held,) = a.poll()["tasks"]
    arrived = {key: held[key] for key in sent}
    assert rfc8785.dumps(arrived) == rfc8785.dumps(sent)


@pytest.mark.parametrize("decision", ["released", "withheld"])
def test_a_statement_comes_back_byte_for_byte_as_the_node_signed_it(ana, a, decision):
    job = submitted(ana.submit("node-a"))
    held = a.take()
    if decision == "released":
        a.upload(held)
    sent = a.signed(held, decision)
    answer = a.on(held, "commit", sent)
    assert answer.status_code == 200, answer.text
    (partial,) = ana.call("GET", f"/jobs/{job}/partials").json()
    for got in (answer.json(), partial):
        assert rfc8785.dumps(got["statement"]) == rfc8785.dumps(sent["statement"])
    assert ("ciphertext" in partial) == (decision == "released")
    expected = ("partial_delivered", "complete")
    if decision == "withheld":
        expected = ("withheld", "incomplete")
    assert (ana.state(job)[0], ana.job(job)["state"]) == expected


def test_a_refusal_reaches_the_member_as_the_node_signed_it(ana, a):
    job = submitted(ana.submit("node-a", token_digest=SEALED_DIGEST))
    (held,) = a.poll()["tasks"]
    refusal = {"decision_id": 4, "decision": request_refusal(), "signature": SIGNATURE}
    body = {"verdict": "refused", "refusal": refusal}
    assert a.on(held, "decision", body).status_code == 204
    (found,) = ana.job(job)["tasks"]
    assert found["state"] == "refused" and found["refusal"] == refusal
    assert ana.job(job)["state"] == "incomplete"
    # The same verdict again changes nothing; another one is refused.
    assert a.on(held, "decision", body).status_code == 204
    assert a.on(held, "decision", ACCEPTED).status_code == 409


@pytest.mark.parametrize("wrong", [{"node": "node-b"}, {"subject_id": "rq_2"}])
def test_a_refusal_about_something_else_is_not_taken(ana, a, wrong):
    submitted(ana.submit("node-a"))
    (held,) = a.poll()["tasks"]
    refusal = {"decision_id": 4, "decision": request_refusal(**wrong), "signature": SIGNATURE}
    answer = a.on(held, "decision", {"verdict": "refused", "refusal": refusal})
    assert answer.status_code == 422


def test_a_failed_run_is_said_at_once_with_its_reason(ana, a):
    job = submitted(ana.submit("node-a"))
    held = a.take()
    said = {"seq": 1, "at": "2026-11-26T10:00:00Z", "state": "failed", "reason": "executor_error"}
    assert a.on(held, "events", said).status_code == 204
    assert ana.state(job) == ("failed", "executor_error")
    # Its answer got lost: the node lists the task once more, and says it again.
    (lease,) = a.poll(held, state="failed")["leases"]
    assert lease["valid"]
    assert a.on(held, "events", said).status_code == 204


def test_an_event_that_is_not_newer_changes_nothing(ana, a):
    job = submitted(ana.submit("node-a"))
    held = a.take()
    at = "2026-11-26T10:00:00Z"
    a.on(held, "events", {"seq": 2, "at": at, "state": "barrier_1"})
    a.on(held, "events", {"seq": 1, "at": at, "state": "running"})
    assert ana.state(job) == ("barrier_1", None)


def test_the_job_events_are_its_states_until_it_ends(world, ana, a):
    job = submitted(ana.submit("node-a"))
    a.deliver(a.take())
    answer = ana.call("GET", f"/jobs/{job}/events")
    assert answer.headers["content-type"].startswith("text/event-stream")
    states = [json.loads(x[5:]) for x in answer.text.splitlines() if x.startswith("data:")]
    assert states == [ana.job(job)] and states[-1]["state"] == "complete"


def test_the_job_events_follow_a_job_that_runs(world, ana, a):
    job = submitted(ana.submit("node-a"))
    with ThreadPoolExecutor() as pool:
        stream = pool.submit(ana.call, "GET", f"/jobs/{job}/events")
        held = a.take()
        while not stream.done() and ana.job(job)["state"] == "running":
            a.deliver(held)
        lines = stream.result(timeout=20).text.splitlines()
    states = [json.loads(line[5:])["state"] for line in lines if line.startswith("data:")]
    assert states[-1] == "complete" and set(states[:-1]) <= {"running"}


# Submitting


def test_the_same_submission_again_is_the_same_job(ana, a):
    first = submitted(ana.submit("node-a", "node-b"))
    held = a.take()
    assert submitted(ana.submit("node-b", "node-a")) == first
    assert a.poll(held)["tasks"] == []


def test_another_submission_under_the_same_request_id_is_refused(ana, bruno):
    submitted(ana.submit("node-a"))
    assert ana.submit("node-a", datasets=["other"]).status_code == 409
    assert ana.submit("node-a", "node-b").status_code == 409
    assert bruno.submit("node-a").status_code == 409


def test_identical_submissions_that_arrive_together_make_one_job(world, ana):
    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(lambda _: ana.submit("node-a", "node-b"), range(8)))
    assert len({submitted(answer) for answer in answers}) == 1
    assert rows(world, "SELECT count(*) FROM tasks") == [(2,)]


def test_different_submissions_that_arrive_together_make_one_job(world, ana):
    with ThreadPoolExecutor(8) as pool:
        answers = list(
            pool.map(lambda i: ana.submit("node-a", datasets=[f"d{i}"]).status_code, range(8))
        )
    assert sorted(answers) == [201] + [409] * 7


def test_a_refused_submission_leaves_its_request_id_free(ana):
    assert ana.submit("node-a", not_after="2020-01-01T00:00:00Z").status_code == 422
    submitted(ana.submit("node-a"))


def test_a_submission_names_the_study_of_its_path(ana):
    assert ana.submit("node-a", study_id="sha256:" + "c" * 64).status_code == 422


@pytest.mark.parametrize("request_id", ["", "rq 1", "rq/1", "r" * 129, "rq\u0000"])
def test_a_request_id_a_node_could_not_keep_is_refused(ana, request_id):
    assert ana.submit("node-a", request_id=request_id).status_code == 422


@pytest.mark.parametrize("node", ["", "node\u0000", "n" * 65])
def test_a_node_name_that_could_not_be_one_is_refused(ana, node):
    assert ana.submit(node).status_code == 422


def test_anyone_logged_in_may_queue_and_the_node_decides(bruno, a):
    """The question of the PR: nothing here looks at the study."""
    submitted(bruno.submit("node-a", member="nobody"))
    assert a.poll()["tasks"]


def test_a_task_for_a_node_that_is_not_on_the_site_list_fails_at_once(ana):
    job = submitted(ana.submit("node-a", "node-z"))
    assert ana.state(job, "node-z") == ("failed", "not_on_site_list")
    assert ana.state(job, "node-a") == ("queued", None)


def test_a_task_of_a_node_that_leaves_the_site_list_fails(world, ana, a, b):
    job = submitted(ana.submit("node-a", "node-b"))
    b.take()
    world.lists.publish({"node-a": CERTIFICATES["node-a"]})
    world.http.portal.call(app.state.sites.refresh)
    sweep(world)
    assert ana.state(job, "node-b") == ("failed", "not_on_site_list")
    assert ana.state(job, "node-a") == ("queued", None)


def test_a_body_larger_than_the_limit_is_refused_however_it_arrives(world, ana):
    piece = b"[" * (1024 * 1024)
    for content in (piece * 9, (piece for _ in range(9))):
        answer = world.http.post(
            f"/api/v1/studies/{STUDY_ID}/jobs",
            content=content,
            headers={"Content-Type": "application/json"},
        )
        assert answer.status_code == 413, answer.text


def test_an_invalid_request_is_a_problem_that_does_not_echo_its_input(world):
    token = {"enc": "age-x25519", "ciphertext": "eyJ-do-not-echo-me"}
    body = {"request_id": "rq_1", "tasks": [{"sealed_token": token, "extra": "eyJ-nor-me"}]}
    answer = world.http.post(f"/api/v1/studies/{STUDY_ID}/jobs", json=body)
    assert answer.status_code == 422
    assert answer.headers["content-type"] == "application/problem+json"
    assert "do-not-echo-me" not in answer.text and "nor-me" not in answer.text


# Handing out


def test_a_node_gets_only_what_it_has_room_for_oldest_first(world, ana, a):
    for number in range(3):
        submitted(ana.submit("node-a", request_id=f"rq_{number}"))
        world.clock.pass_(seconds=1)
    assert a.poll(free=0)["tasks"] == []
    assert a.poll(free=4, accepting=False)["tasks"] == []
    got = a.poll(free=2)["tasks"]
    assert [t["job_request"]["request_id"] for t in got] == ["rq_0", "rq_1"]
    assert [t["job_request"]["request_id"] for t in a.poll(*got, free=1)["tasks"]] == ["rq_2"]


def test_an_answer_never_grows_past_what_an_agent_reads(world, ana, a):
    largest = "A" * 1_048_576
    for number in range(6):
        request = task("node-a", request_id=f"rq_{number}")
        request["payload"]["ciphertext"] = largest
        body = {"request_id": f"rq_{number}", "tasks": [request]}
        submitted(ana.call("POST", f"/studies/{STUDY_ID}/jobs", body))
    first = a.poll(free=16)["tasks"]
    assert len(first) == 3
    assert len(a.poll(*first, free=16)["tasks"]) == 3


def test_polls_that_arrive_together_hand_each_task_out_under_one_lease(world, ana, a):
    for number in range(4):
        submitted(ana.submit("node-a", request_id=f"rq_{number}"))
    with ThreadPoolExecutor(6) as pool:
        answers = list(pool.map(lambda _: a.poll(free=2)["tasks"], range(6)))
    leases = {}
    for held in (t for answer in answers for t in answer):
        leases.setdefault(held["task_id"], set()).add(held["lease_id"])
    assert leases and all(len(found) == 1 for found in leases.values())


def test_each_node_sees_only_its_own_work(ana, a, b):
    job = submitted(ana.submit("node-a"))
    held = a.take()
    assert b.poll()["tasks"] == []
    (lease,) = b.poll(held)["leases"]
    assert lease["valid"] is False
    for what, body in (
        ("decision", ACCEPTED),
        ("events", {"seq": 1, "at": "2026-11-26T10:00:00Z", "state": "canceled"}),
        ("commit", a.signed(held, "withheld")),
    ):
        assert b.on(held, what, body).status_code == 404
    assert b.upload(held).status_code == 404
    assert ana.state(job) == ("running", None)


# Lost contact


def test_a_task_waits_for_a_node_that_is_offline_until_it_lapses(world, ana, a):
    job = submitted(ana.submit("node-a", not_after="2099-01-01T00:00:00Z"))
    world.clock.pass_(days=30)
    sweep(world)
    assert len(a.poll()["tasks"]) == 1
    other = submitted(ana.submit("node-b", request_id="rq_2", not_after="2099-01-01T00:00:00Z"))
    world.clock.pass_(days=30 * 365 * 3)
    sweep(world)
    assert ana.state(other, "node-b") == ("failed", "expired")
    assert ana.state(job)[0] == "leased"


def test_a_running_task_survives_an_outage_of_any_length(world, ana, a):
    """The coordinator, the node or the way between them was down for a week."""
    job = submitted(ana.submit("node-a", token_digest=SEALED_DIGEST))
    held = a.take()
    world.clock.pass_(days=7)
    sweep(world)
    assert ana.state(job) == ("running", None)
    (lease,) = a.poll(held, state="barrier_1")["leases"]
    assert lease["valid"]
    a.deliver(held)
    assert ana.job(job)["state"] == "complete"


def test_a_result_is_taken_before_the_first_poll_after_an_outage(world, ana, a):
    job = submitted(ana.submit("node-a"))
    held = a.take()
    world.clock.pass_(days=7)
    a.deliver(held)
    assert ana.job(job)["state"] == "complete"


def test_a_late_verdict_and_a_result_before_it_are_taken(world, ana, a):
    job = submitted(ana.submit("node-a"))
    (held,) = a.poll()["tasks"]
    world.clock.pass_(days=1)
    a.poll(held, state="running")
    assert ana.state(job) == ("leased", None)
    a.deliver(held)
    assert a.on(held, "decision", ACCEPTED).status_code == 204
    assert ana.job(job)["state"] == "complete"


def test_a_task_whose_delivery_got_lost_is_handed_out_again_as_the_same_attempt(ana, a):
    job = submitted(ana.submit("node-a"))
    (lost,) = a.poll()["tasks"]
    (again,) = a.poll()["tasks"]
    assert again == lost
    assert a.on(again, "decision", ACCEPTED).status_code == 204
    assert ana.state(job) == ("running", None)


def test_a_task_that_never_arrives_is_not_handed_out_for_ever(world, ana, a):
    world.settings.max_deliveries = 3
    job = submitted(ana.submit("node-a"))
    assert [len(a.poll()["tasks"]) for _ in range(4)] == [1, 1, 1, 0]
    assert ana.state(job) == ("failed", "not_delivered")


def test_a_task_that_lapsed_before_it_arrived_is_not_handed_out_again(world, ana, a):
    job = submitted(ana.submit("node-a", not_after="2099-01-01T00:00:00Z"))
    a.poll()
    world.clock.pass_(days=100 * 365)
    assert a.poll()["tasks"] == []
    assert ana.state(job) == ("failed", "expired")


def test_a_task_the_node_accepted_and_lost_fails_and_is_not_run_again(ana, a):
    job = submitted(ana.submit("node-a"))
    held = a.take()
    a.poll()
    a.poll()
    assert ana.state(job) == ("running", None)
    assert a.poll()["tasks"] == []
    assert ana.state(job) == ("failed", "lost_by_node")
    assert a.poll()["tasks"] == []
    # If the node finds it after all, it is told to stop, and its result is not taken.
    (lease,) = a.poll(held)["leases"]
    assert lease["valid"] is False
    assert a.upload(held).status_code == 404
    submitted(ana.submit("node-a", request_id="rq_2"))


def test_only_polls_in_a_row_without_the_task_count(ana, a):
    job = submitted(ana.submit("node-a"))
    held = a.take()
    for _ in range(3):
        a.poll()
        a.poll()
        a.poll(held)
    assert ana.state(job) == ("running", None)


def test_a_result_whose_answer_got_lost_is_sent_again(ana, a):
    job = submitted(ana.submit("node-a"))
    held = a.take()
    a.deliver(held)
    (lease,) = a.poll(held, state="barrier_1")["leases"]
    assert lease["valid"]
    a.deliver(held)
    assert len(ana.call("GET", f"/jobs/{job}/partials").json()) == 1


def test_a_task_nobody_knows_is_told_to_stop(a):
    unknown = {"task_id": "tk_none", "attempt": 1, "lease_id": "ls_none"}
    assert a.poll(unknown)["leases"][0]["valid"] is False
    assert a.on(unknown, "decision", ACCEPTED).status_code == 404


# Results


def test_a_commit_needs_the_bytes_it_names(ana, a):
    submitted(ana.submit("node-a"))
    held = a.take()
    assert a.on(held, "commit", a.signed(held)).status_code == 409
    a.upload(held)
    assert a.on(held, "commit", a.signed(held, data=b"others")).status_code == 409
    short = a.signed(held, ciphertext_size=1)
    assert a.on(held, "commit", short).status_code == 409
    assert a.on(held, "commit", a.signed(held)).status_code == 200


@pytest.mark.parametrize(
    "wrong",
    [{"request_id": "rq_2"}, {"node": "node-b"}, {"study_version": 4}, {"task_id": "tk_2"}],
    ids=lambda wrong: next(iter(wrong)),
)
def test_a_statement_about_another_task_is_refused(ana, a, wrong):
    submitted(ana.submit("node-a"))
    held = a.take()
    a.upload(held)
    assert a.on(held, "commit", a.signed(held, **wrong)).status_code == 422


def test_other_bytes_after_an_upload_are_refused_and_the_same_are_not(ana, a):
    submitted(ana.submit("node-a"))
    held = a.take()
    assert a.upload(held).status_code == 204
    assert a.upload(held).status_code == 204
    assert a.upload(held, b"others").status_code == 409


def test_an_upload_is_what_its_digest_names(ana, a):
    submitted(ana.submit("node-a"))
    held = a.take()
    wrong = base64.b64encode(hashlib.sha256(b"others").digest()).decode()
    assert a.upload(held, digest=wrong).status_code == 400
    assert a.on(held, "partial", method="PUT", content=CIPHERTEXT).status_code == 422


def test_a_result_withheld_after_its_upload_leaves_no_files(world, ana, a):
    job = submitted(ana.submit("node-a"))
    held = a.take()
    a.upload(held)
    assert a.on(held, "commit", a.signed(held, "withheld")).status_code == 200
    assert ana.state(job) == ("withheld", None)
    assert rows(world, "SELECT ciphertext, ciphertext_digest FROM partials") == [(None, None)]


def test_a_result_too_large_ends_the_task_and_says_so(world, ana, a):
    world.settings.max_partial_bytes = 10
    job = submitted(ana.submit("node-a"))
    held = a.take()
    assert a.upload(held).status_code == 422
    assert ana.state(job) == ("failed", "result_too_large")


def test_nobody_else_reads_a_job(world, ana, bruno, a):
    job = submitted(ana.submit("node-a"))
    a.deliver(a.take())
    for path in ("", "/events", "/partials"):
        assert bruno.call("GET", f"/jobs/{job}{path}").status_code == 404
        assert ana.call("GET", f"/jobs/j_none{path}").status_code == 404
    assert bruno.call("POST", f"/jobs/{job}/cancel").status_code == 404


# Canceling


def test_a_job_is_canceled_in_the_queue_and_on_the_nodes(ana, a, b):
    job = submitted(ana.submit("node-a", "node-b"))
    held = a.take()
    answer = ana.call("POST", f"/jobs/{job}/cancel")
    assert answer.status_code == 202 and answer.json()["state"] == "canceled"
    assert b.poll()["tasks"] == []
    told = a.poll(held)
    assert told["control"] == [{"type": "cancel", "task_id": held["task_id"], "attempt": 1}]
    assert told["leases"] == []
    assert a.poll()["control"] == []


def test_a_canceled_attempt_delivers_nothing(ana, a):
    job = submitted(ana.submit("node-a"))
    held = a.take()
    ana.call("POST", f"/jobs/{job}/cancel")
    assert a.upload(held).status_code == 409
    assert a.on(held, "commit", a.signed(held, "withheld")).status_code == 409
    assert a.on(held, "decision", ACCEPTED).status_code == 404
    assert ana.call("GET", f"/jobs/{job}/partials").json() == []


def test_what_was_delivered_before_a_cancel_stays(ana, a):
    job = submitted(ana.submit("node-a", "node-b"))
    a.deliver(a.take())
    ana.call("POST", f"/jobs/{job}/cancel")
    assert ana.state(job, "node-a") == ("partial_delivered", None)
    assert ana.state(job, "node-b") == ("canceled", None)
    assert len(ana.call("GET", f"/jobs/{job}/partials").json()) == 1


def test_a_cancel_after_the_end_changes_nothing(ana, a):
    job = submitted(ana.submit("node-a"))
    a.deliver(a.take())
    assert ana.call("POST", f"/jobs/{job}/cancel").json()["state"] == "complete"


# What is kept


def test_a_sealed_token_goes_when_its_task_ends(world, ana, a):
    submitted(ana.submit("node-a", "node-b", token_digest=SEALED_DIGEST))
    held = a.take()
    tokens = "SELECT count(*) FROM tasks WHERE sealed_token IS NOT NULL"
    assert rows(world, tokens) == [(2,)]
    a.deliver(held)
    assert rows(world, tokens) == [(1,)]


def test_a_sealed_token_goes_when_its_request_lapses(world, ana, a):
    job = submitted(
        ana.submit("node-a", token_digest=SEALED_DIGEST, not_after="2099-01-01T00:00:00Z")
    )
    held = a.take()
    world.clock.pass_(days=100 * 365)
    sweep(world)
    assert rows(world, "SELECT sealed_token FROM tasks") == [(None,)]
    assert ana.state(job) == ("running", None)
    a.deliver(held)


def test_an_ended_job_is_deleted_after_a_while_with_its_results(world, ana, a):
    done = submitted(ana.submit("node-a"))
    a.deliver(a.take())
    going = submitted(ana.submit("node-b", request_id="rq_2"))
    world.clock.pass_(days=29)
    assert sweep(world) == 0
    world.clock.pass_(days=2)
    assert sweep(world) == 1
    assert ana.call("GET", f"/jobs/{done}").status_code == 404
    assert rows(world, "SELECT count(*) FROM partials") == [(0,)]
    assert ana.state(going, "node-b") == ("queued", None)


# Nodes


def test_sites_says_how_each_node_is(world, ana, a, b):
    submitted(ana.submit("node-a", "node-b"))
    a.poll(free=0)
    b.poll(free=0, agent_state="error")

    def sites():
        return {
            s["node"]: (s["status"], s["queue_length"]) for s in ana.call("GET", "/sites").json()
        }

    assert sites() == {"node-a": ("online", 1), "node-b": ("degraded", 1)}
    world.clock.pass_(minutes=2)
    b.poll()
    assert sites() == {"node-a": ("offline", 1), "node-b": ("online", 0)}
