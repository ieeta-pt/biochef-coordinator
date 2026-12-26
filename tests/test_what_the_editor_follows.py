"""What the editor shows of a job: the member's own jobs in a study, the step each run is
on, and why a result was withheld."""

import json
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
import rfc8785

from tests.documents import STUDY_ID
from tests.test_jobs import ANA, BRUNO, a, ana, bruno, submitted  # noqa: F401

OTHER_STUDY = "sha256:" + "c" * 64


def jobs_of(world, member, study_id=STUDY_ID, **params):
    return world.http.get(
        f"/api/v1/studies/{study_id}/jobs", params=params, headers={"X-Member": member}
    )


def step(number, of=3, since="2026-12-26T10:00:00Z"):
    return {"number": number, "of": of, "since": since}


def poll(agent, held, state="running", **active):
    """A poll that lists one task, with what else the agent says of it."""
    entry = {k: held[k] for k in ("task_id", "attempt", "lease_id")} | {"state": state}
    body = {
        "api_version": "1",
        "agent": {
            "version": "0.1.0",
            "profile": "tre",
            "runner": "apptainer",
            "signing_mode": "strict",
            "state": "running",
        },
        "site_list_version": 1,
        "capacity": {"slots_total": 4, "slots_free": 3, "accepting": True},
        "active": [entry | active],
    }
    return agent.call("POST", "/poll", body)


def task_of(ana, job):  # noqa: F811
    (found,) = ana.job(job)["tasks"]
    return found


def stepped(ana, job):  # noqa: F811
    found = task_of(ana, job).get("step")
    return found and (found["number"], found["of"])


# The list


def test_the_list_has_only_my_jobs_newest_first(world, ana, bruno, a):  # noqa: F811
    mine = []
    for number in range(3):
        mine.append(submitted(ana.submit("node-a", request_id=f"rq_{number}")))
        world.clock.pass_(seconds=1)
        if number == 0:
            a.take()
    submitted(bruno.submit("node-a", request_id="rq_theirs"))
    listed = jobs_of(world, ANA)
    assert listed.status_code == 200, listed.text
    assert [job["job_id"] for job in listed.json()] == mine[::-1]
    assert listed.json() == [ana.job(job) for job in mine[::-1]]
    assert [job["tasks"][0]["state"] for job in listed.json()] == ["queued", "queued", "running"]
    assert [job["request_id"] for job in jobs_of(world, BRUNO).json()] == ["rq_theirs"]


def test_limit_and_before_read_further_back(world, ana):  # noqa: F811
    mine = []
    for number in range(3):
        mine.append(submitted(ana.submit("node-a", request_id=f"rq_{number}")))
        world.clock.pass_(seconds=1)
    first = jobs_of(world, ANA, limit=2).json()
    assert [job["job_id"] for job in first] == [mine[2], mine[1]]
    rest = jobs_of(world, ANA, limit=2, before=first[-1]["submitted_at"]).json()
    assert [job["job_id"] for job in rest] == [mine[0]]


def test_a_study_with_no_job_of_mine_is_an_empty_list(world, ana):  # noqa: F811
    submitted(ana.submit("node-a"))
    assert jobs_of(world, ANA, study_id=OTHER_STUDY).json() == []
    assert jobs_of(world, BRUNO).json() == []


@pytest.mark.parametrize(
    "params", [{"limit": 0}, {"limit": 101}, {"before": "2026-12-26T10:00:00"}]
)
def test_a_list_asked_for_outside_its_bounds_is_refused(world, params):
    assert jobs_of(world, ANA, **params).status_code == 422


# The step


def test_the_step_goes_up_with_the_polls_and_stays_where_it_failed(ana, a):  # noqa: F811
    job = submitted(ana.submit("node-a"))
    held = a.take()
    assert "step" not in task_of(ana, job)
    poll(a, held, step=step(1, since="2026-12-26T10:00:00Z"))
    assert stepped(ana, job) == (1, 3)
    poll(a, held, step=step(2, since="2026-12-26T10:05:00Z"))
    assert task_of(ana, job)["step"] == {"number": 2, "of": 3, "since": "2026-12-26T10:05:00Z"}
    failed = {"seq": 1, "at": "2026-12-26T10:09:00Z", "state": "failed"}
    failed |= {"reason": "executor_error", "step": step(3, since="2026-12-26T10:08:00Z")}
    assert a.on(held, "events", failed).status_code == 204
    assert (task_of(ana, job)["state"], stepped(ana, job)) == ("failed", (3, 3))
    poll(a, held, state="failed")
    assert stepped(ana, job) == (3, 3)


def test_a_late_poll_with_an_earlier_step_does_not_go_back(ana, a):  # noqa: F811
    job = submitted(ana.submit("node-a"))
    held = a.take()
    poll(a, held, step=step(2, since="2026-12-26T10:05:00Z"))
    poll(a, held, step=step(1, since="2026-12-26T10:00:00Z"))
    assert stepped(ana, job) == (2, 3)
    event = {"seq": 1, "at": "2026-12-26T10:06:00Z", "state": "running"}
    a.on(held, "events", event | {"step": step(1, since="2026-12-26T10:01:00Z")})
    assert stepped(ana, job) == (2, 3)


def test_a_step_that_began_before_the_one_held_still_follows_it(ana, a):  # noqa: F811
    """Steps can run at the same time: step 3 began first, and step 2 finished after."""
    job = submitted(ana.submit("node-a"))
    held = a.take()
    poll(a, held, step=step(2, since="2026-12-26T10:05:00Z"))
    poll(a, held, step=step(3, since="2026-12-26T10:01:00Z"))
    assert task_of(ana, job)["step"] == step(3, since="2026-12-26T10:01:00Z")


@pytest.mark.parametrize("number", [1, 3])
def test_the_step_that_failed_is_the_one_that_stays(ana, a, number):  # noqa: F811
    job = submitted(ana.submit("node-a"))
    held = a.take()
    poll(a, held, step=step(2, since="2026-12-26T10:05:00Z"))
    failed = {"seq": 1, "at": "2026-12-26T10:09:00Z", "state": "failed"}
    failed |= {"reason": "executor_error", "step": step(number, since="2026-12-26T10:01:00Z")}
    assert a.on(held, "events", failed).status_code == 204
    assert stepped(ana, job) == (number, 3)


def test_the_last_step_stays_at_the_barrier_and_once_delivered(ana, a):  # noqa: F811
    job = submitted(ana.submit("node-a"))
    held = a.take()
    poll(a, held, step=step(3))
    poll(a, held, state="barrier_1")
    assert (task_of(ana, job)["state"], stepped(ana, job)) == ("barrier_1", (3, 3))
    a.deliver(held)
    assert (task_of(ana, job)["state"], stepped(ana, job)) == ("partial_delivered", (3, 3))


def test_a_step_before_the_task_is_accepted_is_not_kept(ana, a):  # noqa: F811
    job = submitted(ana.submit("node-a"))
    (held,) = a.poll()["tasks"]
    poll(a, held, step=step(1))
    assert "step" not in task_of(ana, job)


@pytest.mark.parametrize(
    "wrong",
    [
        step(4, of=3),
        step(0),
        step(1, of=1001),
        step(1, since="2026-12-26T10:00:00"),
        {"number": 1, "of": 3},
    ],
)
def test_a_step_that_could_not_be_one_is_refused(ana, a, wrong):  # noqa: F811
    job = submitted(ana.submit("node-a"))
    held = a.take()
    assert poll(a, held, step=wrong).status_code == 422
    event = {"seq": 1, "at": "2026-12-26T10:00:00Z", "state": "running", "step": wrong}
    assert a.on(held, "events", event).status_code == 422
    assert "step" not in task_of(ana, job)


def test_an_agent_that_never_says_a_step_goes_through_the_whole_life(ana, a):  # noqa: F811
    job = submitted(ana.submit("node-a"))
    held = a.take()
    a.poll(held)
    a.poll(held, state="barrier_1")
    a.deliver(held)
    assert ana.job(job)["state"] == "complete"
    assert "step" not in task_of(ana, job)
    assert "step" not in jobs_of(ana.world, ANA).json()[0]["tasks"][0]


def test_a_change_of_step_alone_is_a_new_event(world, ana, a):  # noqa: F811
    job = submitted(ana.submit("node-a"))
    held = a.take()
    with ThreadPoolExecutor() as pool:
        stream = pool.submit(ana.call, "GET", f"/jobs/{job}/events")
        for number in (1, 2):
            time.sleep(0.3)
            poll(a, held, step=step(number, since=f"2026-12-26T10:0{number}:00Z"))
        time.sleep(0.3)
        a.deliver(held)
        lines = stream.result(timeout=20).text.splitlines()
    sent = [json.loads(line[5:])["tasks"][0] for line in lines if line.startswith("data:")]
    running = [(t["state"], t.get("step", {}).get("number")) for t in sent]
    assert ("running", 1) in running and ("running", 2) in running


# Why a result was withheld


@pytest.mark.parametrize(
    "why", ["output_rules", "manager", "airlock", "keys_not_listed", "unreadable"]
)
def test_a_withheld_result_says_why_as_a_code(ana, a, why):  # noqa: F811
    job = submitted(ana.submit("node-a"))
    held = a.take()
    sent = a.signed(held, "withheld", withheld_because=why)
    answer = a.on(held, "commit", sent)
    assert answer.status_code == 200, answer.text
    (partial,) = ana.call("GET", f"/jobs/{job}/partials").json()
    assert rfc8785.dumps(partial["statement"]) == rfc8785.dumps(sent["statement"])
    assert partial["statement"]["predicate"]["withheld_because"] == why


@pytest.mark.parametrize(
    "decision, why",
    [("released", "manager"), ("withheld", "the study said no"), ("withheld", "Manager")],
)
def test_a_reason_on_a_released_result_or_not_a_code_is_refused(ana, a, decision, why):  # noqa: F811
    submitted(ana.submit("node-a"))
    held = a.take()
    if decision == "released":
        a.upload(held)
    answer = a.on(held, "commit", a.signed(held, decision, withheld_because=why))
    assert answer.status_code == 422


def test_a_withheld_result_need_not_say_why(ana, a):  # noqa: F811
    job = submitted(ana.submit("node-a"))
    held = a.take()
    assert a.on(held, "commit", a.signed(held, "withheld")).status_code == 200
    (partial,) = ana.call("GET", f"/jobs/{job}/partials").json()
    assert "withheld_because" not in partial["statement"]["predicate"]
