"""The life of a job: submitted, handed to its nodes by poll, decided, run, delivered.

A task is handed out under a lease, but nothing is lost when one runs out. What the node
lists in its polls decides:

- a task it lists is its own, however late the poll is;
- a task handed out that it neither lists nor answered never arrived, so the same attempt
  goes out again;
- a task it accepted and no longer lists, with no result, is gone from the node. It fails,
  and the member sends a new job. It is never run a second time on its own, so a node never
  releases two results for one request.

Every change locks the task's row, and several rows in the order of their ids, so any
number of instances can serve at once.
"""

import base64
import json
import secrets
from datetime import UTC, datetime, timedelta

import rfc8785
from fastapi import HTTPException
from pydantic import BaseModel
from sqlalchemy import ColumnElement, delete, exists, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from coordinator.config import Settings
from coordinator.db import Job, Node, Partial, Task
from coordinator.models import (
    ControlMessage,
    JobState,
    JobSubmission,
    Lease,
    PartialCommit,
    PollRequest,
    SiteStatus,
    Step,
    TaskDecision,
    TaskEnvelope,
    TaskEvent,
    TaskState,
)
from coordinator.models import Partial as PartialDocument
from coordinator.sites import SiteList

HANDED_OUT = ("leased", "running", "barrier_1")
DELIVERED = ("partial_delivered", "withheld")
MAX_TASKS_PER_POLL = 16
MAX_POLL_BYTES = 4 * 1024 * 1024
"""Of tasks in one answer: an agent reads at most 8 MiB of it, with everything else."""


def new_id(kind: str) -> str:
    return f"{kind}_{secrets.token_hex(16)}"


def now() -> datetime:
    return datetime.now(UTC)


def lease_length(settings: Settings) -> timedelta:
    return timedelta(seconds=3 * settings.poll_interval_seconds)


def canonical(document: BaseModel, **options) -> bytes:
    """The RFC 8785 form of what was sent, which is what its signature covers."""
    return rfc8785.dumps(
        document.model_dump(mode="json", by_alias=True, exclude_unset=True, **options)
    )


def end(task: Task, state: str, by: str, at: datetime, reason: str | None = None) -> None:
    task.state, task.ended_by, task.ended_at, task.reason = state, by, at, reason
    task.sealed_token = None


def keep_step(task: Task, step: Step | None, failed: bool = False) -> None:
    """Keep the step the node says the run is on, or the one that failed.

    Calls can arrive in any order: a poll and an event, or two polls through two instances.
    The step a run is on is the first that has not finished, so its number only goes up,
    and one that is not higher is late or says nothing new. since does not order them:
    steps can run at the same time, and step 3 may have begun before step 2. The step that
    failed is the node's last word on the run, and is kept whatever came before.
    """
    if step is None:
        return
    if not failed and task.step_number is not None and step.number <= task.step_number:
        return
    task.step_number, task.step_of, task.step_since = step.number, step.of, step.since


# For members


async def submit(
    session: AsyncSession, job: JobSubmission, member: str, sites: SiteList | None
) -> Job:
    """Queue one task per node, or find the job this submission already made."""
    at = now()
    requests = {
        task.job_request.node: canonical(task, exclude={"sealed_token"}) for task in job.tasks
    }
    first = job.tasks[0].job_request
    held = await session.scalar(select(Job).where(Job.request_id == job.request_id))
    if held is not None:
        return await _the_same(session, held, requests, member)
    lapses = [datetime.fromisoformat(task.job_request.not_after) for task in job.tasks]
    if min(lapses) <= at:
        raise HTTPException(422, "not_after has passed.")
    made = await session.scalar(
        insert(Job)
        .values(
            job_id=new_id("j"),
            request_id=job.request_id,
            study_id=first.study_id,
            study_version=first.study_version,
            workflow_digest=first.workflow_digest,
            submitted_by=member,
            submitted_at=at,
        )
        .on_conflict_do_nothing(index_elements=["request_id"])
        .returning(Job)
    )
    if made is None:
        # The same request_id arrived at the same moment, and that submission won.
        held = await session.scalar(select(Job).where(Job.request_id == job.request_id))
        if held is None:
            raise HTTPException(503, "Try again.")
        return await _the_same(session, held, requests, member)
    for task, not_after in zip(job.tasks, lapses, strict=True):
        node = task.job_request.node
        row = Task(
            task_id=new_id("tk"),
            job_id=made.job_id,
            node=node,
            state="queued",
            request=requests[node],
            sealed_token=task.sealed_token.ciphertext if task.sealed_token else None,
            not_after=not_after,
        )
        if sites is not None and node not in sites.names:
            end(row, "failed", "coordinator", at, "not_on_site_list")
        session.add(row)
    await session.flush()
    return made


async def _the_same(
    session: AsyncSession, held: Job, requests: dict[str, bytes], member: str
) -> Job:
    rows = await session.execute(select(Task.node, Task.request).where(Task.job_id == held.job_id))
    if held.submitted_by != member or {node: raw for node, raw in rows} != requests:
        raise HTTPException(409, "This request_id was used for another job.")
    return held


async def state_of(session: AsyncSession, job: Job) -> JobState:
    tasks = (
        await session.scalars(select(Task).where(Task.job_id == job.job_id).order_by(Task.node))
    ).all()
    return _state(job, tasks)


async def jobs_of(
    session: AsyncSession, study_id: str, member: str, limit: int, before: datetime | None
) -> list[JobState]:
    """The member's own jobs in a study, newest first, submitted before `before` if given."""
    query = select(Job).where(Job.study_id == study_id, Job.submitted_by == member)
    if before is not None:
        query = query.where(Job.submitted_at < before)
    found = (
        await session.scalars(
            query.order_by(Job.submitted_at.desc(), Job.job_id.desc()).limit(limit)
        )
    ).all()
    tasks: dict[str, list[Task]] = {job.job_id: [] for job in found}
    rows = await session.scalars(
        select(Task).where(Task.job_id.in_(list(tasks))).order_by(Task.node)
    )
    for task in rows:
        tasks[task.job_id].append(task)
    return [_state(job, tasks[job.job_id]) for job in found]


def _step(task: Task) -> dict:
    if task.step_number is None:
        return {}
    return {"step": {"number": task.step_number, "of": task.step_of, "since": task.step_since}}


def _state(job: Job, tasks: list[Task]) -> JobState:
    if any(task.ended_at is None for task in tasks):
        state = "running"
    elif job.canceled_at is not None:
        state = "canceled"
    elif all(task.state == "partial_delivered" for task in tasks):
        state = "complete"
    else:
        state = "incomplete"
    return JobState(
        job_id=job.job_id,
        request_id=job.request_id,
        study_id=job.study_id,
        study_version=job.study_version,
        workflow_digest=job.workflow_digest,
        submitted_by=job.submitted_by,
        submitted_at=job.submitted_at,
        state=state,
        tasks=[
            TaskState.model_validate(
                {"node": task.node, "state": task.state, "attempt": task.attempt}
                | ({"reason": task.reason} if task.reason else {})
                | ({"refusal": json.loads(task.refusal)} if task.refusal else {})
                | _step(task)
            )
            for task in tasks
        ],
    )


async def nodes_of(session: AsyncSession, job: Job) -> list[str]:
    return list(await session.scalars(select(Task.node).where(Task.job_id == job.job_id)))


async def cancel(session: AsyncSession, job: Job) -> None:
    """End every task that has not ended. A node learns of it in its next poll."""
    tasks = await session.scalars(
        select(Task)
        .where(Task.job_id == job.job_id, Task.ended_at.is_(None))
        .order_by(Task.task_id)
        .with_for_update()
    )
    at = now()
    for task in tasks.all():
        end(task, "canceled", "member", at)
        job.canceled_at = at


async def partials(session: AsyncSession, job: Job) -> list[PartialDocument]:
    rows = await session.execute(
        select(Task.node, Task.attempt, Partial.statement, Partial.signature, Partial.ciphertext)
        .join(Partial, Partial.task_id == Task.task_id)
        .where(Task.job_id == job.job_id, Task.state.in_(DELIVERED))
        .order_by(Task.node)
    )
    return [
        PartialDocument.model_validate(
            {
                "node": node,
                "attempt": attempt,
                "statement": json.loads(statement),
                "signature": signature,
            }
            | ({"ciphertext": base64.b64encode(data).decode()} if data is not None else {})
        )
        for node, attempt, statement, signature, data in rows
    ]


async def site_statuses(
    session: AsyncSession, sites: SiteList | None, settings: Settings
) -> list[SiteStatus]:
    """online: polled within its lease. degraded: so too, but the agent reports an error or
    takes no work. offline: it has not polled for longer than that, or never."""
    if sites is None:
        return []
    seen = {row.node: row for row in await session.scalars(select(Node))}
    queues = await session.execute(
        select(Task.node, func.count()).where(Task.state == "queued").group_by(Task.node)
    )
    queued = {node: count for node, count in queues}
    since = now() - lease_length(settings)

    def status(row: Node | None) -> str:
        if row is None or row.last_poll_at < since:
            return "offline"
        return "degraded" if row.agent_state == "error" or not row.accepting else "online"

    return [
        SiteStatus(
            node=name,
            status=status(seen.get(name)),
            last_poll_at=seen[name].last_poll_at if name in seen else None,
            queue_length=queued.get(name, 0),
        )
        for name in sites.names
    ]


# For agents


async def poll(
    session: AsyncSession, node: str, body: PollRequest, settings: Settings
) -> tuple[list[Lease], list[TaskEnvelope], list[ControlMessage]]:
    at = now()
    said = {
        "last_poll_at": at,
        "agent_state": body.agent.state,
        "accepting": body.capacity.accepting,
    }
    # This locks the node's row, so two polls of one node take their turn.
    await session.execute(
        insert(Node)
        .values(node=node, **said)
        .on_conflict_do_update(index_elements=["node"], set_=said)
    )
    listed = {(active.task_id, active.attempt): active for active in body.active}
    rows = await session.scalars(
        select(Task)
        .where(
            Task.node == node,
            or_(Task.state.in_(HANDED_OUT), Task.task_id.in_([key[0] for key in listed])),
        )
        .order_by(Task.task_id)
        .with_for_update()
    )
    tasks = {(task.task_id, task.attempt): task for task in rows}

    leases, control = [], []
    expires_at = (at + lease_length(settings)).replace(microsecond=0)
    for key, active in listed.items():
        task = tasks.get(key)
        if task is not None and task.ended_by == "member":
            # Not among the leases too: the agent drops a canceled run's result, and keeps
            # that of a lease that is not valid.
            control.append(ControlMessage(type="cancel", task_id=key[0], attempt=key[1]))
            continue
        valid = task is not None and task.ended_by != "coordinator"
        leases.append(Lease(lease_id=active.lease_id, expires_at=expires_at, valid=valid))
        if valid and task.ended_at is None:
            task.missed_polls = 0
            if task.verdict == "accepted" and active.state in ("running", "barrier_1"):
                task.state = active.state
                if active.state == "running":
                    keep_step(task, active.step)

    again = []
    for key, task in tasks.items():
        if key in listed or task.ended_at is not None:
            continue
        if task.verdict is None:
            if task.not_after <= at:
                end(task, "failed", "coordinator", at, "expired")
            elif task.deliveries >= settings.max_deliveries:
                end(task, "failed", "coordinator", at, "not_delivered")
            else:
                again.append(task)
        else:
            # More than once in a row: a poll sent before the verdict can arrive after it.
            task.missed_polls += 1
            if task.missed_polls >= settings.max_missed_polls:
                end(task, "failed", "coordinator", at, "lost_by_node")

    slots = min(max(body.capacity.slots_free, 0), MAX_TASKS_PER_POLL)
    if not body.capacity.accepting:
        slots = 0
    if len(again) < slots:
        queued = await session.scalars(
            select(Task)
            .join(Job, Job.job_id == Task.job_id)
            .where(Task.node == node, Task.state == "queued", Task.not_after > at)
            .order_by(Job.submitted_at, Task.task_id)
            .limit(slots - len(again))
            .with_for_update(of=Task, skip_locked=True)
        )
        again += queued
    envelopes, size = [], 0
    for task in again[:slots]:
        await session.refresh(task, ["request"])
        size += len(task.request) + len(task.sealed_token or "")
        if envelopes and size > MAX_POLL_BYTES:
            break
        task.state = "leased"
        task.lease_id = task.lease_id or new_id("ls")
        task.deliveries += 1
        envelopes.append(_envelope(task))
    return leases, envelopes, control


def _envelope(task: Task) -> TaskEnvelope:
    token = task.sealed_token
    return TaskEnvelope.model_validate(
        {"task_id": task.task_id, "attempt": task.attempt, "lease_id": task.lease_id}
        | json.loads(task.request)
        | ({"sealed_token": {"enc": "age-x25519", "ciphertext": token}} if token else {})
    )


async def _of_node(session: AsyncSession, node: str, task_id: str, attempt: int) -> Task:
    """The task, locked, if it was handed to this node and the coordinator has not given it
    up. What the node ended itself is found too, so that it can say so again."""
    task = await session.scalar(
        select(Task)
        .where(
            Task.task_id == task_id,
            Task.node == node,
            Task.attempt == attempt,
            Task.lease_id.is_not(None),
        )
        .with_for_update()
    )
    if task is None or task.ended_by == "coordinator":
        raise HTTPException(404, "Not a task of this node.")
    return task


def _not_canceled(task: Task) -> None:
    # For a result: after a 409 the agent drops it, and after a 404 it would keep it.
    if task.ended_by == "member":
        raise HTTPException(409, "The job was canceled.")


async def decide(
    session: AsyncSession, node: str, task_id: str, attempt: int, decision: TaskDecision
) -> None:
    task = await _of_node(session, node, task_id, attempt)
    if task.ended_by == "member":
        raise HTTPException(404, "The job was canceled.")
    refusal = None
    if decision.refusal is not None:
        await session.refresh(task, ["request"])
        named = json.loads(task.request)["job_request"]["request_id"]
        about = decision.refusal.decision
        if (about.node, about.subject_id) != (node, named):
            raise HTTPException(422, "The refusal is not this node's about this request.")
        refusal = canonical(decision.refusal)
    if task.verdict is not None:
        if (task.verdict, task.refusal) != (decision.verdict, refusal):
            raise HTTPException(409, "This attempt already has a different verdict.")
        return
    if task.ended_at is not None and refusal is not None:
        raise HTTPException(409, "This attempt already ended another way.")
    task.verdict, task.refusal = decision.verdict, refusal
    if refusal is not None:
        end(task, "refused", "node", now())
    elif task.ended_at is None:
        task.state = "running"


async def event(
    session: AsyncSession, node: str, task_id: str, attempt: int, said: TaskEvent
) -> None:
    task = await _of_node(session, node, task_id, attempt)
    if task.ended_by == "member":
        raise HTTPException(404, "The job was canceled.")
    if task.ended_at is not None or said.seq <= task.last_event:
        return
    task.last_event = said.seq
    if task.verdict == "accepted" and said.state in ("running", "failed"):
        keep_step(task, said.step, failed=said.state == "failed")
    if said.state in ("failed", "canceled"):
        end(task, said.state, "node", now(), said.reason)
    elif task.verdict == "accepted" and said.state in ("running", "barrier_1"):
        task.state = said.state


async def may_upload(session: AsyncSession, node: str, task_id: str, attempt: int) -> None:
    """Asked before the bytes are read."""
    _not_canceled(await _of_node(session, node, task_id, attempt))


async def upload(
    session: AsyncSession, node: str, task_id: str, attempt: int, data: bytes, digest: str
) -> None:
    task = await _of_node(session, node, task_id, attempt)
    _not_canceled(task)
    held = await session.get(Partial, task_id)
    if held is not None:
        if held.ciphertext_digest != digest:
            raise HTTPException(409, "Different bytes were already uploaded.")
        return
    if task.ended_at is not None:
        raise HTTPException(409, "This attempt already ended.")
    session.add(Partial(task_id=task_id, ciphertext=data, ciphertext_digest=digest))


async def too_large(session: AsyncSession, node: str, task_id: str, attempt: int) -> None:
    task = await _of_node(session, node, task_id, attempt)
    if task.ended_at is None:
        end(task, "failed", "coordinator", now(), "result_too_large")


async def commit(
    session: AsyncSession, node: str, task_id: str, attempt: int, sent: PartialCommit
) -> PartialCommit:
    task = await _of_node(session, node, task_id, attempt)
    _not_canceled(task)
    held = await session.get(Partial, task_id)
    if task.state in DELIVERED:
        return PartialCommit.model_validate(
            {"statement": json.loads(held.statement), "signature": held.signature}
        )
    if task.ended_at is not None:
        raise HTTPException(409, "This attempt already ended another way.")
    predicate = sent.statement.predicate
    await session.refresh(task, ["request"])
    request = json.loads(task.request)["job_request"]
    names = ("request_id", "study_id", "study_version", "study_digest", "workflow_digest", "node")
    if (predicate.task_id, predicate.attempt) != (task_id, attempt) or any(
        getattr(predicate, name) != request[name] for name in names
    ):
        raise HTTPException(422, "The statement is about another task.")
    if held is None:
        held = Partial(task_id=task_id)
        session.add(held)
    released = predicate.decision == "released"
    if released:
        size = await session.scalar(
            select(func.length(Partial.ciphertext)).where(Partial.task_id == task_id)
        )
        if (held.ciphertext_digest, size) != (
            predicate.ciphertext_digest,
            predicate.ciphertext_size,
        ):
            raise HTTPException(409, "What was uploaded is not what the statement names.")
    else:
        # A result withheld after its upload leaves nothing here.
        held.ciphertext = held.ciphertext_digest = None
    held.statement, held.signature = canonical(sent.statement), sent.signature
    end(task, "partial_delivered" if released else "withheld", "node", now())
    return sent


# As time passes


async def sweep(session: AsyncSession, sites: SiteList | None, settings: Settings) -> int:
    """End what can no longer run, and delete what was kept long enough. The number deleted."""
    at = now()
    await _give_up(session, at, "expired", Task.state == "queued", Task.not_after <= at)
    if sites is not None:
        await _give_up(session, at, "not_on_site_list", Task.node.not_in(sites.names))
    stale = (
        select(Task.task_id)
        .where(Task.sealed_token.is_not(None), Task.not_after <= at)
        .with_for_update(skip_locked=True)
    )
    await session.execute(
        update(Task)
        .where(Task.task_id.in_(stale))
        .values(sealed_token=None)
        .execution_options(synchronize_session=False)
    )
    kept_since = at - timedelta(days=settings.keep_ended_days)
    going = exists().where(
        Task.job_id == Job.job_id, or_(Task.ended_at.is_(None), Task.ended_at > kept_since)
    )
    gone = await session.execute(
        delete(Job).where(~going).execution_options(synchronize_session=False)
    )
    return gone.rowcount


async def _give_up(
    session: AsyncSession, at: datetime, reason: str, *which: ColumnElement[bool]
) -> None:
    tasks = (
        select(Task.task_id)
        .where(Task.ended_at.is_(None), *which)
        .with_for_update(skip_locked=True)
    )
    await session.execute(
        update(Task)
        .where(Task.task_id.in_(tasks))
        .values(
            state="failed",
            reason=reason,
            ended_at=at,
            ended_by="coordinator",
            sealed_token=None,
        )
        .execution_options(synchronize_session=False)
    )
