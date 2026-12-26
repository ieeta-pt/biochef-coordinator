"""The researcher-facing API: jobs, their progress and their results.

The editor reaches the studies registry itself, so nothing here is about studies.
"""

import asyncio
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.sse import EventSourceResponse
from pydantic import AwareDatetime

from coordinator import jobs
from coordinator.auth import (
    PROVIDER_UNREACHABLE,
    UNAUTHENTICATED,
    CurrentMember,
    current_member,
)
from coordinator.db import Job
from coordinator.models import Digest, JobState, JobSubmission, Partial, SiteStatus
from coordinator.problems import INVALID_REQUEST, Problem
from coordinator.studies import Studies, registry

EVENTS_EVERY_S = 2

router = APIRouter(
    prefix="/api/v1",
    tags=["researcher"],
    responses=INVALID_REQUEST | UNAUTHENTICATED | PROVIDER_UNREACHABLE,
    dependencies=[Depends(current_member)],
)

JOB_NOT_FOUND = {
    404: {"model": Problem, "description": "No such job, or not one the caller may read."}
}


async def _job(job_id: str, request: Request) -> Job:
    async with request.app.state.sessions() as session:
        job = await session.get(Job, job_id)
    if job is None:
        raise HTTPException(404, "No such job.")
    return job


async def own_job(job_id: str, member: CurrentMember, request: Request) -> Job:
    job = await _job(job_id, request)
    if job.submitted_by != member:
        raise HTTPException(404, "No such job.")
    return job


async def readable_job(
    job_id: str,
    member: CurrentMember,
    request: Request,
    studies: Annotated[Studies, Depends(registry)],
) -> Job:
    """A job the caller submitted, or one of a study version that gives its results to every
    member, the caller among them. The studies registry says so at every read."""
    job = await _job(job_id, request)
    if job.submitted_by == member:
        return job
    async with request.app.state.sessions() as session:
        nodes = await jobs.nodes_of(session, job)
    if not await studies.is_recipient(member, nodes, job.study_id, job.study_version):
        raise HTTPException(404, "No such job.")
    return job


OwnJob = Annotated[Job, Depends(own_job)]
ReadableJob = Annotated[Job, Depends(readable_job)]


@router.get("/sites", summary="Each node's status")
async def list_sites(request: Request) -> list[SiteStatus]:
    """online, it polled in time; degraded, so too, but its agent reports an error or takes no
    work; offline, it has not polled for a while, or never."""
    state = request.app.state
    async with state.sessions() as session:
        return await jobs.site_statuses(
            session, state.sites.current if state.sites else None, state.settings
        )


@router.post(
    "/studies/{study_id}/jobs",
    status_code=201,
    responses={
        409: {"model": Problem, "description": "This request_id was used for another job."},
        413: {"model": Problem, "description": "The submission is too large."},
    },
    summary="Submit a job",
    response_model_exclude_unset=True,
)
async def submit_job(
    study_id: Digest, job: JobSubmission, member: CurrentMember, request: Request
) -> JobState:
    """Every well-formed submission is queued: whether the member, the node and the workflow
    belong to the study is for each node to check. A task waits for its node until its
    not_after. Sending the same submission again, with the bytes signed the first time,
    returns the same job and queues nothing. A submission that was refused leaves its
    request_id free."""
    if job.tasks[0].job_request.study_id != study_id:
        raise HTTPException(422, "The requests name another study.")
    state = request.app.state
    async with state.sessions.begin() as session:
        made = await jobs.submit(session, job, member, state.sites.current if state.sites else None)
        return await jobs.state_of(session, made)


@router.get(
    "/studies/{study_id}/jobs",
    summary="The caller's own jobs in a study, newest first",
    response_model_exclude_unset=True,
)
async def list_jobs(
    study_id: Digest,
    member: CurrentMember,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    before: Annotated[
        AwareDatetime | None, Query(description="Only jobs submitted before this moment.")
    ] = None,
) -> list[JobState]:
    """Only the jobs the caller submitted: those of other members are not listed, nor
    counted. To read further back, send the submitted_at of the last one as before. The
    coordinator does not know which studies exist, so a study it has no job of gives an
    empty list."""
    async with request.app.state.sessions() as session:
        return await jobs.jobs_of(session, study_id, member, limit, before)


@router.get(
    "/jobs/{job_id}",
    summary="The job's state and each task's state",
    responses=JOB_NOT_FOUND,
    response_model_exclude_unset=True,
)
async def get_job(job: ReadableJob, request: Request) -> JobState:
    async with request.app.state.sessions() as session:
        return await jobs.state_of(session, job)


@router.get(
    "/jobs/{job_id}/events",
    response_class=EventSourceResponse,
    summary="Live progress of the job, as server-sent events",
    responses=JOB_NOT_FOUND,
    response_model_exclude_unset=True,
)
async def job_events(job: ReadableJob, request: Request) -> AsyncIterator[JobState]:
    """The job's state now, then again at each change, until no task can change any more."""
    sent = None
    while True:
        async with request.app.state.sessions() as session:
            # Read again each time: a cancel changes the job itself.
            fresh = await session.get(Job, job.job_id)
            if fresh is None:
                return
            state = await jobs.state_of(session, fresh)
        if state != sent:
            yield state
            sent = state
        if state.state != "running":
            return
        await asyncio.sleep(EVENTS_EVERY_S)


@router.post(
    "/jobs/{job_id}/cancel",
    status_code=202,
    summary="Cancel the job; running tasks stop on their next poll",
    responses=JOB_NOT_FOUND,
    response_model_exclude_unset=True,
)
async def cancel_job(job: OwnJob, request: Request) -> JobState:
    """Only the member who submitted it. What was delivered before stays."""
    async with request.app.state.sessions.begin() as session:
        job = await session.get_one(Job, job.job_id)
        await jobs.cancel(session, job)
        await session.flush()
        return await jobs.state_of(session, job)


@router.get(
    "/jobs/{job_id}/partials",
    summary="The encrypted partials, for the study's result recipients",
    responses=JOB_NOT_FOUND,
    response_model_exclude_unset=True,
)
async def list_partials(job: ReadableJob, request: Request) -> list[Partial]:
    """Those committed so far, each with the node's signed statement: the member who submitted
    the job reads them, or every member when the study version says all_members."""
    async with request.app.state.sessions() as session:
        return await jobs.partials(session, job)
