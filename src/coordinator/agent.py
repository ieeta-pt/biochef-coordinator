"""The agent-facing API.

A node is known by its certificate, and sees only its own tasks. Its study documents come
from the studies registry as they are, and its signed decisions go there.
"""

import base64
import hashlib
import re
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response

from coordinator import jobs
from coordinator.models import (
    Approval,
    Digest,
    Joining,
    NewAcceptance,
    NodeAcceptance,
    PartialCommit,
    PendingApproval,
    PollRequest,
    PollResponse,
    SiteList,
    StudyVersion,
    StudyVersionNumber,
    TaskDecision,
    TaskEvent,
    Workflow,
)
from coordinator.problems import INVALID_REQUEST, Problem
from coordinator.sites import NOT_A_NODE, CurrentNode, CurrentSiteList, current_node
from coordinator.studies import Studies, registry

router = APIRouter(
    prefix="/api/agent/v1",
    tags=["agent"],
    responses=INVALID_REQUEST | NOT_A_NODE,
    dependencies=[Depends(current_node)],
)

Registry = Annotated[Studies, Depends(registry)]

CONTENT_DIGEST = re.compile(r"sha-256=:([A-Za-z0-9+/]{43}=):")

# For every call under /tasks/{task_id}/attempts/{attempt}. The same answer for every case,
# so a node cannot learn whether another node's task exists.
TASK_NOT_FOUND = {
    404: {
        "model": Problem,
        "description": "Not a task handed to the calling node, not its current attempt, or the "
        "coordinator gave the attempt up.",
    }
}

# For what a node fetches to approve. The same answer whether it exists or not, as above.
NOT_FOR_THIS_NODE = {
    404: {"model": Problem, "description": "No study version that names the calling node has it."}
}


def as_signed(model: type, description: str) -> dict:
    """A 200 whose body goes out as the studies registry sent it."""
    return {200: {"model": model, "description": description}}


def passed_on(body: bytes) -> Response:
    return Response(body, media_type="application/json")


@router.get(
    "/site-list",
    summary="The current signed site list",
    responses={
        200: {
            "model": SiteList,
            "description": "The site list, byte for byte as the federation signed it.",
            "headers": {
                "BioChef-Signature": {
                    "description": "Ed25519 signature over the body, base64url.",
                    "schema": {"type": "string"},
                }
            },
        }
    },
)
async def get_site_list(sites: CurrentSiteList) -> Response:
    return Response(
        sites.raw,
        media_type="application/json",
        headers={"BioChef-Signature": sites.signature},
    )


@router.post(
    "/poll",
    summary="Heartbeat: states and capacity go up; tasks, approvals and control messages come down",
    response_model_exclude_unset=True,
)
async def poll(
    body: PollRequest,
    node: CurrentNode,
    sites: CurrentSiteList,
    request: Request,
    studies: Registry,
) -> PollResponse:
    """A task the node lists in active stays its own, even when its lease has run out. One it
    accepted and leaves out of several polls in a row, with no result, has failed. While the
    studies registry does not answer, tasks go on and nothing waits for approval."""
    settings = request.app.state.settings
    try:
        waiting = await studies.pending(node)
    except HTTPException:
        waiting = {"pending_approvals": [], "acceptances": []}
    # Last, so that a task counts as handed out only when the answer is about to leave.
    async with request.app.state.sessions.begin() as session:
        leases, tasks, control = await jobs.poll(session, node, body, settings)
    # A node fetches all the acceptances of a version at once, so one entry is enough.
    acceptances = {(a["study_id"], a["version"]): a for a in waiting["acceptances"]}
    return PollResponse(
        server_time=jobs.now().replace(microsecond=0),
        site_list_version=sites.version,
        next_poll_after_s=settings.poll_interval_seconds,
        leases=leases,
        tasks=tasks,
        pending_approvals=[PendingApproval(**item) for item in waiting["pending_approvals"]],
        acceptances=[NewAcceptance(**item) for item in acceptances.values()],
        control=control,
    )


@router.get(
    "/studies/{study_id}/versions/{version}",
    summary="A study version that names this node",
    responses=NOT_FOR_THIS_NODE | as_signed(StudyVersion, "As its proposer signed it."),
)
async def get_study_version(
    study_id: Digest, version: StudyVersionNumber, node: CurrentNode, studies: Registry
) -> Response:
    return passed_on(await studies.version(node, study_id, version))


@router.get(
    "/studies/{study_id}/versions/{version}/joining",
    summary="The study's draft and the join requests its proposer accepted",
    responses=NOT_FOR_THIS_NODE | as_signed(Joining, "Each as the person signed it."),
)
async def get_joining(
    study_id: Digest, version: StudyVersionNumber, node: CurrentNode, studies: Registry
) -> Response:
    """The node recomputes the study's id from the draft, and checks that each member other
    than the proposer asked to join with the keys the version lists."""
    return passed_on(await studies.joining(node, study_id, version))


@router.get(
    "/studies/{study_id}/versions/{version}/acceptances",
    summary="The members' acceptances of a study version",
    responses=NOT_FOR_THIS_NODE | as_signed(list[NodeAcceptance], "Each as the member signed it."),
)
async def list_acceptances(
    study_id: Digest, version: StudyVersionNumber, node: CurrentNode, studies: Registry
) -> Response:
    """Every member's, those who only receive results too, and only the calling node's own
    sealed token where there is one. The node checks each acceptance's signature with the
    member's signing key, and a token against its hash, before it opens it."""
    return passed_on(await studies.acceptances(node, study_id, version))


@router.get(
    "/workflows/{digest}",
    summary="A workflow waiting for this node's approval",
    responses=NOT_FOR_THIS_NODE | as_signed(Workflow, "As the member added it."),
)
async def get_workflow(digest: Digest, node: CurrentNode, studies: Registry) -> Response:
    """Only for the nodes of a study version the workflow was added to."""
    return passed_on(await studies.workflow(node, digest))


@router.post(
    "/approvals",
    status_code=204,
    responses={
        404: {"model": Problem, "description": "Its subject is not before the calling node."},
        409: {
            "model": Problem,
            "description": "This node already sent a different decision under this decision_id.",
        },
    },
    summary="A data manager's signed approval, refusal or withdrawal",
)
async def post_approval(approval: Approval, node: CurrentNode, studies: Registry) -> None:
    """The studies registry checks the signature with the node's key on the site list and
    keeps the decision. 204 means it has it: the agent sends a decision again when it cannot
    tell, and one already held changes nothing."""
    if approval.decision.node != node:
        raise HTTPException(422, "The decision is another node's.")
    await studies.decide(approval.model_dump(mode="json", by_alias=True, exclude_unset=True))


@router.post(
    "/tasks/{task_id}/attempts/{attempt}/decision",
    status_code=204,
    responses=TASK_NOT_FOUND
    | {409: {"model": Problem, "description": "This attempt already has a different verdict."}},
    summary="Accept or refuse a delivered task after the local checks",
)
async def post_task_decision(
    task_id: str, attempt: int, decision: TaskDecision, node: CurrentNode, request: Request
) -> None:
    """A refusal is final for that request at that node, and ends the task. The same verdict
    sent again changes nothing."""
    async with request.app.state.sessions.begin() as session:
        await jobs.decide(session, node, task_id, attempt, decision)


@router.post(
    "/tasks/{task_id}/attempts/{attempt}/events",
    status_code=204,
    responses=TASK_NOT_FOUND,
    summary="Report a state change at once instead of on the next poll",
)
async def post_task_event(
    task_id: str, attempt: int, event: TaskEvent, node: CurrentNode, request: Request
) -> None:
    """The same state also arrives in the next poll, so a lost event only costs delay. An
    event whose seq is not newer than the last one changes nothing."""
    async with request.app.state.sessions.begin() as session:
        await jobs.event(session, node, task_id, attempt, event)


@router.put(
    "/tasks/{task_id}/attempts/{attempt}/partial",
    status_code=204,
    responses=TASK_NOT_FOUND
    | {
        400: {"model": Problem, "description": "The body is not what Content-Digest names."},
        409: {
            "model": Problem,
            "description": "Different bytes were already uploaded, or the job was canceled.",
        },
        422: {"model": Problem, "description": "Larger than the coordinator takes: final."},
    },
    summary="Upload the encrypted partial",
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
            },
        }
    },
)
async def put_partial(
    task_id: str,
    attempt: int,
    content_digest: Annotated[
        str,
        Header(
            alias="Content-Digest",
            description="sha-256=:<base64 of the body's SHA-256>: (RFC 9530)",
        ),
    ],
    node: CurrentNode,
    request: Request,
) -> None:
    """The age ciphertext in its binary form. Uploading the same bytes again changes
    nothing."""
    sessions = request.app.state.sessions
    async with sessions.begin() as session:
        await jobs.may_upload(session, node, task_id, attempt)
    limit = request.app.state.settings.max_partial_bytes
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > limit:
            async with sessions.begin() as session:
                await jobs.too_large(session, node, task_id, attempt)
            raise HTTPException(422, f"A partial has at most {limit} bytes.")
    digest = hashlib.sha256(data)
    named = CONTENT_DIGEST.fullmatch(content_digest.strip())
    if named is None or base64.b64decode(named[1]) != digest.digest():
        raise HTTPException(400, "The body is not what Content-Digest names.")
    async with sessions.begin() as session:
        await jobs.upload(
            session, node, task_id, attempt, bytes(data), "sha256:" + digest.hexdigest()
        )


@router.post(
    "/tasks/{task_id}/attempts/{attempt}/commit",
    responses=TASK_NOT_FOUND
    | {
        409: {
            "model": Problem,
            "description": "Released, but what was uploaded is not the ciphertext_digest and "
            "ciphertext_size the statement names; or the job was canceled.",
        }
    },
    summary="Commit the partial with the node's signed statement",
    response_model_exclude_unset=True,
)
async def commit_partial(
    task_id: str, attempt: int, commit: PartialCommit, node: CurrentNode, request: Request
) -> PartialCommit:
    """The coordinator makes the partial available to the study's result recipients.
    A released partial is committed after its upload, which must hash to the
    statement's ciphertext_digest. A repeated commit returns the stored one. A result
    withheld at barrier 1 is committed as withheld, with no upload, no subject and no
    ciphertext digest, so the job can finish."""
    async with request.app.state.sessions.begin() as session:
        return await jobs.commit(session, node, task_id, attempt, commit)
