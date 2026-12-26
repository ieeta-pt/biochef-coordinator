"""The studies registry's internal API, over mTLS.

The coordinator reads a node's study documents when the node asks, passes them on as they
came and keeps none. It also hands the registry the nodes' signed decisions.
"""

import json
import logging
import ssl
from typing import Any
from urllib.parse import quote

import httpx2
import jwt
from fastapi import HTTPException, Request
from pydantic import ValidationError

from coordinator.config import Settings
from coordinator.models import NewAcceptance, PendingApproval, StudyEnd

TIMEOUT_S = 10
PASSED_ON = {404, 409, 422}
"""Answers a node acts on. Anything else that is not a success reads as an outage, so the
node asks again."""

logger = logging.getLogger(__name__)


class Unreachable(HTTPException):
    def __init__(self) -> None:
        super().__init__(
            503, "The studies registry does not answer.", headers={"Retry-After": "30"}
        )


def tls(settings: Settings) -> ssl.SSLContext:
    """Trusts the registry's certificate only, and shows the coordinator's own."""
    context = ssl.create_default_context(cafile=settings.studies_ca_file)
    context.load_cert_chain(settings.studies_client_cert_file, settings.studies_client_key_file)
    return context


class Studies:
    def __init__(self, http: httpx2.AsyncClient | None) -> None:
        self.http = http

    async def _call(self, method: str, path: str, body: Any = None) -> bytes:
        if self.http is None:
            raise Unreachable
        try:
            answer = await self.http.request(method, f"/internal/v1{path}", json=body)
        except httpx2.HTTPError as failure:
            logger.warning("the studies registry does not answer: %r", failure)
            raise Unreachable from None
        if answer.status_code in PASSED_ON:
            raise HTTPException(answer.status_code, _detail(answer))
        if not answer.is_success:
            logger.warning("the studies registry answered %d", answer.status_code)
            raise Unreachable
        return answer.content

    async def pending(
        self, node: str
    ) -> tuple[list[PendingApproval], list[NewAcceptance], list[StudyEnd]]:
        """What waits for the node. A node fetches all the acceptances of a version at once,
        so there is one entry per version. The ends are read apart, one by one, so that a bad
        one costs the node neither the others nor its approvals."""
        answer = await self._call("GET", f"/nodes/{quote(node, safe='')}/pending")
        try:
            waiting = json.loads(answer)
        except ValueError:
            waiting = None
        ends = _ends(waiting, node)
        try:
            approvals = [PendingApproval(**item) for item in waiting["pending_approvals"]]
            found = [NewAcceptance(**item) for item in waiting["acceptances"]]
        except (ValueError, KeyError, TypeError):
            logger.warning("the studies registry's list for %s is not one", node)
            return [], [], ends
        return approvals, list({(a.study_id, a.version): a for a in found}.values()), ends

    async def version(self, node: str, study_id: str, version: int) -> bytes:
        return await self._call("GET", self._version(node, study_id, version))

    async def joining(self, node: str, study_id: str, version: int) -> bytes:
        return await self._call("GET", self._version(node, study_id, version) + "/joining")

    async def acceptances(self, node: str, study_id: str, version: int) -> bytes:
        return await self._call("GET", self._version(node, study_id, version) + "/acceptances")

    async def workflow(self, node: str, digest: str) -> bytes:
        return await self._call("GET", f"/nodes/{quote(node, safe='')}/workflows/{digest}")

    async def decide(self, approval: dict) -> None:
        await self._call("POST", "/decisions", approval)

    @staticmethod
    def _version(node: str, study_id: str, version: int) -> str:
        return f"/nodes/{quote(node, safe='')}/studies/{study_id}/versions/{version}"

    async def is_recipient(
        self, person: str, nodes: list[str], study_id: str, version: int
    ) -> bool:
        """Whether this study version gives every member the results, and the person is one."""
        for node in nodes:
            try:
                document = json.loads(await self.version(node, study_id, version))
                if document["result_recipients"] != "all_members":
                    return False
                joining = json.loads(await self.joining(node, study_id, version))
            except HTTPException as refused:
                if refused.status_code != 404:
                    raise
                continue  # The version does not name this node: ask as another of the job's.
            # A version names no login for a member who only receives results, but everyone in
            # it signed a draft or a join request with the same result key and their login.
            listed = {member["result_key"] for member in document["members"]}
            people = [joining["draft"]["proposer"], *joining["join_requests"]]
            return any(
                entry["result_key"] in listed and _login(entry) == person for entry in people
            )
        return False


def _ends(waiting: Any, node: str) -> list[StudyEnd]:
    """The registry's ends for the node. One it left out, as before there were any, is none."""
    listed = waiting.get("ends", []) if isinstance(waiting, dict) else []
    if not isinstance(listed, list):
        logger.warning("the studies registry's ends for %s are not a list", node)
        return []
    ends = []
    for item in listed:
        try:
            ends.append(StudyEnd.model_validate(item))
        except ValidationError:
            logger.warning("the studies registry sent %s an end that is not one", node)
    return ends


def _login(entry: dict) -> str:
    """issuer#sub, as auth.member_from names people. The registry checked the token when the
    person joined, so only its issuer is read here."""
    claims = jwt.decode(entry["binding_token"], options={"verify_signature": False})
    return f"{claims.get('iss')}#{entry['ls_aai_id']}"


def _detail(answer: httpx2.Response) -> str | None:
    try:
        detail = answer.json()["detail"]
    except (ValueError, KeyError, TypeError):
        return None
    return detail if isinstance(detail, str) else None


async def registry(request: Request) -> Studies:
    return request.app.state.studies
