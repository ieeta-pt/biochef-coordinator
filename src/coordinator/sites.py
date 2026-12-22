"""The signed site list: which nodes exist, and which of them is calling.

The list is published to a registry as an OCI artifact, with its signature as a second
layer. The coordinator checks it as an agent does, then serves the same bytes to agents.
It never signs one, and takes no list older than the one it holds.
"""

import asyncio
import base64
import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import httpx2
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import Depends, HTTPException, Request
from fastapi.security import APIKeyHeader
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncEngine

from coordinator.db import HeldSiteList
from coordinator.problems import Problem

REPOSITORY = "biochef-site-list"
LIST_SCHEMA = "biochef.site-list.v1"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
LIST_LAYER = "application/vnd.biochef.site-list+json"
SIGNATURE_LAYER = "application/vnd.biochef.site-list-signature"
MAX_BYTES = 8 * 1024 * 1024
"""What an agent reads of any answer, so a larger list would reach none."""
TIMEOUT_S = 10
NONE_YET_S = 2
"""Between looks while there is no list at all: the one who signs it may come up later."""
MAX_CERTIFICATE = 16 * 1024
"""Characters of base64. A node's certificate has about 500."""
SAY_EXPIRED_EVERY_S = 600

logger = logging.getLogger(__name__)


class BadSiteList(Exception):
    """What the registry serves is not a list to take. Says why."""


@dataclass(frozen=True)
class SiteList:
    raw: bytes
    signature: str
    version: int
    expires_at: datetime
    names: tuple[str, ...]
    by_certificate: dict[str, str]

    def expired(self) -> bool:
        return self.expires_at <= datetime.now(UTC)


def load_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"{path} is not an Ed25519 public key")
    return key


def verify(raw: bytes, signature: str, key: Ed25519PublicKey) -> SiteList:
    """The list, if this key signed these bytes. Whoever asks looks at its expiry."""
    try:
        key.verify(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)), raw)
    except (InvalidSignature, ValueError):
        raise BadSiteList("it is not signed with the site list's key") from None
    try:
        document = json.loads(raw)
        if document["v"] != LIST_SCHEMA:
            raise ValueError
        nodes = {str(node["certificate"]): str(node["node"]) for node in document["nodes"]}
        expires_at = datetime.fromisoformat(document["expires_at"])
        version = int(document["version"])
        if expires_at.tzinfo is None:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise BadSiteList("the signed document is not a site list") from None
    return SiteList(raw, signature, version, expires_at, tuple(sorted(nodes.values())), nodes)


class Sites:
    """The newest list held, looked for again and again."""

    def __init__(
        self,
        registry: str,
        key: Ed25519PublicKey,
        engine: AsyncEngine,
        http: httpx2.AsyncClient,
        refresh_s: int,
    ) -> None:
        self.url = f"{registry.rstrip('/')}/v2/{REPOSITORY}"
        self.key, self.engine, self.http, self.refresh_s = key, engine, http, refresh_s
        self.current: SiteList | None = None
        self._manifest: bytes | None = None
        self._said: str | None = None

    async def load(self) -> None:
        """Take up the list that this or another instance held."""
        async with self.engine.connect() as connection:
            row = (await connection.execute(select(HeldSiteList.__table__))).first()
        if row is None:
            return
        try:
            held = verify(row.raw, row.signature, self.key)
        except BadSiteList as bad:
            # The key changed: what it signs now starts over.
            logger.warning("the site list held from before is dropped: %s", bad)
            async with self.engine.begin() as connection:
                await connection.execute(HeldSiteList.__table__.delete())
            return
        if self.current is None or held.version > self.current.version:
            self.current = held

    async def _get(self, path: str, accept: str) -> bytes:
        data = b""
        async with self.http.stream("GET", f"{self.url}/{path}", headers={"Accept": accept}) as got:
            got.raise_for_status()
            async for chunk in got.aiter_bytes():
                data += chunk
                if len(data) > MAX_BYTES:
                    raise BadSiteList("it is larger than any agent would read")
        return data

    async def refresh(self) -> None:
        manifest = await self._get("manifests/latest", MANIFEST)
        if manifest == self._manifest:
            return
        try:
            layers = {
                layer["mediaType"]: layer["digest"] for layer in json.loads(manifest)["layers"]
            }
            paths = [f"blobs/{layers[kind]}" for kind in (LIST_LAYER, SIGNATURE_LAYER)]
        except (ValueError, KeyError, TypeError):
            raise BadSiteList("the registry has no list with its signature") from None
        raw, signature = [await self._get(path, "*/*") for path in paths]
        found = verify(raw, signature.decode(errors="replace").strip(), self.key)
        if self.current is None or found.version > self.current.version:
            if found.expired():
                raise BadSiteList(f"it expired at {found.expires_at.isoformat()}")
            await self._hold(found)
        elif found.version < self.current.version:
            raise BadSiteList(f"version {found.version} is older than {self.current.version}")
        self._manifest = manifest

    async def _hold(self, found: SiteList) -> None:
        values = {"version": found.version, "raw": found.raw, "signature": found.signature}
        statement = insert(HeldSiteList).values(id=1, **values)
        async with self.engine.begin() as connection:
            await connection.execute(
                statement.on_conflict_do_update(
                    index_elements=["id"],
                    set_=values,
                    where=HeldSiteList.version < found.version,
                )
            )
        self.current = found
        logger.info("site list %d: %s", found.version, ", ".join(found.names))

    def _say(self, problem: str | None) -> None:
        # Once per problem, not at every look.
        if problem is not None and problem != self._said:
            logger.warning("no newer site list taken: %s", problem)
        self._said = problem

    async def keep_fresh(self) -> None:
        """Look for a newer list, for as long as the service runs."""
        expired_said = 0.0
        while True:
            try:
                await self.refresh()
                self._say(None)
            except (httpx2.HTTPError, BadSiteList) as failure:
                self._say(str(failure) or type(failure).__name__)
            except Exception:
                logger.exception("looking for the site list failed")
            now = asyncio.get_running_loop().time()
            if self.current is not None and self.current.expired():
                if now - expired_said > SAY_EXPIRED_EVERY_S or not expired_said:
                    logger.error(
                        "the site list expired at %s: nodes are still known by it, and they "
                        "hold new requests until a newer list is published",
                        self.current.expires_at.isoformat(),
                    )
                    expired_said = now
            await asyncio.sleep(NONE_YET_S if self.current is None else self.refresh_s)


certificate_header = APIKeyHeader(
    name="BioChef-Node-Certificate",
    auto_error=False,
    scheme_name="NodeCertificate",
    description="The node's client certificate, as base64 of its DER. The proxy in front sets it "
    "from the mTLS handshake, and replaces whatever a client sends. An agent never sends it "
    "itself. The coordinator checks its dates, and looks for its SHA-256 on the site list.",
)

NOT_A_NODE = {
    403: {
        "model": Problem,
        "description": "The certificate has expired, or is not on the site list.",
    },
    503: {
        "model": Problem,
        "description": "There is no site list yet, or a service behind this one does not answer.",
    },
}


async def held_list(request: Request) -> SiteList:
    sites: Sites | None = request.app.state.sites
    if sites is None or sites.current is None:
        raise HTTPException(503, "There is no site list yet.", headers={"Retry-After": "5"})
    return sites.current


CurrentSiteList = Annotated[SiteList, Depends(held_list)]


async def current_node(
    sites: CurrentSiteList, shown: Annotated[str | None, Depends(certificate_header)]
) -> str:
    """The calling node, by the certificate it showed the proxy, which checks no dates."""
    try:
        if not shown or len(shown) > MAX_CERTIFICATE:
            raise ValueError
        der = base64.b64decode(shown, validate=True)
        certificate = x509.load_der_x509_certificate(der)
    except (ValueError, x509.InvalidVersion):
        raise HTTPException(403, "The proxy passed on no certificate.") from None
    if not certificate.not_valid_before_utc <= datetime.now(UTC) < certificate.not_valid_after_utc:
        raise HTTPException(403, "The certificate has expired, or is not valid yet.")
    node = sites.by_certificate.get("sha256:" + hashlib.sha256(der).hexdigest())
    if node is None:
        raise HTTPException(403, "The certificate is not on the site list.")
    return node


CurrentNode = Annotated[str, Depends(current_node)]
