"""Who calls the researcher API: the member, by the ID token their identity provider signed.

The editor logs the member in (LS Login by default) and sends the ID token with every call.
The coordinator checks it against the issuer's published keys and names the member by issuer
and sub together, because a sub is unique only within one issuer.
"""

import http.client
import json
import logging
import re
import urllib.request
from functools import lru_cache
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from coordinator.problems import Problem

# Asymmetric only, named rather than read from the token's header, and the same list the
# agent uses (passports.py): with HMAC, the published key would also be a signing key.
ALGORITHMS = ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"]
TIMEOUT_S = 10
# The agent's leeway (passports.LEEWAY_SECONDS): a clock a few seconds off the provider's
# still takes a token it has just issued.
LEEWAY_S = 30
ACCESS_TOKEN_TYPES = {"at+jwt", "application/at+jwt"}
# The editor's login nonce. The token that carries a member's keys has the hash of those keys
# as its nonce instead (agent node/identity.py), so neither token passes for the other.
LOGIN_NONCE = re.compile(r"biochef\.login\.[A-Za-z0-9_-]{43}")
# What urllib and PyJWT raise when the provider is down or serves something unusable.
UNREACHABLE = (OSError, ValueError, http.client.HTTPException)

logger = logging.getLogger(__name__)

bearer = HTTPBearer(
    auto_error=False,
    scheme_name="IdToken",
    description="The member's ID token from their identity provider, LS Login by default, "
    "from the editor's login: its nonce is biochef.login. and 43 base64url characters. "
    "Never an access token: those reach a node only sealed to it, inside a job request.",
)

UNAUTHENTICATED = {401: {"model": Problem, "description": "No valid ID token."}}
PROVIDER_UNREACHABLE = {
    503: {
        "model": Problem,
        "description": "The identity provider cannot be reached, or serves no usable keys, "
        "so no ID token can be checked.",
    }
}


class Unauthenticated(HTTPException):
    def __init__(self, detail: str) -> None:
        super().__init__(401, detail, headers={"WWW-Authenticate": "Bearer"})


class ProviderUnreachable(HTTPException):
    def __init__(self, issuer: str, failure: Exception) -> None:
        # Logged, so a wrong issuer in the settings can be told apart from an outage.
        logger.warning("Cannot check ID tokens from %s: %r", issuer, failure)
        super().__init__(503, "The identity provider cannot be reached.")


@lru_cache
def _keys(issuer: str) -> jwt.PyJWKClient:
    """The issuer's signing keys, found through its discovery document."""
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    with urllib.request.urlopen(url, timeout=TIMEOUT_S) as response:
        discovery = json.load(response)
    if not isinstance(discovery, dict):
        raise ValueError(f"the discovery document at {url} is not a JSON object")
    # OpenID Connect Discovery 1.0, section 4.3: otherwise anyone serving a document at
    # that address could vouch for another issuer.
    if discovery.get("issuer") != issuer:
        raise ValueError(f"the discovery document at {url} names another issuer")
    if not isinstance(discovery.get("jwks_uri"), str):
        raise ValueError(f"the discovery document at {url} names no jwks_uri")
    return jwt.PyJWKClient(discovery["jwks_uri"], timeout=TIMEOUT_S)


def member_from(token: str, issuers: list[str], audience: str) -> str:
    """The member an ID token names, as issuer#sub, once it checks out."""
    try:
        header = jwt.get_unverified_header(token)
        unverified = jwt.decode(token, options={"verify_signature": False})
    except jwt.InvalidTokenError:
        raise Unauthenticated("Not a JWT.") from None
    if str(header.get("typ", "")).lower() in ACCESS_TOKEN_TYPES or "scope" in unverified:
        raise Unauthenticated("An access token, not an ID token.")
    issuer = unverified.get("iss")
    if issuer not in issuers:
        raise Unauthenticated("Not from an issuer this coordinator trusts.")

    try:
        keys = _keys(issuer)
        keys.get_signing_keys()  # the published set, from the cache or fetched
    except (*UNREACHABLE, jwt.PyJWTError) as failure:
        raise ProviderUnreachable(issuer, failure) from None
    try:
        key = keys.get_signing_key_from_jwt(token)
    except (*UNREACHABLE, jwt.PyJWKClientConnectionError, jwt.PyJWKSetError) as failure:
        raise ProviderUnreachable(issuer, failure) from None
    except jwt.PyJWTError:
        raise Unauthenticated("Signed with no key the issuer publishes.") from None
    try:
        # The PyJWK, not its bare key: a token whose header names another algorithm than
        # the key's is refused, rather than tried with that key.
        claims = jwt.decode(
            token,
            key,
            algorithms=ALGORITHMS,
            audience=audience,
            issuer=issuer,
            leeway=LEEWAY_S,
            options={"require": ["iss", "sub", "aud", "exp", "iat"]},
        )
    except jwt.PyJWTError as failure:
        raise Unauthenticated(f"{failure}.") from None
    # OpenID Connect Core 1.0, section 3.1.3.7, steps 4 and 5: azp is the client the token
    # was issued to, and a token for several audiences must name it (as the agent's
    # _check_party).
    several = isinstance(claims["aud"], list) and len(claims["aud"]) > 1
    if ("azp" in claims or several) and claims.get("azp") != audience:
        raise Unauthenticated("Not issued to the editor: no azp, or another client.")
    nonce = claims.get("nonce")
    if not isinstance(nonce, str) or not LOGIN_NONCE.fullmatch(nonce):
        raise Unauthenticated("Not from the editor's login: no login nonce.")
    return f"{issuer}#{claims['sub']}"


def current_member(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> str:
    """The member making the call. A plain def, so FastAPI runs it in a thread: fetching
    the issuer's keys blocks."""
    if credentials is None:
        raise Unauthenticated("No ID token.")
    settings = request.app.state.settings
    return member_from(credentials.credentials, settings.oidc_issuers, settings.oidc_audience)


CurrentMember = Annotated[str, Depends(current_member)]
