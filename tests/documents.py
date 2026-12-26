"""Example documents for the tests, shaped as the agent and the editor build them.

Synthetic throughout: no real keys, people or data.
"""

import base64
import hashlib
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

DIGEST = "sha256:" + "a" * 64
STUDY_ID = "sha256:" + "b" * 64
SIGNATURE = "A" * 86
"""Any 64 bytes in base64url: whoever reads a document checks its signature, not the
coordinator."""


def node_certificate(starts=-1, ends=1):
    """A certificate as an agent makes one, in DER. Its dates are in days from now."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "BioChef node")])
    now = datetime.now(UTC)
    made = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=starts))
        .not_valid_after(now + timedelta(days=ends))
        .sign(key, hashes.SHA256())
    )
    return made.public_bytes(serialization.Encoding.DER)


def fingerprint(der):
    return "sha256:" + hashlib.sha256(der).hexdigest()


def shown(der):
    """What the proxy tells the coordinator about whoever showed this certificate."""
    return {"BioChef-Node-Certificate": base64.b64encode(der).decode()}


SHOWN = {node: node_certificate() for node in ("node-a", "node-b")}
CERTIFICATES = {node: fingerprint(der) for node, der in SHOWN.items()}
"""The site list of the tests: each node and its certificate's fingerprint."""

# The nonce test vector in biochef-infra docs/identity.md. x starts with a zero byte.
MEMBER_KEYS = {
    "signing_key": {
        "kty": "EC",
        "crv": "P-256",
        "x": "AO1cfutKPq_Pj_qgqcxF6mw7pf0zvS0bOTf3G-GON1s",
        "y": "HjpzF_k9FmBSD7iiJq3QrtNRFM_uF0xVckpsACGAf38",
    },
    "result_key": "age1vpw3jerf7764tnxv0jvwg9umcmstqf2zxwvezp4xpeetjxwsgsdsesfryj",
}


def study(**changes):
    """Version 3 of a study: two members who run jobs and one who only receives results."""

    def runs_jobs(member, login):
        return {"member": member, "ls_aai_id": login, "binding_token": "eyJ...", **MEMBER_KEYS}

    return {
        "study_id": STUDY_ID,
        "version": 3,
        "previous_digest": DIGEST,
        "goal": "Allele frequencies of variant X in two cohorts",
        "members": [
            runs_jobs("m-01", "ana"),
            runs_jobs("m-02", "bruno"),
            {"member": "m-03", "result_key": MEMBER_KEYS["result_key"]},
        ],
        "nodes": [
            {"node": node, "encryption_key": DIGEST, "datasets": ["reads"]} for node in CERTIFICATES
        ],
        "output_rules": {
            "aggregates_only": True,
            "min_count": 10,
            "types": ["tsv", "txt"],
            "max_bytes": 1048576,
        },
        "result_recipients": "submitter",
        "ends_at": "2027-06-30T00:00:00Z",
        "proposer": "m-01",
        "signature": {"alg": "ES256", "sig": SIGNATURE},
    } | changes


def draft(**changes):
    """What a study's proposer signs first."""
    return {
        "schema": "biochef.study-draft.v1",
        "goal": "Allele frequencies of variant X in two cohorts",
        "nodes": [{"node": node, "datasets": ["reads"]} for node in CERTIFICATES],
        "proposer": {"ls_aai_id": "ana", "binding_token": "eyJ...", **MEMBER_KEYS},
        "created_at": "2026-12-01T09:00:00Z",
        "signature": {"alg": "ES256", "sig": SIGNATURE},
    } | changes


def node_decision(**changes):
    """A study approval as the agent's node/decisions.py builds it, with every field."""
    return {
        "schema": "biochef.node-decision.v1",
        "node": "node-a",
        "subject_type": "study_version",
        "subject_id": "12",
        "subject_hash": DIGEST,
        "action": "approve",
        "user": "dm.silva",
        "comment": None,
        "at": "2026-10-29T00:00:00Z",
        "reason": None,
        "dac_confirmed": True,
    } | changes


def request_refusal(**changes):
    """The agent's own refusal of a request, as node/requests.py decides it."""
    decision = node_decision(
        subject_type="request",
        subject_id="rq_1",
        subject_hash=None,
        action="refuse",
        user="agent",
        reason="expired",
    )
    del decision["dac_confirmed"]
    return decision | changes


def statement(decision="released", **predicate):
    """A node's statement on a partial: released with one file, or withheld."""
    released = decision == "released"
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "counts.tsv", "digest": {"sha256": "b" * 64}}] if released else [],
        "predicateType": "https://biochef.app/partial/v1",
        "predicate": {
            "request_id": "rq_1",
            "task_id": "tk_1",
            "attempt": 1,
            "study_id": STUDY_ID,
            "study_version": 3,
            "study_digest": DIGEST,
            "workflow_digest": DIGEST,
            "node": "node-a",
            "decision": decision,
            **({"ciphertext_digest": DIGEST, "ciphertext_size": 13672} if released else {}),
            "recipient_keys": [DIGEST],
        }
        | predicate,
    }


def task(node, **job_request):
    """One node's signed request and encrypted payload, as the editor submits it."""
    return {
        "job_request": {
            "request_id": "rq_1",
            "study_id": STUDY_ID,
            "study_version": 3,
            "study_digest": DIGEST,
            "workflow_digest": DIGEST,
            "member": "m-02",
            "node": node,
            "datasets": ["EGAD00001001234"],
            "not_after": "2099-12-01T00:00:00Z",
            "payload_digest": DIGEST,
        }
        | job_request,
        "signature": {"alg": "ES256", "sig": SIGNATURE},
        "payload": {"enc": "age-x25519", "ciphertext": "YWdlLWVuY3J5cHRpb24="},
    }


SEALED = base64.b64encode(b"age-encryption.org/v1\n-> X25519 sealed refresh token").decode()
SEALED_DIGEST = "sha256:" + hashlib.sha256(base64.b64decode(SEALED)).hexdigest()


def acceptance(**changes):
    """A member's signed acceptance of study version 3, naming one sealed token."""
    return {
        "study_id": STUDY_ID,
        "version": 3,
        "digest": DIGEST,
        "member": "m-02",
        "sealed_tokens": {"node-a": SEALED_DIGEST},
        "at": "2026-11-29T10:00:00Z",
        "signature": {"alg": "ES256", "sig": SIGNATURE},
    } | changes
