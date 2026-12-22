"""The rules the request and response models enforce."""

import base64
import hashlib
import json

import pytest
import rfc8785
from pydantic import ValidationError

from coordinator.agent import study_version
from coordinator.models import (
    MAX_PAYLOAD_CHARS,
    AcceptanceSubmission,
    Approval,
    JobSubmission,
    Member,
    Partial,
    ResultMember,
    SignedJobRequest,
    Statement,
    StudyVersion,
    TaskDecision,
    TaskEnvelope,
    TaskEvent,
    TaskRefusal,
)
from tests.documents import (
    MEMBER_KEYS,
    SEALED,
    SEALED_DIGEST,
    SIGNATURE,
    STUDY_ID,
    acceptance_submission,
    node_decision,
    request_refusal,
    statement,
    task,
)


def dump(model):
    return model.model_dump(mode="json", by_alias=True, exclude_unset=True)


def keys(**changes):
    return {
        "member": "m-02",
        "ls_aai_id": "d4e5f6...@lifescience-ri.eu",
        **MEMBER_KEYS,
        "binding_token": "eyJhbGciOiJSUzI1NiIs...",
    } | changes


def signing_key(**changes):
    return MEMBER_KEYS["signing_key"] | changes


# Member keys: hashed exactly as sent into the binding token's nonce, so never normalised.


def test_the_identity_test_vector_is_accepted_and_kept_as_sent():
    body = keys()
    assert dump(Member.model_validate(body)) == body


def test_a_coordinate_whose_last_bits_are_set_is_refused():
    # 43 characters hold 258 bits, so "t" decodes to the same bytes as "s".
    x = MEMBER_KEYS["signing_key"]["x"]
    assert x.endswith("s")
    with pytest.raises(ValidationError, match="canonical"):
        Member.model_validate(keys(signing_key=signing_key(x=x[:-1] + "t")))


@pytest.mark.parametrize("field", ["kid", "alg", "use"])
def test_a_signing_key_with_more_than_kty_crv_x_and_y_is_refused(field):
    with pytest.raises(ValidationError, match="Extra inputs"):
        Member.model_validate(keys(signing_key=signing_key(**{field: "x"})))


def test_a_result_key_in_uppercase_is_refused():
    with pytest.raises(ValidationError):
        Member.model_validate(keys(result_key=MEMBER_KEYS["result_key"].upper()))


# Node decisions: the coordinator passes them on, so it must keep them as signed.


@pytest.mark.parametrize(
    "decision",
    [
        node_decision(at="2026-10-29T00:00:00.000Z"),
        node_decision(subject_type="workflow_version", user="agent", dac_confirmed=None),
        node_decision(action="withdraw", reason="superseded", dac_confirmed=None),
    ],
    ids=["study approval", "workflow approval by the agent", "superseded withdrawal"],
)
def test_a_decision_comes_back_byte_for_byte_as_the_node_signed_it(decision):
    if decision["dac_confirmed"] is None:
        del decision["dac_confirmed"]  # the agent leaves it out of other decisions
    signed = rfc8785.dumps(decision)
    approval = Approval.model_validate(
        {"decision_id": 1, "decision": json.loads(signed), "signature": SIGNATURE}
    )
    assert rfc8785.dumps(dump(approval)["decision"]) == signed


def test_a_number_written_as_a_string_is_refused_not_converted():
    with pytest.raises(ValidationError):
        Approval.model_validate(
            {"decision_id": "1", "decision": node_decision(), "signature": SIGNATURE}
        )


def test_a_decision_time_without_its_zone_is_refused():
    with pytest.raises(ValidationError, match="zone"):
        Approval.model_validate(
            {
                "decision_id": 1,
                "decision": node_decision(at="2026-10-29T00:00:00"),
                "signature": SIGNATURE,
            }
        )


@pytest.mark.parametrize(
    "decision",
    [
        {k: v for k, v in node_decision().items() if k != "dac_confirmed"},
        node_decision(subject_type="workflow_version"),
        node_decision(action="refuse"),
    ],
    ids=["study approval without it", "workflow approval with it", "study refusal with it"],
)
def test_dac_confirmed_comes_with_a_study_approval_and_nothing_else(decision):
    with pytest.raises(ValidationError, match="dac_confirmed"):
        Approval.model_validate({"decision_id": 1, "decision": decision, "signature": SIGNATURE})


# Task verdicts and events: codes only, so nothing about the data leaves the node.


def refusal(**changes):
    return {"decision_id": 9, "decision": request_refusal(**changes), "signature": SIGNATURE}


def test_a_refused_verdict_carries_the_nodes_signed_refusal():
    TaskDecision.model_validate({"verdict": "refused", "refusal": refusal()})
    with pytest.raises(ValidationError, match="signed refusal"):
        TaskDecision.model_validate({"verdict": "refused"})
    with pytest.raises(ValidationError, match="signed refusal"):
        TaskDecision.model_validate({"verdict": "accepted", "refusal": refusal()})


@pytest.mark.parametrize(
    "changes",
    [{"reason": "the file was too big"}, {"subject_hash": "sha256:" + "a" * 64}],
    ids=["free text reason", "subject_hash"],
)
def test_a_refusal_is_a_known_code_on_a_request_with_no_digest(changes):
    with pytest.raises(ValidationError):
        TaskRefusal.model_validate(refusal(**changes))


def test_a_request_under_a_study_that_has_ended_is_refused_with_its_own_code():
    refused = TaskRefusal.model_validate(refusal(reason="study_ended"))
    assert refused.decision.reason == "study_ended"


def test_a_failed_state_and_only_a_failed_state_has_a_reason():
    TaskEvent.model_validate(
        {"seq": 1, "at": "2026-11-26T10:00:00Z", "state": "failed", "reason": "executor_error"}
    )
    for event in [
        {"state": "failed"},
        {"state": "running", "reason": "executor_error"},
        {"state": "failed", "reason": "Traceback (most recent call last)"},
    ]:
        with pytest.raises(ValidationError):
            TaskEvent.model_validate({"seq": 1, "at": "2026-11-26T10:00:00Z"} | event)


# Partials: the node's signature covers whether a result left and which bytes hold it.


@pytest.mark.parametrize("decision", ["released", "withheld"])
def test_a_statement_comes_back_byte_for_byte_as_the_node_signed_it(decision):
    signed = rfc8785.dumps(statement(decision))
    assert rfc8785.dumps(dump(Statement.model_validate(json.loads(signed)))) == signed


@pytest.mark.parametrize(
    "document",
    [
        statement("released", ciphertext_digest=None),
        statement("released", ciphertext_size=None),
        statement("released") | {"subject": []},
    ],
    ids=["no ciphertext_digest", "no ciphertext_size", "no files"],
)
def test_a_released_statement_names_its_files_and_its_ciphertext(document):
    with pytest.raises(ValidationError, match="released"):
        Statement.model_validate(document)


@pytest.mark.parametrize(
    "document",
    [
        statement("withheld", ciphertext_digest="sha256:" + "a" * 64),
        statement("withheld", ciphertext_size=10),
        statement("withheld") | {"subject": statement("released")["subject"]},
    ],
    ids=["ciphertext_digest", "ciphertext_size", "files"],
)
def test_a_withheld_statement_names_no_files_and_no_ciphertext(document):
    with pytest.raises(ValidationError, match="withheld"):
        Statement.model_validate(document)


def test_a_withheld_statement_may_say_its_ciphertext_is_null():
    # The agent writes the absent values as null, and signs them that way.
    Statement.model_validate(statement("withheld", ciphertext_digest=None, ciphertext_size=None))


def test_the_decision_is_not_outside_the_signed_statement():
    with pytest.raises(ValidationError, match="Extra inputs"):
        Statement.model_validate(statement("released") | {"decision": "released"})


def partial(decision, ciphertext):
    return {
        "node": "biodata-pt",
        "attempt": 1,
        "statement": statement(decision),
        "signature": SIGNATURE,
        "ciphertext": ciphertext,
    }


def test_a_partial_carries_its_ciphertext_only_when_released():
    Partial.model_validate(partial("released", "YWdl"))
    Partial.model_validate(partial("withheld", None))
    with pytest.raises(ValidationError, match="ciphertext"):
        Partial.model_validate(partial("released", None))
    with pytest.raises(ValidationError, match="ciphertext"):
        Partial.model_validate(partial("withheld", "YWdl"))


# Jobs: one request, signed once per node.


def test_a_job_has_one_task_per_node_under_its_request_id():
    JobSubmission.model_validate({"request_id": "rq_1", "tasks": [task("a"), task("b")]})


@pytest.mark.parametrize(
    ("tasks", "message"),
    [
        ([task("a"), task("b", request_id="rq_2")], "request_id"),
        ([task("a"), task("a")], "one task per node"),
        ([task("a"), task("b", workflow_digest="sha256:" + "c" * 64)], "same study version"),
        ([task("a"), task("b", study_version=2)], "same study version"),
        ([task("a"), task("b", member="m-01")], "same study version"),
    ],
    ids=[
        "another request_id",
        "a node twice",
        "another workflow",
        "another version",
        "another member",
    ],
)
def test_a_job_whose_tasks_disagree_is_refused(tasks, message):
    with pytest.raises(ValidationError, match=message):
        JobSubmission.model_validate({"request_id": "rq_1", "tasks": tasks})


# The member's token beside each request: exactly the one the request names, or none. The
# editor submits a request and the coordinator delivers it, so both models hold the rule.

TOKEN = {"enc": "age-x25519", "ciphertext": SEALED}
LONGEST_PAYLOAD = base64.b64encode(bytes(786_432)).decode()
CARRIERS = pytest.mark.parametrize("model", [SignedJobRequest, TaskEnvelope])


def sent(model, sealed_token=None, ciphertext=None, **job_request):
    """One node's request as the editor submits it, or as the coordinator delivers it."""
    document = task("biodata-pt", **job_request)
    if sealed_token is not None:
        document["sealed_token"] = sealed_token
    if ciphertext is not None:
        document["payload"]["ciphertext"] = ciphertext
    if model is TaskEnvelope:
        document |= {"task_id": "tk_1", "attempt": 1, "lease_id": "ls_1"}
    return model.model_validate(document)


@CARRIERS
def test_a_request_carries_the_sealed_token_it_names(model):
    sent(model, TOKEN, token_digest=SEALED_DIGEST)


@CARRIERS
def test_a_request_without_a_token_leaves_without_token_digest(model):
    assert "token_digest" not in dump(sent(model))["job_request"]


@CARRIERS
@pytest.mark.parametrize(
    ("token", "digest", "message"),
    [
        ({"enc": "age-x25519", "ciphertext": "YWdl"}, SEALED_DIGEST, "not the one"),
        ({"enc": "age-x25519", "ciphertext": "not base64!"}, SEALED_DIGEST, "base64"),
        (TOKEN, None, "exactly when"),
        (None, SEALED_DIGEST, "exactly when"),
        (
            {"enc": "age-x25519", "ciphertext": ""},
            "sha256:" + hashlib.sha256(b"").hexdigest(),
            "at least 1",
        ),
    ],
    ids=["another token", "not base64", "no digest", "no token", "empty token"],
)
def test_a_request_whose_token_disagrees_is_refused(model, token, digest, message):
    with pytest.raises(ValidationError, match=message):
        sent(model, token, token_digest=digest)


@CARRIERS
def test_a_payload_at_its_limit_is_accepted(model):
    assert len(LONGEST_PAYLOAD) == MAX_PAYLOAD_CHARS
    sent(model, ciphertext=LONGEST_PAYLOAD)


@CARRIERS
def test_a_payload_past_its_limit_is_refused(model):
    with pytest.raises(ValidationError, match="at most"):
        sent(model, ciphertext=LONGEST_PAYLOAD + "AAAA")


# Study versions: who can run jobs, until when, and the proposer's signature.


def study(**changes):
    return dump(study_version(STUDY_ID, 3)) | changes


def test_a_study_version_with_a_result_only_member_comes_back_as_signed():
    signed = rfc8785.dumps(study(ends_at="2027-06-30T00:00:00.000Z"))
    document = StudyVersion.model_validate(json.loads(signed))
    assert rfc8785.dumps(dump(document)) == signed
    assert isinstance(document.members[2], ResultMember)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"proposer": "m-03"}, "proposer"),
        ({"proposer": "m-09"}, "proposer"),
        ({"members": study()["members"] + [study()["members"][2]]}, "once"),
        ({"ends_at": "2027-06-30T00:00:00"}, "zone"),
        ({"signature": "MEQC..."}, "Signature"),
        (
            {"members": study()["members"][:2] + [study()["members"][2] | {"member": "m" * 65}]},
            "at most 64",
        ),
    ],
    ids=[
        "result-only proposer",
        "unlisted proposer",
        "member twice",
        "no zone",
        "bare signature",
        "member id too long",
    ],
)
def test_a_study_version_that_breaks_the_rules_is_refused(changes, message):
    with pytest.raises(ValidationError, match=message):
        StudyVersion.model_validate(study(**changes))


def test_a_study_version_without_ends_at_is_refused():
    document = study()
    del document["ends_at"]
    with pytest.raises(ValidationError, match="ends_at"):
        StudyVersion.model_validate(document)


@pytest.mark.parametrize(
    ("field", "value"),
    [("binding_token", "eyJ"), ("signing_key", MEMBER_KEYS["signing_key"])],
    ids=["binding_token", "signing_key"],
)
def test_a_result_only_member_has_no_login_token_and_no_signing_key(field, value):
    member = {"member": "m-03", "result_key": MEMBER_KEYS["result_key"], field: value}
    with pytest.raises(ValidationError, match=rf"ResultMember\.{field}\s+Extra inputs"):
        StudyVersion.model_validate(study(members=study()["members"][:2] + [member]))


# Acceptances: each sealed token is the one the member signed for.


def test_an_acceptance_with_the_tokens_it_names_is_accepted():
    AcceptanceSubmission.model_validate(acceptance_submission())


@pytest.mark.parametrize(
    ("tokens", "changes", "message"),
    [
        ({"biodata-pt": {"enc": "age-x25519", "ciphertext": "YWdl"}}, {}, "not the one"),
        ({"biodata-pt": {"enc": "age-x25519", "ciphertext": "not base64!"}}, {}, "base64"),
        ({}, {}, "one sealed token"),
        (None, {"sealed_tokens": {}}, "at least 1"),
        (
            {"ifb-fr": {"enc": "age-x25519", "ciphertext": SEALED}},
            {},
            "one sealed token",
        ),
    ],
    ids=["another token", "not base64", "missing token", "no nodes", "another node"],
)
def test_an_acceptance_whose_tokens_disagree_is_refused(tokens, changes, message):
    with pytest.raises(ValidationError, match=message):
        AcceptanceSubmission.model_validate(acceptance_submission(tokens, **changes))


@pytest.mark.parametrize(
    "changes",
    [
        {"digest": "sha256:" + "A" * 64},
        {"sealed_tokens": {"biodata-pt": SEALED_DIGEST[:-1]}},
        {"licenses": {"biodata-pt": [{"id": 7, "digest": "ab" * 32}]}},
    ],
    ids=["study digest in uppercase", "token digest too short", "license digest without sha256:"],
)
def test_a_digest_is_sha256_and_64_lowercase_hex_digits(changes):
    with pytest.raises(ValidationError, match="should match pattern"):
        AcceptanceSubmission.model_validate(acceptance_submission(**changes))


# Licenses: a node accepts in REMS only those the member names, per node.

LICENSE = {"id": 7, "digest": "sha256:" + "ab" * 32}


def test_an_acceptance_names_no_licenses_unless_given():
    parsed = AcceptanceSubmission.model_validate(acceptance_submission())
    assert parsed.acceptance.licenses == {}
    assert "licenses" not in parsed.acceptance.model_dump(exclude_unset=True)


def test_an_acceptance_names_the_licenses_it_accepts_per_node():
    parsed = AcceptanceSubmission.model_validate(
        acceptance_submission(licenses={"biodata-pt": [LICENSE, LICENSE | {"id": 8}]})
    )
    assert [lic.id for lic in parsed.acceptance.licenses["biodata-pt"]] == [7, 8]


@pytest.mark.parametrize(
    ("licenses", "message"),
    [
        ({"ifb-fr": [LICENSE]}, "only for nodes"),
        ({"biodata-pt": [LICENSE, LICENSE]}, "named once"),
        ({"biodata-pt": [LICENSE | {"id": "7"}]}, "valid integer"),
        ({"biodata-pt": [LICENSE | {"text": "I agree"}]}, "Extra inputs"),
        ({"biodata-pt": [{"id": 7}]}, "digest"),
    ],
    ids=["another node", "twice", "id as text", "unknown field", "no digest"],
)
def test_an_acceptance_with_bad_licenses_is_refused(licenses, message):
    with pytest.raises(ValidationError, match=message):
        AcceptanceSubmission.model_validate(acceptance_submission(licenses=licenses))


# Limits: the coordinator never stores an unbounded acceptance.


def bounded(nodes=1, node_chars=10, licenses=0, member="m-02", ciphertext=SEALED):
    """An acceptance with this many nodes, each with its token, and licenses at the first."""
    names = [f"{i:02}".ljust(node_chars, "n") for i in range(nodes)]
    digest = "sha256:" + hashlib.sha256(base64.b64decode(ciphertext)).hexdigest()
    return acceptance_submission(
        {name: {"enc": "age-x25519", "ciphertext": ciphertext} for name in names},
        member=member,
        sealed_tokens={name: digest for name in names},
        licenses={names[0]: [LICENSE | {"id": i} for i in range(licenses)]},
    )


def test_an_acceptance_at_every_limit_is_accepted():
    longest = base64.b64encode(bytes(12_288)).decode()
    assert len(longest) == 16_384
    AcceptanceSubmission.model_validate(
        bounded(nodes=64, node_chars=64, licenses=32, member="m" * 64, ciphertext=longest)
    )


@pytest.mark.parametrize(
    "document",
    [
        bounded(member="m" * 65),
        bounded(node_chars=65),
        acceptance_submission({}, sealed_tokens={f"{i:02}": SEALED_DIGEST for i in range(65)}),
        bounded(licenses=33),
        bounded(ciphertext=base64.b64encode(bytes(12_291)).decode()),
        acceptance_submission(
            {f"{i:02}": {"enc": "age-x25519", "ciphertext": SEALED} for i in range(65)}
        ),
        acceptance_submission(licenses={f"{i:02}": [LICENSE] for i in range(65)}),
    ],
    ids=[
        "member id",
        "node name",
        "nodes",
        "licenses at a node",
        "sealed token",
        "tokens sent",
        "nodes with licenses",
    ],
)
def test_an_acceptance_past_a_limit_is_refused(document):
    with pytest.raises(ValidationError, match="at most"):
        AcceptanceSubmission.model_validate(document)
