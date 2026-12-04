"""Public contract tests for service control policy evaluation."""

from __future__ import annotations

import hashlib

import pytest

from scpset import (
    action_matches,
    advance_eval,
    evaluate,
    open_eval,
    parse_policy_set,
    policy_digest,
    resource_matches,
    run_policy,
    verify_digest,
)

POLICY = "\n".join([
    "root|Deny|iam:*|*|",
    "root/eng|Allow|s3:*|arn:aws:s3:::eng-*|",
    "root/eng|Deny|ec2:*|*|tag/team=payments",
    "root/prod|Allow|*|*|",
])

REQUEST = {"action": "s3:GetObject", "resource": "arn:aws:s3:::eng-bucket/x", "tags": {}}
PAID = {"action": "ec2:RunInstances", "resource": "arn:aws:ec2:::i/1",
        "tags": {"team": "payments"}}


def canonical(rule):
    condition = "" if rule["condition"] is None else "tag/%s=%s" % rule["condition"]
    return "|".join((rule["path"], rule["effect"], ",".join(rule["actions"]),
                     ",".join(rule["resources"]), condition))


def digest_for(text):
    rules = parse_policy_set(text)["rules"]
    return hashlib.sha256("\n".join(sorted(canonical(rule) for rule in rules)).encode("utf-8")).hexdigest()


def test_policy_set_shape_paths_and_effects() -> None:
    policy = parse_policy_set(POLICY)
    assert len(policy["rules"]) == 4
    assert policy["rules"][1]["actions"] == ("s3:*",)
    with pytest.raises(ValueError):
        parse_policy_set("root|allow|s3:*|*|")
    with pytest.raises(ValueError):
        parse_policy_set("root|Allow|s3:*|*")
    with pytest.raises(ValueError):
        parse_policy_set("root/|Allow|s3:*|*|")
    with pytest.raises(ValueError):
        parse_policy_set("root/Eng|Allow|s3:*|*|")
    with pytest.raises(ValueError):
        parse_policy_set("eng|Allow|s3:*|*|")
    with pytest.raises(ValueError):
        parse_policy_set("root|Allow|S3:*|*|")
    assert evaluate(policy, "root/eng/team1", REQUEST)["verdict"] == "allow"
    assert evaluate(policy, "root/eng", REQUEST)["verdict"] == "allow"
    assert evaluate(policy, "root/engineer", PAID) == {
        "verdict": "allow", "rule": None, "mode": "allow"}


def test_action_and_resource_globs() -> None:
    assert action_matches("s3:Get*", "s3:getobject") is True
    assert action_matches("ec2:*", "ec2:DescribeInstances") is True
    assert action_matches("*", "iam:PassRole") is True
    assert action_matches("s3:GetObject", "s3:GetObjectAcl") is False
    assert resource_matches("arn:aws:s3:::eng-*", "arn:aws:s3:::eng-bucket/x") is True
    assert resource_matches("*", "arn:aws:s3:::eng-bucket/x") is True
    assert resource_matches("arn:aws:s3:::ENG-*", "arn:aws:s3:::eng-bucket/x") is False
    with pytest.raises(ValueError):
        action_matches("", "s3:GetObject")
    with pytest.raises(ValueError):
        resource_matches("*", "")


def test_deny_wins_and_allow_list_applies() -> None:
    policy = parse_policy_set(POLICY)
    allowed = evaluate(policy, "root/eng/team1", REQUEST)
    assert allowed == {"verdict": "allow", "rule": 1, "mode": "allow"}
    assert evaluate(policy, "root/eng/team1", PAID) == {"verdict": "deny", "rule": 2, "mode": "deny"}
    unpaid = dict(PAID, tags={})
    assert evaluate(policy, "root/eng/team1", unpaid) == {
        "verdict": "deny", "rule": None, "mode": "no_allow"}
    assert evaluate(policy, "root/finance", REQUEST) == {"verdict": "allow", "rule": None, "mode": "allow"}
    assert evaluate(policy, "root/prod/app", unpaid)["verdict"] == "allow"


def test_digest_ignores_statement_order() -> None:
    policy = parse_policy_set(POLICY)
    reordered = parse_policy_set("\n".join(reversed(POLICY.split("\n"))))
    assert policy_digest(policy) == digest_for(POLICY)
    assert policy_digest(policy) == policy_digest(reordered)
    digest = policy_digest(policy)
    assert verify_digest(policy, digest) is True
    assert verify_digest(policy, digest.upper()) is True
    flipped = digest[:-1] + ("0" if digest[-1] != "0" else "1")
    assert verify_digest(policy, flipped) is False
    with pytest.raises(ValueError):
        verify_digest(policy, digest[:63])


def test_run_walks_every_stage() -> None:
    digest = digest_for(POLICY)
    assert run_policy(POLICY, "root/eng/team1", REQUEST, digest) == {
        "verdict": "allow",
        "stage": "verdict",
        "reason": "",
        "rule": 1,
        "mode": "allow",
        "digest_ok": True,
    }
    assert run_policy(POLICY, "root/eng/team1", PAID, digest) == {
        "verdict": "deny",
        "stage": "deny",
        "reason": "denied",
        "rule": 2,
        "mode": "deny",
        "digest_ok": True,
    }
    session = open_eval(POLICY, "root/eng/team1", REQUEST, digest)
    with pytest.raises(ValueError):
        advance_eval(session, "deny")
    assert session["stage"] == "ingest"
    assert run_policy(POLICY, "root/eng/team1", dict(PAID, tags={}), digest)["mode"] == "no_allow"




