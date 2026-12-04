"""Service control policy sets: path inheritance, action and resource globs,
deny precedence, allow list semantics and the evaluation stage machine.

A policy set is one statement per line with five pipe separated fields: path,
effect, actions, resources and an optional tag condition.  Evaluation walks
``ingest -> attach -> deny -> allow -> verdict``.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import re

VERSION = "1"
STAGES = ("ingest", "attach", "deny", "allow", "verdict")
EFFECTS = ("Allow", "Deny")
MAX_RULES = 12
MAX_ITEMS = 8
MAX_PATH = 6
ERROR = "invalid policy set"
_PATH_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_ACTION_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789:*")
_ARN_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789:/*?-_.")
_EMPTY = {
    "verdict": "none",
    "stage": "ingest",
    "reason": "malformed",
    "rule": None,
    "mode": None,
    "digest_ok": False,
}


def _text(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    return value


def _path(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    parts = value.split("/")
    if not 1 <= len(parts) <= MAX_PATH:
        raise ValueError(ERROR)
    if parts[0] != "root":
        raise ValueError(ERROR)
    for part in parts:
        if not part or not set(part) <= _PATH_CHARS:
            raise ValueError(ERROR)
    return value


def _items(field, charset):
    parts = [part.strip() for part in field.split(",")]
    if not 1 <= len(parts) <= MAX_ITEMS:
        raise ValueError(ERROR)
    if any(not part for part in parts):
        raise ValueError(ERROR)
    for part in parts:
        if not set(part) <= charset:
            raise ValueError(ERROR)
    if len(set(parts)) != len(parts):
        raise ValueError(ERROR)
    return tuple(parts)


def _condition(field):
    value = field.strip()
    if not value:
        return None
    if value.count("=") != 1:
        raise ValueError(ERROR)
    key, _, expected = value.partition("=")
    if not key.startswith("tag/") or len(key) <= 4:
        raise ValueError(ERROR)
    if not expected:
        raise ValueError(ERROR)
    return (key[4:], expected)


def parse_policy_set(text):
    """Return the statements of one policy set in document order."""
    value = _text(text)
    lines = [line.strip() for line in value.split("\n")]
    lines = [line for line in lines if line]
    if not 1 <= len(lines) <= MAX_RULES:
        raise ValueError(ERROR)
    rules = []
    for line in lines:
        parts = line.split("|")
        if len(parts) != 5:
            raise ValueError(ERROR)
        path = _path(parts[0].strip())
        effect = parts[1].strip()
        if effect not in EFFECTS:
            raise ValueError(ERROR)
        actions = _items(parts[2], _ACTION_CHARS)
        resources = _items(parts[3], _ARN_CHARS)
        condition = _condition(parts[4])
        rules.append({
            "path": path,
            "effect": effect,
            "actions": actions,
            "resources": resources,
            "condition": condition,
        })
    return {"rules": tuple(rules)}


def _applies(rule, account_path):
    """Return True when the statement path covers the account path.

    Inheritance is decided per whole segment: the account path either equals
    the statement path or continues it after a slash.
    """
    path = _path(rule["path"])
    account = _path(account_path)
    return account == path or account.startswith(path + "/")


def _glob(pattern, value):
    expression = "".join(
        ".*" if char == "*" else re.escape(char) for char in pattern
    )
    return re.fullmatch(expression, value, flags=re.DOTALL) is not None


def action_matches(pattern, action):
    """Return True when one action pattern covers the requested action."""
    if not isinstance(pattern, str) or not isinstance(action, str):
        raise ValueError(ERROR)
    if not pattern or not action:
        raise ValueError(ERROR)
    return _glob(pattern.casefold(), action.casefold())


def resource_matches(pattern, arn):
    """Return True when one resource pattern covers the requested ARN."""
    if not isinstance(pattern, str) or not isinstance(arn, str):
        raise ValueError(ERROR)
    if not pattern or not arn:
        raise ValueError(ERROR)
    return _glob(pattern, arn)


def _condition_holds(condition, tags):
    if condition is None:
        return True
    if not isinstance(tags, dict):
        return False
    return tags.get(condition[0]) == condition[1]


def _request(value):
    if not isinstance(value, dict):
        raise ValueError(ERROR)
    for field in ("action", "resource"):
        if not isinstance(value.get(field), str) or not value[field]:
            raise ValueError(ERROR)
    if not isinstance(value.get("tags", {}), dict):
        raise ValueError(ERROR)
    return value


def _rule_matches(rule, request, account_path):
    if not _applies(rule, account_path):
        return False
    if not any(action_matches(pattern, request["action"]) for pattern in rule["actions"]):
        return False
    if not any(resource_matches(pattern, request["resource"]) for pattern in rule["resources"]):
        return False
    return _condition_holds(rule["condition"], request.get("tags", {}))


def evaluate(policy_set, account_path, request):
    """Return deny on any matching deny, else honour the allow list."""
    if not isinstance(policy_set, dict) or "rules" not in policy_set:
        raise ValueError(ERROR)
    _path(account_path)
    request = _request(request)
    rules = policy_set["rules"]

    # Deny statements win regardless of document order.
    for index, rule in enumerate(rules):
        if rule["effect"] == "Deny" and _rule_matches(rule, request, account_path):
            return {"verdict": "deny", "rule": index, "mode": "deny"}

    # An allow statement anywhere on the account path switches the account
    # from the default allow to an explicit allow list.
    allow_mode = any(
        rule["effect"] == "Allow" and _applies(rule, account_path)
        for rule in rules
    )
    allowed = None
    for index, rule in enumerate(rules):
        if rule["effect"] != "Allow":
            continue
        if not _rule_matches(rule, request, account_path):
            continue
        if allowed is None:
            allowed = index

    if not allow_mode:
        return {"verdict": "allow", "rule": None, "mode": "allow"}
    if allowed is None:
        return {"verdict": "deny", "rule": None, "mode": "no_allow"}
    return {"verdict": "allow", "rule": allowed, "mode": "allow"}


def _canonical(rule):
    condition = "" if rule["condition"] is None else "tag/%s=%s" % rule["condition"]
    return "|".join((
        rule["path"],
        rule["effect"],
        ",".join(rule["actions"]),
        ",".join(rule["resources"]),
        condition,
    ))


def policy_digest(policy_set):
    """Return the order independent SHA-256 of all statements."""
    if not isinstance(policy_set, dict) or "rules" not in policy_set:
        raise ValueError(ERROR)
    parts = [_canonical(rule) for rule in policy_set["rules"]]
    return hashlib.sha256("\n".join(sorted(parts)).encode("utf-8")).hexdigest()


def _digest(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    given = value.strip().lower()
    if len(given) != 64 or set(given) - set("0123456789abcdef"):
        raise ValueError(ERROR)
    return given


def verify_digest(policy_set, digest):
    """Return True only when the pinned digest equals the whole digest."""
    given = _digest(digest)
    return hmac.compare_digest(given, policy_digest(policy_set))


def open_eval(policy_text, account_path, request, digest):
    """Open an evaluation in the ingest stage.

    Ingest only captures the caller's inputs; account path, request fields
    and digest are all validated when the evaluation is attached.
    """
    return {
        "stage": "ingest",
        "policy_text": copy.deepcopy(policy_text),
        "account_path": copy.deepcopy(account_path),
        "request": copy.deepcopy(request),
        "digest": copy.deepcopy(digest),
        "policy": None,
        "denied": None,
        "allow_mode": False,
        "allowed": None,
        "result": None,
    }


def advance_eval(session, stage):
    """Advance an evaluation exactly one stage."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError(ERROR)
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError(ERROR)
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError(ERROR)
    state = copy.deepcopy(session)
    state["stage"] = stage
    if stage == "attach":
        account_path = _path(state["account_path"])
        request = _request(state["request"])
        digest = _digest(state["digest"])
        policy = parse_policy_set(state["policy_text"])
        if not verify_digest(policy, digest):
            raise ValueError(ERROR)
        state["account_path"] = account_path
        state["request"] = request
        state["digest"] = digest
        state["policy"] = policy
    elif stage == "deny":
        if state["policy"] is None:
            raise ValueError(ERROR)
        denied = None
        for index, rule in enumerate(state["policy"]["rules"]):
            if rule["effect"] != "Deny":
                continue
            if _rule_matches(rule, state["request"], state["account_path"]):
                denied = index
                break
        state["denied"] = denied
    elif stage == "allow":
        if state["policy"] is None:
            raise ValueError(ERROR)
        allow_mode = False
        allowed = None
        for index, rule in enumerate(state["policy"]["rules"]):
            if rule["effect"] != "Allow":
                continue
            if not _applies(rule, state["account_path"]):
                continue
            allow_mode = True
            if allowed is None and _rule_matches(rule, state["request"], state["account_path"]):
                allowed = index
        state["allow_mode"] = allow_mode
        state["allowed"] = allowed
    else:
        if state["policy"] is None:
            raise ValueError(ERROR)
        if state["denied"] is not None:
            state["result"] = {"verdict": "deny", "rule": state["denied"], "mode": "deny"}
        elif state["allow_mode"] and state["allowed"] is None:
            state["result"] = {"verdict": "deny", "rule": None, "mode": "no_allow"}
        else:
            state["result"] = {"verdict": "allow", "rule": state["allowed"], "mode": "allow"}
    return state


def run_policy(policy_text, account_path, request, digest):
    """Walk every stage and return one atomic service control verdict."""
    result = dict(_EMPTY)
    try:
        session = open_eval(policy_text, account_path, request, digest)
    except ValueError:
        return result
    result["stage"] = "attach"
    result["reason"] = "bad_policy"
    try:
        session = advance_eval(session, "attach")
    except ValueError:
        return result
    result["digest_ok"] = True
    result["stage"] = "deny"
    result["reason"] = "denied"
    try:
        session = advance_eval(session, "deny")
    except ValueError:
        return result
    if session["denied"] is not None:
        result["verdict"] = "deny"
        result["rule"] = session["denied"]
        result["mode"] = "deny"
        return result
    result["stage"] = "allow"
    result["reason"] = "no_allow"
    try:
        session = advance_eval(session, "allow")
    except ValueError:
        return result
    result["stage"] = "verdict"
    result["reason"] = ""
    try:
        session = advance_eval(session, "verdict")
    except ValueError:
        return result
    result["verdict"] = session["result"]["verdict"]
    result["rule"] = session["result"]["rule"]
    result["mode"] = session["result"]["mode"]
    return result


__all__ = [
    "VERSION",
    "STAGES",
    "EFFECTS",
    "MAX_RULES",
    "parse_policy_set",
    "action_matches",
    "resource_matches",
    "evaluate",
    "policy_digest",
    "verify_digest",
    "open_eval",
    "advance_eval",
    "run_policy",
]
