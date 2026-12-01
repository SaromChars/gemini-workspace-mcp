"""Exact opt-in rules for native confirmation; never grant workspace access."""
import re

from .capabilities import reject_secret
from .policy import Fault
from .workspace import parts


_MISSING = object()


def validate_rules(policy, roots, mode, rules=_MISSING):
    """Validate and copy bounded exact-target rules without changing task authority."""
    if rules is _MISSING:
        rules = []
    if not isinstance(rules, list) or len(rules) > 16:
        raise Fault('invalid_approval_rules', 'approval rules must be a list of at most 16 entries')
    if not rules:
        return []
    if getattr(policy, 'allow_native_write_approval', False) is not True or mode != 'read_write':
        raise Fault('approval_disabled', 'native write approval requires enabled policy and read_write grant')
    if not isinstance(roots, dict):
        raise Fault('invalid_approval_rules', 'approval rules require task roots')
    reject_secret(rules)
    result, seen = [], set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {'root', 'path', 'operation', 'expected_sha256'}:
            raise Fault('invalid_approval_rules', 'each approval rule must contain exactly root, path, operation and expected_sha256')
        root, path, operation, expected = (rule[k] for k in ('root', 'path', 'operation', 'expected_sha256'))
        if not isinstance(root, str) or root not in roots:
            raise Fault('invalid_approval_rules', 'approval root must belong to this task')
        parts(path)
        if (operation == 'create' and expected is not None) or (operation == 'update' and
                (not isinstance(expected, str) or re.fullmatch('[0-9a-f]{64}', expected) is None)):
            raise Fault('invalid_approval_rules', 'approval digest does not match the requested operation')
        if operation not in ('create', 'update'):
            raise Fault('invalid_approval_rules', 'approval operation must be create or update')
        if (root, path) in seen:
            raise Fault('invalid_approval_rules', 'approval targets must be unique')
        seen.add((root, path))
        result.append({'root': root, 'path': path, 'operation': operation, 'expected_sha256': expected})
    return result
