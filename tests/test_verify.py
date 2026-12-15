"""A verify.py CHECKS-definíciójának statikus ellenőrzése (eszköz nélkül)."""
import re

import pytest

import verify

REQUIRED_KEYS = {"id", "device", "cmd", "expect", "attack"}


def test_checks_are_not_empty():
    assert verify.CHECKS


def test_check_ids_are_unique():
    ids = [check["id"] for check in verify.CHECKS]
    assert len(ids) == len(set(ids))


def test_check_required_keys():
    for check in verify.CHECKS:
        assert REQUIRED_KEYS <= set(check), check


def test_check_devices_are_in_inventory(inventory):
    for check in verify.CHECKS:
        assert check["device"] in inventory["devices"], check["id"]


def test_expect_patterns_are_valid():
    for check in verify.CHECKS:
        assert check["expect"], check["id"]
        for pattern, should_match in check["expect"]:
            assert isinstance(pattern, str), check["id"]
            assert isinstance(should_match, bool), check["id"]
            re.compile(pattern)
        for pattern, should_match in check.get("alt_expect", []):
            assert isinstance(pattern, str), check["id"]
            assert isinstance(should_match, bool), check["id"]
            re.compile(pattern)


def test_no_duplicate_ids_across_devices():
    pairs = [(check["device"], check["id"]) for check in verify.CHECKS]
    assert len(pairs) == len(set(pairs))
