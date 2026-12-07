"""The test helper that asserts where a URL or a mention points cannot be fooled by a path."""

from __future__ import annotations

import pytest

from tests._hosts import mentions_host, on_host


class TestMentionsHost:
    @pytest.mark.parametrize(
        "text",
        [
            "see https://nvd.nist.gov/vuln/detail/CVE-1",
            "Allowed hosts: api.example.com, cdn.example.com",
            "report to security@example.com",
            "https://sub.nvd.nist.gov/x",
        ],
    )
    def test_a_real_mention_counts(self, text: str) -> None:
        assert mentions_host(text, "nvd.nist.gov") or mentions_host(text, "example.com")

    @pytest.mark.parametrize(
        "text",
        [
            "https://evil.test/nvd.nist.gov",
            "https://evil.test/?u=nvd.nist.gov",
            "file:///tmp/nvd.nist.gov",
            "https://nvd.nist.gov.evil.test/",
            "notnvd.nist.gov",
        ],
    )
    def test_a_host_in_a_path_or_a_lookalike_does_not(self, text: str) -> None:
        assert not mentions_host(text, "nvd.nist.gov")

    def test_on_host_reads_the_host_only(self) -> None:
        assert on_host("https://www.capsulesecurity.io/blog", "capsulesecurity.io")
        assert not on_host("https://evil.test/capsulesecurity.io", "capsulesecurity.io")
