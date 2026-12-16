"""Tests for merge-train PR merge retry, merged-state recovery, and orphan cleanup."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx2
import pytest

from goldbach_ci.master import git_repo as git_repo_mod
from goldbach_ci.master.git_repo import ProofRepoManager
from goldbach_ci.shared.config import GitHubSyncConfig


def _make_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ProofRepoManager:
    repo = ProofRepoManager(
        GitHubSyncConfig(
            enabled=True,
            repo="Goldbach-Proofs/goldbach-proofs",
            remote_url="https://github.com/Goldbach-Proofs/goldbach-proofs.git",
            target_branch="main",
            local_git_dir=str(tmp_path / "mirror"),
            dry_run=False,
        )
    )
    monkeypatch.setattr(repo, "_get_auth_token", lambda: "ghp_test")
    monkeypatch.setattr(git_repo_mod, "_PR_MERGE_RETRY_DELAYS_S", (0.0, 0.0))
    return repo


def _http_status_error(method: str, url: str, status_code: int) -> httpx2.HTTPStatusError:
    req = httpx2.Request(method, url)
    resp = httpx2.Response(status_code, request=req)
    return httpx2.HTTPStatusError(f"HTTP {status_code}", request=req, response=resp)


class _Resp:
    def __init__(self, payload: dict[str, Any], *, status_code: int = 200, url: str = "https://api.github.com") -> None:
        self._payload = payload
        self.status_code = status_code
        self._url = url

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise _http_status_error("PUT", self._url, self.status_code)

    def json(self) -> dict[str, Any]:
        return self._payload


@pytest.mark.asyncio
async def test_open_and_merge_pr_retries_transient_500_and_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path, monkeypatch)
    calls: list[tuple[str, str]] = []
    put_statuses = [500, 200]

    class _FakeClient:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *_a: Any) -> bool:
            return False

        async def post(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("POST", url))
            return _Resp({"number": 11765, "html_url": "https://github.com/Goldbach-Proofs/goldbach-proofs/pull/11765"})

        async def put(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("PUT", url))
            code = put_statuses.pop(0)
            return _Resp({"sha": "a" * 40} if code == 200 else {}, status_code=code, url=url)

        async def get(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("GET", url))
            return _Resp({"merged": False, "merge_commit_sha": None})

        async def patch(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("PATCH", url))
            return _Resp({"state": "closed"})

        async def delete(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("DELETE", url))
            return _Resp({})

    monkeypatch.setattr("goldbach_ci.master.git_repo.httpx2.AsyncClient", _FakeClient)
    pr_url, pr_num, merged_sha = await repo._open_and_merge_pr(
        [({"task_id": "L-test", "module": "Conjectures.Test.A", "kind": "verify_proof", "submitter": "alice"}, "abc")],
        "ci-v4/merge-train-1",
        "main",
    )
    assert pr_url.endswith("/pull/11765")
    assert pr_num == 11765
    assert merged_sha == "a" * 40
    assert [m for m, _ in calls] == ["POST", "PUT", "GET", "PUT", "DELETE"]


@pytest.mark.asyncio
async def test_open_and_merge_pr_recovers_when_500_occurred_after_merge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path, monkeypatch)
    calls: list[tuple[str, str]] = []

    class _FakeClient:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *_a: Any) -> bool:
            return False

        async def post(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("POST", url))
            return _Resp({"number": 11766, "html_url": "https://github.com/Goldbach-Proofs/goldbach-proofs/pull/11766"})

        async def put(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("PUT", url))
            return _Resp({}, status_code=500, url=url)

        async def get(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("GET", url))
            return _Resp({"merged": True, "merge_commit_sha": "b" * 40})

        async def patch(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("PATCH", url))
            return _Resp({})

        async def delete(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("DELETE", url))
            return _Resp({})

    monkeypatch.setattr("goldbach_ci.master.git_repo.httpx2.AsyncClient", _FakeClient)
    pr_url, pr_num, merged_sha = await repo._open_and_merge_pr(
        [({"task_id": "L-test", "module": "Conjectures.Test.A", "kind": "verify_proof", "submitter": "alice"}, "abc")],
        "ci-v4/merge-train-2",
        "main",
    )
    assert pr_url.endswith("/pull/11766")
    assert pr_num == 11766
    assert merged_sha == "b" * 40
    assert [m for m, _ in calls] == ["POST", "PUT", "GET", "DELETE"]


@pytest.mark.asyncio
async def test_open_and_merge_pr_closes_orphan_and_deletes_branch_when_retries_exhausted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path, monkeypatch)
    calls: list[tuple[str, str, Any]] = []

    class _FakeClient:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *_a: Any) -> bool:
            return False

        async def post(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("POST", url, None))
            return _Resp({"number": 11767, "html_url": "https://github.com/Goldbach-Proofs/goldbach-proofs/pull/11767"})

        async def put(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("PUT", url, None))
            return _Resp({}, status_code=500, url=url)

        async def get(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("GET", url, None))
            return _Resp({"merged": False})

        async def patch(self, url: str, **kw: Any) -> _Resp:
            calls.append(("PATCH", url, kw.get("json")))
            return _Resp({"state": "closed"})

        async def delete(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("DELETE", url, None))
            return _Resp({})

    monkeypatch.setattr("goldbach_ci.master.git_repo.httpx2.AsyncClient", _FakeClient)
    with pytest.raises(httpx2.HTTPStatusError):
        await repo._open_and_merge_pr(
            [({"task_id": "L-test", "module": "Conjectures.Test.A", "kind": "verify_proof", "submitter": "alice"}, "abc")],
            "ci-v4/merge-train-3",
            "main",
        )
    # 3 attempts (initial + 2 retries), each probed with GET, then PATCH close + DELETE branch
    assert [m for m, _, _ in calls] == ["POST", "PUT", "GET", "PUT", "GET", "PUT", "GET", "PATCH", "DELETE"]
    assert calls[-2][1].endswith("/pulls/11767")
    assert calls[-2][2] == {"state": "closed"}
    assert calls[-1][1].endswith("/git/refs/heads/ci-v4/merge-train-3")


@pytest.mark.asyncio
async def test_open_and_merge_pr_does_not_retry_409_conflict_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path, monkeypatch)
    calls: list[tuple[str, str]] = []

    class _FakeClient:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *_a: Any) -> bool:
            return False

        async def post(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("POST", url))
            return _Resp({"number": 11768, "html_url": "https://github.com/Goldbach-Proofs/goldbach-proofs/pull/11768"})

        async def put(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("PUT", url))
            return _Resp({}, status_code=409, url=url)

        async def get(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("GET", url))
            return _Resp({"merged": False})

        async def patch(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("PATCH", url))
            return _Resp({"state": "closed"})

        async def delete(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("DELETE", url))
            return _Resp({})

    monkeypatch.setattr("goldbach_ci.master.git_repo.httpx2.AsyncClient", _FakeClient)
    with pytest.raises(httpx2.HTTPStatusError):
        await repo._open_and_merge_pr(
            [({"task_id": "L-test", "module": "Conjectures.Test.A", "kind": "verify_proof", "submitter": "alice"}, "abc")],
            "ci-v4/merge-train-4",
            "main",
        )
    assert [m for m, _ in calls] == ["POST", "PUT", "GET", "PATCH", "DELETE"]


@pytest.mark.asyncio
async def test_open_and_merge_pr_retries_transport_timeout_and_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path, monkeypatch)
    calls: list[tuple[str, str]] = []
    first = True

    class _FakeClient:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *_a: Any) -> bool:
            return False

        async def post(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("POST", url))
            return _Resp({"number": 11769, "html_url": "https://github.com/Goldbach-Proofs/goldbach-proofs/pull/11769"})

        async def put(self, url: str, **_kw: Any) -> _Resp:
            nonlocal first
            calls.append(("PUT", url))
            if first:
                first = False
                raise httpx2.ReadTimeout("merge timed out")
            return _Resp({"sha": "c" * 40})

        async def get(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("GET", url))
            return _Resp({"merged": False})

        async def delete(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("DELETE", url))
            return _Resp({})

    monkeypatch.setattr("goldbach_ci.master.git_repo.httpx2.AsyncClient", _FakeClient)
    pr_url, pr_num, merged_sha = await repo._open_and_merge_pr(
        [({"task_id": "L-test", "module": "Conjectures.Test.A", "kind": "verify_proof", "submitter": "alice"}, "abc")],
        "ci-v4/merge-train-5",
        "main",
    )
    assert pr_url.endswith("/pull/11769")
    assert pr_num == 11769
    assert merged_sha == "c" * 40
    assert [m for m, _ in calls] == ["POST", "PUT", "GET", "PUT", "DELETE"]


@pytest.mark.asyncio
async def test_open_and_merge_pr_cleans_remote_branch_if_pr_create_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _make_repo(tmp_path, monkeypatch)
    calls: list[tuple[str, str]] = []

    class _FakeClient:
        def __init__(self, **_kw: Any) -> None:
            pass

        async def __aenter__(self) -> _FakeClient:
            return self

        async def __aexit__(self, *_a: Any) -> bool:
            return False

        async def post(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("POST", url))
            return _Resp({}, status_code=500, url=url)

        async def delete(self, url: str, **_kw: Any) -> _Resp:
            calls.append(("DELETE", url))
            return _Resp({})

    monkeypatch.setattr("goldbach_ci.master.git_repo.httpx2.AsyncClient", _FakeClient)
    with pytest.raises(httpx2.HTTPStatusError):
        await repo._open_and_merge_pr(
            [({"task_id": "L-test", "module": "Conjectures.Test.A", "kind": "verify_proof", "submitter": "alice"}, "abc")],
            "ci-v4/merge-train-6",
            "main",
        )
    assert [m for m, _ in calls] == ["POST", "DELETE"]
    assert calls[-1][1].endswith("/git/refs/heads/ci-v4/merge-train-6")
