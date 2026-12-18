"""Per-task records of the work queue in the write-once ``CPEER_DONE`` bucket.

Keys, per project and role (hub permissions grant each worker only its own role's keys):

* ``<project>.<role>.<task id>.done``: the task's final outcome (completed or dead-lettered);
* ``<project>.<role>.<task id>.run.<n>``: one per run of the task, so run attempts are counted
  apart from deliveries.

Anything stored on a key counts as taking it: a value that does not verify, and equally a delete
or purge marker (reflected from elsewhere). Keys are read as raw stream messages for that reason.

The bucket keeps exactly one value per key and refuses any later write to it, for everyone
(``discard_new_per_subject`` with one message per subject, no delete, no purge, no rollup). So
nothing, reflected replies included, can push a stored record out, as a long history could be
flooded. Records count only when signed by an identity in the worker's allowlist of workers for
that project and role. Content under a ``done`` key that does not verify that way makes the key
*squatted*: the worker then refuses to run the task rather than risk running it twice.
"""

from __future__ import annotations

from typing import Any

import nats.errors
import nats.js.errors as js_errors

from . import envelope, leaf
from .errors import ConfigError, CpeerError, ValidationError

DONE_BUCKET = "CPEER_DONE"
DONE_MAX_AGE_SECONDS = 7 * 24 * 3600  # longer than any task is accepted (3 days)
OUTCOMES = ("completed", "dead-lettered")
RUN_KEYS_MAX = 32  # run keys looked at per task (junk on some of them is skipped)
_DONE_KEYS = {"op", "task", "outcome"}
_RUN_KEYS = {"op", "task", "n", "instance"}


class RunsExhausted(CpeerError):
    """The task has no run left: its run budget is used up (or every run key is taken)."""


def base_key(project: str, role: str, task_id: str) -> str:
    from .tasks import check_project, check_role

    if not isinstance(task_id, str) or not envelope.UUID_RE.fullmatch(task_id):
        raise ValidationError("invalid task id")
    return f"{check_project(project)}.{check_role(role)}.{task_id}"


class TaskRecords:
    """Records of one project and role, for a connected Peer. ``workers`` are the identities whose
    signed records count (the operator lists every worker identity of the role)."""

    def __init__(self, peer: Any, project: str, role: str, workers: set[str]):
        self.peer = peer
        self.project = project
        self.role = role
        self.workers = set(workers)

    async def _kv(self) -> Any:
        leaf.refuse_behind_leaf(self.peer.cfg, "task records")
        try:
            return await self.peer.js.key_value(DONE_BUCKET)
        except js_errors.BucketNotFoundError:
            raise ConfigError(
                f"bucket {DONE_BUCKET} does not exist on the hub; the operator creates it with "
                f"cpeer admin provision --queue {self.project}"
            ) from None

    async def _get(self, key: str) -> bytes | None:
        """The raw stored message on the key, read from the stream (not through the KV layer, which
        hides delete and purge markers as "no key"). None only if nothing is stored. A stored marker
        (``KV-Operation``) comes back as empty bytes, which never verifies: the key is taken."""
        await self._kv()
        try:
            raw = await self.peer.js.get_msg(f"KV_{DONE_BUCKET}", subject=f"$KV.{DONE_BUCKET}.{key}")
        except js_errors.NotFoundError:
            return None
        if raw.headers and any(k.lower() == "kv-operation" for k in raw.headers):
            return b""
        return bytes(raw.data or b"")

    def _verified(self, key: str, data: bytes, keys: set[str], task_id: str) -> dict[str, Any] | None:
        doc = self.peer._open_doc(DONE_BUCKET, key, data, None)
        if doc is None:
            return None
        if doc["author"] not in self.workers:
            self.peer._reject("task record from an identity that is not a listed worker")
            return None
        c = doc["content"]
        if not isinstance(c, dict) or set(c) != keys or c.get("task") != task_id:
            self.peer._reject("malformed task record")
            return None
        return doc

    async def outcome(self, task_id: str) -> tuple[str, dict[str, Any] | None]:
        """("none", None), ("done", marker) or ("squatted", None) for content that does not verify
        as a listed worker's record."""
        key = f"{base_key(self.project, self.role, task_id)}.done"
        data = await self._get(key)
        if data is None:
            return "none", None
        doc = self.peer._guard(self._verified, key, data, _DONE_KEYS, task_id)
        if doc is None or doc["content"]["op"] != "done" or doc["content"]["outcome"] not in OUTCOMES:
            return "squatted", None
        return "done", {"author": doc["author"], "ts": doc["ts"], "outcome": doc["content"]["outcome"]}

    async def mark(self, task_id: str, outcome: str) -> str:
        """Write the final outcome once. Returns "written", "done" (a listed worker's marker was
        already there) or "squatted"."""
        if outcome not in OUTCOMES:
            raise ValidationError("invalid task outcome")
        key = f"{base_key(self.project, self.role, task_id)}.done"
        data = self.peer._sign_doc(DONE_BUCKET, key, {"op": "done", "task": task_id, "outcome": outcome})
        if await self._create(key, data):
            return "written"
        state, _ = await self.outcome(task_id)
        return state

    async def record_run(self, task_id: str, instance: str | None, max_runs: int) -> int:
        """Store a run record and return the task's run number: the listed workers' run records,
        this one included. Keys squatted by anything else are skipped, never counted. Raises
        RunsExhausted, writing nothing, when ``max_runs`` runs are already recorded (runs stopped
        by SIGTERM count too), and CpeerError if the hub did not confirm the write (the write may
        have landed; a retry then counts it)."""
        base = base_key(self.project, self.role, task_id)
        prefix = f"$KV.{DONE_BUCKET}."
        info = await self.peer.js.stream_info(f"KV_{DONE_BUCKET}", subjects_filter=f"{prefix}{base}.run.*")
        taken = {s[len(prefix) :] for s in (info.state.subjects or {})}
        runs = 0
        for n in range(1, RUN_KEYS_MAX + 1):
            key = f"{base}.run.{n}"
            if key in taken:
                data = await self._get(key)
                if data is not None and self.peer._guard(self._verified, key, data, _RUN_KEYS, task_id):
                    runs += 1
                continue
            if runs >= max_runs:
                raise RunsExhausted(f"all {max_runs} runs of task {task_id} were used")
            content = {"op": "run", "task": task_id, "n": n, "instance": instance}
            if await self._create(key, self.peer._sign_doc(DONE_BUCKET, key, content)):
                return runs + 1
            data = await self._get(key)  # someone wrote it meanwhile
            if data is not None and self.peer._guard(self._verified, key, data, _RUN_KEYS, task_id):
                runs += 1
        raise RunsExhausted(f"no free run record for task {task_id} ({RUN_KEYS_MAX} keys taken)")

    async def _create(self, key: str, data: bytes) -> bool:
        kv = await self._kv()
        try:
            await kv.update(key, data, last=0)
            return True
        except js_errors.KeyWrongLastSequenceError:
            return False
        except js_errors.APIError as exc:
            if "maximum messages per subject" in (exc.description or "").lower():
                return False
            raise CpeerError(f"task record write to {key} refused: {exc.description or exc}") from None
        except nats.errors.TimeoutError:
            raise CpeerError(
                f"task record write to {key} was not acknowledged (denied by the hub?)"
            ) from None
