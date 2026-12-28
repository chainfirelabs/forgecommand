"""The receive budget of one (machine, repository) pair (FC-PX-11 G1 / ECO-D-105 / ECO-D-114, the worker's half).

The controller releases one chunk at a time per (machine, repository); this machine must not hold more than 1 MiB between "accepted by the controller's transport" and "written", summed over every input
download of one repository, whatever transport carries them.  A download therefore RESERVES its worst-case hold here before it opens a connection or sends a stream request, and releases it when it ends.
There is no worker-wide cap: a pair that is full makes only its own further downloads wait; other repositories never wait on it.  Waiters are served in arrival order, so a download that needs a lot
(a controller that did not confirm the small window) is not starved by later small ones.

Waiting ends two ways: the waiter's caller says (``cancel``) the job is stopping or the worker is shutting down (``DownloadWaitEnded``); or the wait passes its deadline (FC-PX-11 S3:
``RESERVE_WAIT_SECONDS``, ``DownloadWaitTimeout``); neither is "the controller could not be reached" (the controller has done nothing wrong), and the executor hands the job back.  A holder is bounded
by its own transport timeout (a silent sender) AND by ``DownloadProgress`` (a sender that drips a byte now and then, which resets that timeout).

FC-PX-11 S3 progress rule, deliberately conservative so a real slow link is never failed: a download whose bytes over the last ``PROGRESS_WINDOW_SECONDS`` (60 s) average below
``PROGRESS_FLOOR_BYTES_PER_SECOND`` (1 KiB/s), or that runs past max(``TOTAL_MIN_SECONDS`` 300 s, expected bytes at the progress floor x ``TOTAL_SLACK`` 1.25), is cut: the total deadline is derived from the same floor, so a transfer that keeps the floor in every window is never killed by it.  Checked per chunk received.
"""
from __future__ import annotations

import collections
import threading
import time
from typing import Callable

from ..errors import ConductorError
from ..worker_protocol import MAX_ARTIFACT_BYTES
from .config import MAX_CONCURRENCY

PAIR_BUDGET_BYTES = 1 << 20           # ECO-D-105: at most 1 MiB between the transport's acceptance and the file, per (machine, repository)
STREAMS_PER_PAIR = 4                  # (the number of full-sized downloads of one pair that proceed at once; a fifth waits for one of them)
SHARE_BYTES = PAIR_BUDGET_BYTES // STREAMS_PER_PAIR
NO_REPOSITORY = ("no-repository",)    # (the one shared key of a download that names no pair; the executor keys a job's packet by the job instead (FC-PX-11 S3: unrelated jobs never queue on one key; the bound that gives is WORKER_RECEIVE_BOUND_BYTES below))
WAIT_SLICE_SECONDS = 0.5
WAIT_REASON = "waiting for another download of the same repository on this machine"
RESERVE_WAIT_SECONDS = 900.0          # (FC-PX-11 S3: the longest a download waits for its pair's budget; every holder is itself bounded by the progress rule below, so this is a backstop)
PROGRESS_WINDOW_SECONDS = 60.0        # (the rolling window the rate floor is measured over)
PROGRESS_FLOOR_BYTES_PER_SECOND = 1024  # (1 KiB/s over that window: far below any working link, well above a drip of one byte per few seconds)
PROGRESS_MARK_SECONDS = 1.0           # (one rate sample per second at most, so the window keeps about 60 samples whatever the chunk rate)
TOTAL_MIN_SECONDS = 300.0             # (the total deadline of a download is never shorter than this ...)
TOTAL_SLACK = 1.25                    # (... nor shorter than its expected bytes at the progress floor rate (1 KiB/s) x this slack; one rate, so the two rules cannot contradict)

# ---- FC-PX-11 PX-R2 R-S4: the exact worker receive bound of one (machine, repository), packet downloads included.
# A job's packet is the one input that names its repository, so it is fetched under the job's own key (("job-packet", job id): unrelated jobs never queue on one key) and not under the repository's
# pair; every later input of the job is held to the repository's pair.  The worker-side aggregate for one repository is therefore NOT the 1 MiB pair alone; it is exactly:
#     MAX_CONCURRENCY (jobs this worker runs at once; config "concurrency" is 1..64, the runner asks for no more, and a job fetches its inputs one at a time)
#       x PACKET_CREDIT_BYTES (what one packet download may hold: a quarter of the pair budget, 256 KiB)
#     + PAIR_BUDGET_BYTES (1 MiB, every other input of the repository's jobs together)
#     = 64 x 256 KiB + 1 MiB = 17 MiB (WORKER_RECEIVE_BOUND_BYTES; ``receive_bound_bytes(concurrency)`` for a configured concurrency, 1 job: 1.25 MiB).
# PACKET_CREDIT_BYTES is the stdio stream window plus the one frame an overrunning sender gets past the check (stdio.DOWNLOAD_WINDOW_BYTES + stdio.MAX_FRAME_BYTES = SHARE_BYTES; a packet smaller
# than the window reserves less), and over TLS ``client.tls_download_hold`` (254,213 bytes measured) which is below it.  Packets are capped at PACKET_CAP_BYTES (1 MiB) and the credit is not the cap:
# a 1 MiB packet still holds at most one credit at a time.  The bound holds under the same precondition as the 1 MiB pair itself: the controller confirmed the small stdio window, or set its TLS send
# buffer (a controller that did neither gets the whole-budget reservation and no bound).  The revocation bound (one chunk after the commit) is the controller's, per pair (G1, F1), and is unchanged.
PACKET_CAP_BYTES = MAX_ARTIFACT_BYTES["packet"]
PACKET_CREDIT_BYTES = SHARE_BYTES


def receive_bound_bytes(concurrency: int) -> int:
    """The most one worker running ``concurrency`` jobs holds for one repository between "accepted by the controller's transport" and "written": a packet credit per job plus the pair budget."""
    return max(1, int(concurrency)) * PACKET_CREDIT_BYTES + PAIR_BUDGET_BYTES


WORKER_RECEIVE_BOUND_BYTES = receive_bound_bytes(MAX_CONCURRENCY)


class DownloadWaitEnded(ConductorError):
    """A download gave up waiting for the receive budget of its repository (the job is stopping, or the worker is); it never started, so nothing of the controller's is wrong."""

    def __init__(self) -> None:
        super().__init__(f"the input was not fetched: {WAIT_REASON}")


class DownloadWaitTimeout(DownloadWaitEnded):
    """A download waited past its deadline for the receive budget of its repository (FC-PX-11 S3); like ``DownloadWaitEnded`` it never started."""

    def __init__(self, waited: float) -> None:
        ConductorError.__init__(self, f"the input was not fetched: {WAIT_REASON} for more than {int(waited)} s")


def total_seconds(expected_bytes: int) -> float:
    """The total deadline of one download of ``expected_bytes``."""
    return max(TOTAL_MIN_SECONDS, max(0, int(expected_bytes)) / PROGRESS_FLOOR_BYTES_PER_SECOND * TOTAL_SLACK)


class DownloadProgress:
    """The progress rule of one download (FC-PX-11 S3), asked once per chunk: ``check(received)`` returns why the download is too slow, or None.  ``clock`` is injectable (tests)."""

    def __init__(self, expected_bytes: int, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.expected = max(0, int(expected_bytes))
        now = clock()
        self.deadline = now + total_seconds(self.expected)
        self._marks: collections.deque[tuple[float, int]] = collections.deque([(now, 0)])

    @property
    def mark_count(self) -> int:
        return len(self._marks)

    def check(self, received: int) -> str | None:
        if received >= self.expected:
            return None
        now = self.clock()
        if now > self.deadline:
            return f"the controller did not send an input within its deadline ({int(total_seconds(self.expected))} s for {self.expected} bytes)"
        marks = self._marks
        if now - marks[-1][0] >= PROGRESS_MARK_SECONDS:
            marks.append((now, received))
        horizon = now - PROGRESS_WINDOW_SECONDS
        while len(marks) > 1 and marks[1][0] <= horizon:
            marks.popleft()
        then, base = marks[0]
        if then <= horizon and received - base < PROGRESS_FLOOR_BYTES_PER_SECOND * (now - then):
            return f"the controller sent an input slower than {PROGRESS_FLOOR_BYTES_PER_SECOND} bytes/s over {int(PROGRESS_WINDOW_SECONDS)} s"
        return None


class Reservation:
    """What one download holds; ``release`` (also on leaving the ``with``) gives it back, once."""

    def __init__(self, budgets: "PairBudgets", key: object, pair: "_Pair", amount: int) -> None:
        self._budgets, self._key, self._pair, self.amount = budgets, key, pair, amount
        self._released = False

    def release(self) -> None:
        if self._released:
            return
        self._released = True
        with self._pair.cond:
            self._pair.reserved -= self.amount
            self._pair.cond.notify_all()
        self._budgets.leave(self._key, self._pair)

    def __enter__(self) -> "Reservation":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()


class _Pair:
    def __init__(self) -> None:
        self.cond = threading.Condition()
        self.reserved = 0
        self.peak = 0
        self.queue: collections.deque[object] = collections.deque()
        self.users = 0                          # (holders and waiters; the entry is dropped when none is left)


class PairBudgets:
    def __init__(self, limit: int = PAIR_BUDGET_BYTES, *, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit = limit
        self.clock = clock
        self._lock = threading.Lock()
        self._pairs: dict[object, _Pair] = {}

    def reserve(self, pair: object, amount: int, *, cancel: Callable[[], bool] | None = None, deadline: float | None = None) -> Reservation:
        """Wait until ``amount`` (at most the whole budget) fits beside what the pair's other downloads hold, then hold it.  ``cancel`` is asked every half second while waiting; ``deadline`` is an
        instant on ``self.clock`` (None: ``RESERVE_WAIT_SECONDS`` from now) past which the wait ends with ``DownloadWaitTimeout``."""
        key = NO_REPOSITORY if pair is None else pair
        amount = max(1, min(int(amount), self.limit))
        started = self.clock()
        if deadline is None:
            deadline = started + RESERVE_WAIT_SECONDS
        with self._lock:
            entry = self._pairs.get(key)
            if entry is None:
                entry = self._pairs[key] = _Pair()
            entry.users += 1
        ticket = object()
        try:
            with entry.cond:
                entry.queue.append(ticket)
                try:
                    while entry.queue[0] is not ticket or entry.reserved + amount > self.limit:
                        if cancel is not None and cancel():
                            raise DownloadWaitEnded()
                        now = self.clock()
                        if now >= deadline:
                            raise DownloadWaitTimeout(now - started)
                        entry.cond.wait(min(WAIT_SLICE_SECONDS, deadline - now))
                finally:
                    entry.queue.remove(ticket)
                    entry.cond.notify_all()         # (the next in line may fit now: this waiter gave up, or has just taken its place)
                entry.reserved += amount
                entry.peak = max(entry.peak, entry.reserved)
        except BaseException:
            self.leave(key, entry)
            raise
        return Reservation(self, key, entry, amount)

    def leave(self, key: object, entry: _Pair) -> None:
        with self._lock:
            entry.users -= 1
            if entry.users == 0 and self._pairs.get(key) is entry:
                del self._pairs[key]

    def state(self, pair: object) -> tuple[int, int, int]:
        """(reserved, waiting, peak reserved) of a pair now; (0, 0, 0) for one nobody is using (a test and diagnostic read)."""
        key = NO_REPOSITORY if pair is None else pair
        with self._lock:
            entry = self._pairs.get(key)
        if entry is None:
            return 0, 0, 0
        with entry.cond:
            return entry.reserved, len(entry.queue), entry.peak


PAIRS = PairBudgets()
