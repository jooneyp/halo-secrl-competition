"""Port-slot isolation regression (BRIEF #: port-slot pitfall re-prevention).

The 2026-10-28 bug: a `+k` port formula let stack 2 (55460) collide with
stack 3's db pair. The fix fixed BOTH par_runner.stack_ports AND
StackCtx to `55440+10k / 58080+10k`. This locks that they agree for every k and
never collide — so a future edit to either formula breaks this test.
"""
from harness import par_runner
from harness.stack_ctx import StackCtx

from halo.envs.secrl_range import StackSlotPool


def test_stackctx_matches_par_runner_formula():
    for k in range(0, 16):
        db, waf = par_runner.stack_ports(k)
        assert db == 55440 + k * 10
        assert waf == 58080 + k * 10
        ctx = StackCtx(k)
        assert ctx.db_port == db, f"db_port drift at k={k}"
        assert ctx.waf_port == waf, f"waf_port drift at k={k}"


def test_no_port_collision_across_slots():
    db_ports = set()
    waf_ports = set()
    for k in range(0, 16):
        db, waf = par_runner.stack_ports(k)
        assert db not in db_ports, f"db port reuse at k={k}"
        assert waf not in waf_ports, f"waf port reuse at k={k}"
        # db and waf ranges must not overlap either (55440.. vs 58080..)
        assert db != waf
        db_ports.add(db)
        waf_ports.add(waf)


def test_stackctx_project_isolated():
    assert StackCtx(0).project == "secrl-range"
    seen = {StackCtx(k).project for k in range(1, 8)}
    assert len(seen) == 7  # distinct project per slot
    assert "secrl-range" not in seen


def test_slot_pool_hands_out_distinct_slots_and_reclaims():
    pool = StackSlotPool(base=0, size=3)
    a, b, c = pool.acquire(), pool.acquire(), pool.acquire()
    assert {a, b, c} == {0, 1, 2}
    import pytest
    with pytest.raises(RuntimeError):
        pool.acquire()
    pool.release(b)
    assert pool.acquire() == b


def test_slot_pool_respects_base_offset():
    pool = StackSlotPool(base=10, size=2)
    assert {pool.acquire(), pool.acquire()} == {10, 11}
