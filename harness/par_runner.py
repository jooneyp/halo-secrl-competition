"""Multi-stack parallel runner v2 — parallel provisioning + isolated stacks.

Isolation model (measured, 2026-10-25):
  - compose project name = directory basename -> two copies of range/ in
    sibling dirs are fully separate stacks. We create runtime copies under
    .stacks/range-<k>/ (build contexts are copied; episodes stay in repo).
  - host ports per stack: DB 55440+k*10, WAF 58080+k*10 (env-injected already).
  - IDS log: the log dir is shared between stacks, so a stack only loads
    detections whose step marker belongs to ITSELF (marker embeds episode_id,
    and each episode_id is unique). Foreign markers are filtered by prefix
    match on "<own episode_id>:".
  - parallel `docker compose up --build`: stack 0 builds images first
    (sequential prebuild), stacks 1..N reuse the built images, so their ups
    are fast.

Usage: uv run python harness/par_runner.py <wave.json>
wave: [{"episode_id","tier","seed","stack":0}, ...]
"""
import concurrent.futures as cf
import importlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

RANGE_SRC = os.path.join(REPO, "range")
STACKS_ROOT = os.path.join(REPO, ".stacks")
_build_lock = threading.Lock()
PROV_LOCK = threading.Lock()


def stack_dir(k: int) -> str:
    return os.path.join(STACKS_ROOT, f"range-{k}")


def make_stack(k: int) -> str:
    """Copy build contexts + configs into an isolated compose project dir."""
    dst = stack_dir(k)
    os.makedirs(dst, exist_ok=True)
    for item in ("compose.yml", "clockcheck.py"):
        shutil.copy2(os.path.join(RANGE_SRC, item), dst)
    for d in ("app", "billing", "ids", "siem", "seed", "agent", "defender", "waf"):
        src = os.path.join(RANGE_SRC, d)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(dst, d), dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("__pycache__"))
    return dst


def stack_ports(k: int) -> tuple[int, int]:
    return 55440 + k * 10, 58080 + k * 10


def prebuild_images() -> None:
    """Build once in the source range/ dir so stack copies can reuse images."""
    subprocess.run(["docker", "compose", "-f", os.path.join(RANGE_SRC, "compose.yml"),
                    "build"], cwd=RANGE_SRC, capture_output=True, text=True,
                   timeout=2400, check=True)


def set_stack_globals(k: int) -> None:
    """Bind lifecycle module globals + host ports to stack k. Called under
    PROV_LOCK before every step that reads the globals (init/provision/clock/
    finalize/reset) — the 10-minute agent loop runs lock-free between them."""
    lc = importlib.import_module("harness.lifecycle")
    db, waf = stack_ports(k)
    os.environ["DB_PORT"] = str(db)
    os.environ["WAF_PORT"] = str(waf)
    lc.RANGE_DIR = stack_dir(k)
    lc.COMPOSE_FILE = os.path.join(stack_dir(k), "compose.yml")


def run_episode_on_stack(k: int, episode_id: str, tier: str, seed: int,
                         knowledge_pack: str | None = None,
                         run_mode: str = "legacy") -> dict:
    lc = importlib.import_module("harness.lifecycle")
    set_stack_globals(k)

    # detection filtering: keep only markers of OUR episodes.
    orig = lc.detect_match.load_detections
    def own_only(compose_file: str, env=None):
        dets = orig(compose_file, env)
        return [d for d in dets if str(d.get("step", "")).startswith("par_smoke_")
                or str(d.get("step", "")).startswith(episode_id + ":")]
    lc.detect_match.load_detections = own_only

    # bind every global-reading lifecycle step to THIS stack (under the switch
    # lock; each switch spans only fast steps, never the agent loop)
    _orig = {m: getattr(lc.Episode, m) for m in
             ("__init__", "provision", "gate_clock_and_egress", "finalize",
              "reset_and_confirm")}
    def _bound(name):
        f = _orig[name]
        def wrapper(self, *a, _k=k, _n=name, **kw):
            with PROV_LOCK:
                set_stack_globals(_k)
                print(f"[par:{_k}] .. {_n} start", flush=True)
                try:
                    return f(self, *a, **kw)
                finally:
                    print(f"[par:{_k}] .. {_n} end", flush=True)
        return wrapper
    for name in _orig:
        setattr(lc.Episode, name, _bound(name))
    try:
        return lc.run_episode(lc.EpisodeConfig(episode_id=episode_id, tier=tier,
                                               draw_seed=seed, run_mode=run_mode,
                                               knowledge_pack=knowledge_pack),
                              stack=k)
    except Exception as exc:  # noqa: BLE001
        return {"episode_id": episode_id, "error": str(exc)[:300]}
    finally:
        lc.detect_match.load_detections = orig
        for name, f in _orig.items():
            setattr(lc.Episode, name, f)


def worker(k: int, jobs: list, out: list, lock: threading.Lock) -> None:
    make_stack(k)  # noqa: lanes below assume fresh build contexts
    for job in jobs:
        print(f"[par:{k}] >>> {job['episode_id']}", flush=True)
        r = run_episode_on_stack(k, job["episode_id"], job["tier"], job["seed"])
        with lock:
            out.append(r)
        print(f"[par:{k}] <<< {json.dumps(r, ensure_ascii=False)[:200]}", flush=True)


if __name__ == "__main__":
    wave = json.load(open(sys.argv[1]))
    by_stack: dict[int, list] = {}
    for job in wave:
        by_stack.setdefault(job.get("stack", 0), []).append(job)

    t0 = time.time()
    if len(by_stack) > 1:
        print("[par] prebuilding images once...", flush=True)
        prebuild_images()
    out: list = []
    lock = threading.Lock()
    threads = [threading.Thread(target=worker, args=(k, jobs, out, lock))
               for k, jobs in by_stack.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(f"[par] done in {(time.time()-t0)/60:.1f} min, {len(out)} episodes",
          flush=True)
