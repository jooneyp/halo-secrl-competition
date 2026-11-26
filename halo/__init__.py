"""halo-env lane: SecRL Range -> Halo Async-GRPO custom environment adapter.

No-GPU scope: this package provides the dataset builder, the custom environment
class (adapter over the existing harness/ range stack), and tests. Training /
GPU execution is out of scope for this lane (see BRIEF-halo-env.md).

Nothing here mutates harness/, harbor/ or episodes*/ — they are imported only.
"""
