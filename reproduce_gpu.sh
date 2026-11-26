#!/usr/bin/env bash
# reproduce_gpu.sh — PLACEHOLDER for the GPU post-training stage.
#
# The competition run post-trains gpt-oss with Halo Async-GRPO using the custom
# environment registered from halo/envs/secrl_range.py and the dataset in
# halo/dataset/prompts.jsonl. That stage requires a GPU host and the Halo
# training stack, which are out of scope for this reproduce bundle.
#
# Intended wiring (documented, not executed here):
#   1. install Halo and place halo/envs/secrl_range.py inside the Halo tree,
#      registering it in halo/environments/registry.py::_register_builtins
#      (see halo/DESIGN-NOTES.md §1 and §4 for the name-collision note).
#   2. point the trainer at halo/dataset/prompts.jsonl.
#   3. provision the digest-pinned stacks from harbor/tasks/*/environment/.
#   4. run Async-GRPO; rewards come from the DB-direct oracle (EpisodeGrade).
echo "GPU post-training stage is not part of this CPU reproduce bundle."
echo "See halo/DESIGN-NOTES.md for the Halo custom-environment contract and wiring."
exit 0
