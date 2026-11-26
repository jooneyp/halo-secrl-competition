"""Smoke import for the copied verifier (repo-level regression lives in
tests/test_harbor_pack.py). Kept so `harbor lint` sees a pytest file."""


def test_verifier_importable():
    import importlib.util
    import pathlib
    spec = importlib.util.spec_from_file_location(
        "harbor_verify", pathlib.Path(__file__).with_name("harbor_verify.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert hasattr(mod, "judge_breach")
