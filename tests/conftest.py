import random

import pytest



@pytest.fixture
def make_engine(tmp_path):
    """Build an engine on the sim backend in a temporary home folder."""
    def _make(grace=0, seed=1, home=None, **web):
        from mirage2.config import load_config
        from mirage2.rotation.engine import build_engine
        cfg = load_config(None, overrides={
            "home": str(home or tmp_path / "home"),
            "host": "node1",
            "rotation": {"retire_grace_seconds": grace, "lock_timeout_seconds": 0},
            "web": {"verify_url": None, **web},
        })
        return build_engine(cfg, rng=random.Random(seed))
    return _make
