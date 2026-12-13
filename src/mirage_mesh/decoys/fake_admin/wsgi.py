"""gunicorn entry point: ``gunicorn mirage_mesh.decoys.fake_admin.wsgi:app``.

Settings come from MIRAGE_MESH_CONFIG. Never put a reverse proxy in front (X-Forwarded-For is ignored).
"""

from __future__ import annotations

import os

from mirage_mesh.config import load_settings
from mirage_mesh.decoys.fake_admin.app import create_app
from mirage_mesh.emitter import Emitter

_settings = load_settings(os.environ["MIRAGE_MESH_CONFIG"])
app = create_app(Emitter(_settings.log_dir), _settings.software_decoy_id)
