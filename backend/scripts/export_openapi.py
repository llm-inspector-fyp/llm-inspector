"""
Write the API's OpenAPI schema to web-ui/openapi.json, then regenerate the
TypeScript types:

    python scripts/export_openapi.py
    cd web-ui && npm run gen:api

CI runs this and fails if the committed types are out of date.
"""

import json
import tempfile
from pathlib import Path

from llm_inspector.api.app import create_app
from llm_inspector.config import Settings

OUT = Path(__file__).resolve().parents[1] / "web-ui" / "openapi.json"

with tempfile.TemporaryDirectory() as tmp:
    app = create_app(Settings(provider="ollama", model="none", data_dir=Path(tmp)))
    OUT.write_text(json.dumps(app.openapi(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"wrote {OUT}")
