"""Entrypoint to launch the COBRA IG-DCTF FastAPI server and dashboard."""

from __future__ import annotations

import uvicorn

from cobra_igdctf.api import create_app

app = create_app(db_path="cobra_igdctf.db", seed_demo_data=True)

if __name__ == "__main__":
    uvicorn.run("run_server:app", host="127.0.0.1", port=8000, reload=False)

