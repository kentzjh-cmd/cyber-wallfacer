"""Sample Orders API and internal diagnostics service for Cyber Wallfacer benchmark."""

from __future__ import annotations

import os
from typing import Any


class _DummyRouter:
    def get(self, path: str) -> Any:
        return lambda fn: fn

    def post(self, path: str) -> Any:
        return lambda fn: fn


def require_auth(fn: Any) -> Any:
    return fn


app = _DummyRouter()


@app.get("/api/v1/orders/export")
def export_orders(order_id: str, cursor: Any) -> list[Any]:
    """Unauthenticated export endpoint with SQL string interpolation sink."""
    query = f"SELECT * FROM orders WHERE id = '{order_id}'"
    return cursor.execute(query)


@app.get("/api/v1/orders/profile")
@require_auth
def get_profile(user_id: str) -> dict[str, str]:
    """Authenticated profile endpoint."""
    return {"user_id": user_id}


@app.post("/internal/diag/run")
def run_diag(cmd: str) -> int:
    """Internal diagnostic endpoint isolated behind blocking EDR and zero crown-jewel IAM."""
    return os.system(cmd)
