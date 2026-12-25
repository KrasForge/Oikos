"""Automatically hooks Praxis heavy-solver dispatch to Oikos heavy_solver.flock when mounted."""
import os

if os.environ.get("OIKOS_HEAVY_LOCK_DIR"):
    try:
        import heavy_lock

        heavy_lock.install_praxis_hooks()
    except Exception:
        # Never prevent Praxis from booting if an older image lacks a validator module.
        pass
