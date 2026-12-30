"""gunicorn settings for Prometheus multiprocess metrics (docs/17).

gunicorn reads ./gunicorn.conf.py on its own, even without --config, so both hooks do nothing
unless PROMETHEUS_MULTIPROC_DIR is set.
"""
import os
import shutil

from prometheus_client import multiprocess


def on_starting(server):
    # Start from an empty directory: files left from a previous run would be counted again.
    path = os.environ.get("PROMETHEUS_MULTIPROC_DIR")
    if not path:
        return
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)


def child_exit(server, worker):
    # A worker that exits stops counting for live gauges; its counters stay in the totals.
    if os.environ.get("PROMETHEUS_MULTIPROC_DIR"):
        multiprocess.mark_process_dead(worker.pid)
