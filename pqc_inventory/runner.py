"""Watch a scanner subprocess and end it if the local workbench exits."""

import os
import selectors
import signal
import subprocess
import sys
import time


def stop_scan(process):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()


def watch(command, parent_pipe, timeout, lease_fd=None):
    inherited = () if lease_fd is None else (lease_fd,)
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, start_new_session=True, pass_fds=inherited)
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(parent_pipe, selectors.EVENT_READ)
            while process.poll() is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return 124
                if selector.select(min(0.2, remaining)):
                    return 125
            return process.returncode
    finally:
        if process.poll() is None:
            stop_scan(process)


def main():
    timeout, lease, *command = sys.argv[1:]
    lease_fd = None if lease == "-" else int(lease)
    return watch(command, sys.stdin.fileno(), int(timeout), lease_fd)


if __name__ == "__main__":
    raise SystemExit(main())
