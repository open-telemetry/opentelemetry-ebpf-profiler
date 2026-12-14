# Copyright The OpenTelemetry Authors
# SPDX-License-Identifier: Apache-2.0

import sys
import threading


def leaf():
    while True:
        pass


def worker():
    leaf()


if sys._is_gil_enabled():
    raise RuntimeError("Run with a free-threaded Python build")

# Share the same code objects across threads to exercise thread-local bytecode.
for _ in range(2):
    threading.Thread(target=worker).start()

worker()
