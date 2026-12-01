#!/usr/bin/env python3
"""只用于隔离回归验证；所有 mount/setns 等调用使用无效参数，不修改挂载树。"""
import ctypes
import errno
import os
from pathlib import Path
import platform
import socket
import sys
import threading

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
arch = platform.machine()
numbers = {
    'aarch64': {'unshare': 97, 'clone': 220, 'mount': 40, 'umount2': 39, 'pivot_root': 41, 'setns': 268, 'socket': 198},
    'x86_64': {'unshare': 272, 'clone': 56, 'mount': 165, 'umount2': 166, 'pivot_root': 155, 'setns': 308, 'socket': 41},
}[arch] | {'io_uring_setup': 425, 'io_uring_enter': 426, 'io_uring_register': 427,
           'open_tree': 428, 'move_mount': 429, 'fsopen': 430, 'fsconfig': 431,
           'fsmount': 432, 'fspick': 433, 'clone3': 435, 'mount_setattr': 442, 'open_tree_attr': 467}
mode = sys.argv[1]
if mode == 'socket':
    try:
        socket.socket(int(sys.argv[2]))
        print('OK')
    except OSError as error:
        print(errno.errorcode[error.errno])
elif mode == 'syscall':
    name = sys.argv[2]
    args = [ctypes.c_ulonglong(int(value, 0)) for value in sys.argv[3:]]
    args += [ctypes.c_ulonglong(0)] * (6 - len(args))
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(numbers[name]), *args)
    print(errno.errorcode.get(ctypes.get_errno(), 'OK') if result < 0 else 'OK')
elif mode == 'threads':
    result = []
    threads = [threading.Thread(target=lambda: result.append(1)) for _ in range(16)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(result) == 16
    print('THREADS-OK')
elif mode == 'proc':
    processes = [path for path in Path('/proc').iterdir() if path.name.isdigit()]
    assert os.getpid() == 2, os.getpid()
    assert sorted(int(path.name) for path in processes) == [1, 2], processes
    print('PROC-ISOLATED')
elif mode == 'filters':
    # 容器自身可有 seccomp；比較 helper 的增量而不是假定绝对值为零。
    print(next(line.split(':')[1].strip() for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('Seccomp_filters:')))
elif mode == 'env':
    assert 'SRT_ALLOW_NESTED_USERNS' not in os.environ
    assert 'SRT_OBSERVE_SOCK' not in os.environ
    assert 'SRT_ENCODED_CMD' not in os.environ
    print('ENV-CLEAN')
else:
    raise AssertionError(mode)
