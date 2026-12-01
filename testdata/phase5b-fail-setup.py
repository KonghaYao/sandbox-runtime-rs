#!/usr/bin/env python3
"""注入内核拒绝，验证 helper 设置失败绝不执行目标；仅收紧子进程权限。"""
import ctypes
import os
import platform
import sys

class Instruction(ctypes.Structure):
    _fields_ = [('code', ctypes.c_ushort), ('jt', ctypes.c_ubyte), ('jf', ctypes.c_ubyte), ('k', ctypes.c_uint)]

class Program(ctypes.Structure):
    _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.POINTER(Instruction))]

numbers = {'aarch64': {'unshare': 97, 'mount': 40, 'prctl': 167},
           'x86_64': {'unshare': 272, 'mount': 165, 'prctl': 157}}[platform.machine()]
mode = sys.argv[1]
# EACCES 区分 /proc 的 TS/C 允许 EPERM 分支。
nr = numbers['prctl' if mode in ('seccomp', 'dumpable', 'ambient') else mode]
code = [(0x20, 0, 0, 0), (0x15, 0, 1, nr), (0x06, 0, 0, 0x50000 | 13), (0x06, 0, 0, 0x7fff0000)]
if mode in ('seccomp', 'dumpable', 'ambient'):
    option = {'seccomp': 22, 'dumpable': 4, 'ambient': 47}[mode]
    code = [(0x20, 0, 0, 0), (0x15, 0, 3, nr), (0x20, 0, 0, 16),
            (0x15, 0, 1, option), (0x06, 0, 0, 0x50000 | 13), (0x06, 0, 0, 0x7fff0000)]
array = (Instruction * len(code))(*(Instruction(*row) for row in code))
program = Program(len(code), array)
libc = ctypes.CDLL(None, use_errno=True)
assert libc.prctl(38, 1, 0, 0, 0) == 0
assert libc.prctl(22, 2, ctypes.byref(program), 0, 0) == 0
os.execv(sys.argv[2], sys.argv[2:])
