"""Start FFmpeg with only the access that an MP4 export needs.

FFmpeg reads recordings that a user uploaded, so a flaw in it must not expose Kaya's keys
or data. Kaya runs this file as a separate program:

    python -I ffmpeg_sandbox.py SOURCE OUTPUT_FOLDER FFMPEG [ARGUMENTS...]

It sets resource limits, limits file access with Landlock, then becomes FFmpeg. Landlock
is part of Linux and needs no privileges. Without it FFmpeg is never started.
"""

import ctypes
import os
import struct
import sys

# Enough for a recording of two 4K screens side by side, measured with VP9.
MEMORY = 4 * 1024**3
CPU_SECONDS = 1200
OPEN_FILES = 64

# Linux 6.2. Earlier versions cannot stop a program from emptying files that it may not write.
MINIMUM_LANDLOCK = 3

# Linux system calls. The numbers are the same on x86-64 and ARM64.
CREATE_RULESET, ADD_RULE, RESTRICT_SELF = 444, 445, 446
EXECUTE, WRITE, READ, READ_FOLDER, REMOVE_FILE, CREATE_FILE, TRUNCATE = 1, 2, 4, 8, 32, 256, 1 << 14
# The file rights that each Landlock version knows.
FILE_RIGHTS = {3: (1 << 15) - 1, 4: (1 << 15) - 1}
SYSTEM_FOLDERS = ("/usr", "/lib", "/lib64", "/etc/ld.so.cache", "/etc/alternatives")


def landlock_version() -> int:
    """The version that this kernel offers, or 0 if there is none, it is off or the container blocks it."""
    if sys.platform != "linux":
        return 0
    call = ctypes.CDLL(None).syscall
    call.restype = ctypes.c_long
    return max(call(CREATE_RULESET, None, ctypes.c_size_t(0), 1), 0)


def can_protect() -> bool:
    return landlock_version() >= MINIMUM_LANDLOCK


def limit_resources() -> None:
    import resource  # not on Windows, where Kaya's tests can also run

    for kind, value in ((resource.RLIMIT_AS, MEMORY), (resource.RLIMIT_CPU, CPU_SECONDS), (resource.RLIMIT_NOFILE, OPEN_FILES), (resource.RLIMIT_CORE, 0)):
        hard = resource.getrlimit(kind)[1]
        resource.setrlimit(kind, (value, value) if hard == resource.RLIM_INFINITY else (min(value, hard),) * 2)


def limit_access(source: str, output: str) -> None:
    """Allow reading the system libraries and SOURCE, and writing in OUTPUT. Fails if that cannot be enforced."""
    version = landlock_version()
    if version < MINIMUM_LANDLOCK:
        raise OSError("Landlock is not available")
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.syscall
    call.restype = ctypes.c_long
    rights = FILE_RIGHTS.get(version, (1 << 16) - 1)
    # Version 4 can also block TCP: 1 is listening, 2 is connecting.
    rules = struct.pack("QQ", rights, 3) if version >= 4 else struct.pack("Q", rights)
    ruleset = call(CREATE_RULESET, rules, ctypes.c_size_t(len(rules)), 0)
    if ruleset < 0:
        raise OSError(ctypes.get_errno(), "Landlock could not be set up")
    allowed = [(folder, EXECUTE | READ | READ_FOLDER) for folder in SYSTEM_FOLDERS if os.path.exists(folder)]
    allowed += [(source, READ), (output, READ | WRITE | READ_FOLDER | REMOVE_FILE | CREATE_FILE | TRUNCATE)]
    for path, access in allowed:
        descriptor = os.open(path, os.O_PATH | os.O_CLOEXEC)
        if not os.path.isdir(path):
            access &= EXECUTE | READ | WRITE
        if call(ADD_RULE, ctypes.c_int(ruleset), 1, struct.pack("=Qi", access & rights, descriptor), 0):
            raise OSError(ctypes.get_errno(), "Landlock could not be set up")
        os.close(descriptor)
    # PR_SET_NO_NEW_PRIVS, which Landlock requires.
    if libc.prctl(38, 1, 0, 0, 0) or call(RESTRICT_SELF, ctypes.c_int(ruleset), 0):
        raise OSError(ctypes.get_errno(), "Landlock could not be set up")
    os.close(ruleset)


if __name__ == "__main__":
    source, output, program, *arguments = sys.argv[1:]
    limit_resources()
    limit_access(source, output)
    os.execv(program, [program, *arguments])
