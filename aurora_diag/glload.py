# SPDX-License-Identifier: MIT
"""Short headless ES 3.1 compute and readback in an isolated subprocess."""

import ctypes as ct
import json
import sys
import time

from .glprobe import Probe, EGL_CONTEXT_MAJOR_VERSION, EGL_CONTEXT_MINOR_VERSION, EGL_OPENGL_ES3_BIT

SHADER = b"""#version 310 es
layout(local_size_x = 64) in;
layout(std430, binding = 0) buffer Result { uint words[]; };
void main() {
    uint i = gl_GlobalInvocationID.x;
    uint v = i;
    for (int j = 0; j < 128; ++j)
        v = (v ^ (v >> 7u)) * 1664525u + 1013904223u;
    words[i] = v;
}
"""


def expected(i):
    for _ in range(128):
        i = ((i ^ (i >> 7)) * 1664525 + 1013904223) & 0xffffffff
    return i


class Load(Probe):
    def gl_info(self, api):
        u, i, ptr = ct.c_uint, ct.c_int, ct.c_void_p
        renderer = self.proc("glGetString", ct.c_char_p, [u])(0x1F01) or b""
        if b"apple" not in renderer.lower() and b"asahi" not in renderer.lower():
            raise RuntimeError("expected an Apple GPU renderer")
        shader = self.proc("glCreateShader", u, [u])(0x91B9)  # GL_COMPUTE_SHADER
        self.proc("glShaderSource", None, [u, i, ptr, ptr])(shader, 1, ct.byref(ct.c_char_p(SHADER)), None)
        self.proc("glCompileShader", None, [u])(shader)
        program = self.proc("glCreateProgram", u, [])()
        self.proc("glAttachShader", None, [u, u])(program, shader)
        self.proc("glLinkProgram", None, [u])(program)
        linked = i()
        self.proc("glGetProgramiv", None, [u, u, ptr])(program, 0x8B82, ct.byref(linked))
        if not linked.value:
            raise RuntimeError("ES compute shader failed to link")
        self.proc("glUseProgram", None, [u])(program)
        buf = u()
        target, groups = 0x90D2, 4096  # GL_SHADER_STORAGE_BUFFER
        size = groups * 64 * 4
        self.proc("glGenBuffers", None, [i, ptr])(1, ct.byref(buf))
        self.proc("glBindBufferBase", None, [u, u, u])(target, 0, buf)
        self.proc("glBufferData", None, [u, ct.c_ssize_t, ptr, u])(target, size, None, 0x88EA)
        dispatch = self.proc("glDispatchCompute", None, [u, u, u])
        barrier = self.proc("glMemoryBarrier", None, [u])
        finish = self.proc("glFinish", None, [])
        start = time.monotonic()
        count = 0
        while count == 0 or time.monotonic() - start < 0.6:
            dispatch(groups, 1, 1)
            barrier(0x2200)  # shader storage and buffer update
            finish()
            count += 1
        data = self.proc("glMapBufferRange", ct.POINTER(u), [u, ct.c_ssize_t, ct.c_ssize_t, u])(target, 0, size, 1)
        if not data or any(data[k] != expected(k) for k in (0, 1, 63, 64, 65537, groups * 64 - 1)):
            raise RuntimeError("compute readback mismatch")
        if not self.proc("glUnmapBuffer", ct.c_ubyte, [u])(target) or self.proc("glGetError", u, [])():
            raise RuntimeError("ES error during compute")
        return {"renderer": renderer.decode(errors="replace"), "dispatches": count, "verified_words": 6}

    def workload(self, node):
        dpy, _ = self.display("gbm", node)
        if not dpy or not self.egl.eglInitialize(dpy, None, None):
            raise RuntimeError("GBM EGL unavailable")
        try:
            cfg = self.config(dpy, [], EGL_OPENGL_ES3_BIT)
            result = self.context(dpy, "gles", [EGL_CONTEXT_MAJOR_VERSION, 3, EGL_CONTEXT_MINOR_VERSION, 1], cfg)
            if not result:
                raise RuntimeError("ES 3.1 context unavailable")
            return result
        finally:
            self.egl.eglTerminate(dpy)


if __name__ == "__main__":
    print(json.dumps(Load().workload(sys.argv[2])))
