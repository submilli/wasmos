#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <cstdint>
#include <cstring>
#include <vector>

namespace {

struct alignas(64) CacheLineTls {
    uint64_t tag;
    uint64_t counter;
    uint64_t pad[6];
};

struct alignas(4096) PageAlignedTls {
    uint64_t magic;
    uint8_t bytes[4088];
};

thread_local uint64_t g_tls_scalar = 0x1122334455667788ULL;
thread_local CacheLineTls g_tls_line = {0xCAFEBABE12345678ULL, 0, {0, 0, 0, 0, 0, 0}};
thread_local PageAlignedTls g_tls_page = {0xFEEDFACE87654321ULL, {0}};

static PyObject *tls_exercise(PyObject * /*self*/, PyObject *args) {
    unsigned long long tid_tag = 0;
    unsigned long long iters = 0;
    if (!PyArg_ParseTuple(args, "KK", &tid_tag, &iters)) {
        return nullptr;
    }

    uintptr_t line_addr = reinterpret_cast<uintptr_t>(&g_tls_line);
    uintptr_t page_addr = reinterpret_cast<uintptr_t>(&g_tls_page);
    if ((line_addr % 64) != 0) {
        PyErr_Format(PyExc_AssertionError, "64-byte TLS misaligned: 0x%llx",
                     static_cast<unsigned long long>(line_addr));
        return nullptr;
    }
    if ((page_addr % 4096) != 0) {
        PyErr_Format(PyExc_AssertionError, "4096-byte TLS misaligned: 0x%llx",
                     static_cast<unsigned long long>(page_addr));
        return nullptr;
    }

    if (g_tls_scalar != 0x1122334455667788ULL && g_tls_scalar != tid_tag) {
        PyErr_SetString(PyExc_AssertionError, "scalar TLS cross-thread corruption");
        return nullptr;
    }
    if (g_tls_line.tag != 0xCAFEBABE12345678ULL && g_tls_line.tag != tid_tag) {
        PyErr_SetString(PyExc_AssertionError, "cache-line TLS cross-thread corruption");
        return nullptr;
    }
    if (g_tls_page.magic != 0xFEEDFACE87654321ULL && g_tls_page.magic != tid_tag) {
        PyErr_SetString(PyExc_AssertionError, "page-aligned TLS cross-thread corruption");
        return nullptr;
    }

    g_tls_scalar = tid_tag;
    g_tls_line.tag = tid_tag;
    g_tls_page.magic = tid_tag;
    g_tls_page.bytes[0] = static_cast<uint8_t>(tid_tag & 0xFFU);
    g_tls_page.bytes[4087] = static_cast<uint8_t>((tid_tag >> 8) & 0xFFU);

    Py_BEGIN_ALLOW_THREADS
    for (unsigned long long i = 0; i < iters; ++i) {
        g_tls_line.counter += 1;
        g_tls_page.bytes[i % 4088] ^= static_cast<uint8_t>((tid_tag + i) & 0xFFU);
    }
    Py_END_ALLOW_THREADS

    if (g_tls_scalar != tid_tag || g_tls_line.tag != tid_tag || g_tls_page.magic != tid_tag) {
        PyErr_SetString(PyExc_AssertionError, "TLS mutated by another thread during compute");
        return nullptr;
    }

    return Py_BuildValue(
        "(KKKKK)",
        static_cast<unsigned long long>(g_tls_scalar),
        static_cast<unsigned long long>(g_tls_line.counter),
        static_cast<unsigned long long>(line_addr),
        static_cast<unsigned long long>(page_addr),
        static_cast<unsigned long long>(g_tls_page.magic)
    );
}

static PyObject *matmul_trace(PyObject * /*self*/, PyObject *args) {
    Py_ssize_t n = 0;
    double scale = 1.0;
    if (!PyArg_ParseTuple(args, "nd", &n, &scale)) {
        return nullptr;
    }
    if (n <= 0 || n > 128) {
        PyErr_SetString(PyExc_ValueError, "n must be in 1..=128");
        return nullptr;
    }

    double trace = 0.0;
    Py_BEGIN_ALLOW_THREADS
    size_t un = static_cast<size_t>(n);
    std::vector<double> a(un * un);
    std::vector<double> b(un * un);
    for (size_t i = 0; i < un; ++i) {
        for (size_t j = 0; j < un; ++j) {
            a[i * un + j] = static_cast<double>((i + 1) * (j + 1)) * scale;
            b[i * un + j] = static_cast<double>(i == j ? 2 : 1);
        }
    }
    for (size_t i = 0; i < un; ++i) {
        double acc = 0.0;
        for (size_t k = 0; k < un; ++k) {
            acc += a[i * un + k] * b[k * un + i];
        }
        trace += acc;
    }
    Py_END_ALLOW_THREADS

    return PyFloat_FromDouble(trace);
}

static PyMethodDef kMethods[] = {
    {"tls_exercise", tls_exercise, METH_VARARGS, "Exercise dynamic TLS alignment and isolation."},
    {"matmul_trace", matmul_trace, METH_VARARGS, "Compute C++ matrix product trace with GIL released."},
    {nullptr, nullptr, 0, nullptr},
};

static struct PyModuleDef kModule = {
    PyModuleDef_HEAD_INIT,
    "native_tls_ext",
    "C++ native extension exercising dynamic TLS and numeric compute inside WasmOS.",
    -1,
    kMethods,
};

}  // namespace

PyMODINIT_FUNC PyInit_native_tls_ext(void) {
    return PyModule_Create(&kModule);
}
