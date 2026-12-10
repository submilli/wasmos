from setuptools import Extension, setup

ext = Extension(
    "native_tls_ext",
    sources=["native_tls_ext.cpp"],
    language="c++",
    extra_compile_args=["-std=c++17", "-O2", "-fPIC", "-fwasm-exceptions"],
)

setup(
    name="native-tls-ext",
    version="0.1.0",
    ext_modules=[ext],
)
