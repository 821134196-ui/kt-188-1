from setuptools import setup, find_packages

setup(
    name="cert-watch",
    version="0.1.0",
    description="SSL/TLS certificate expiration monitoring CLI tool",
    author="cert-watch",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[
        "click>=8.1.0",
        "pyyaml>=6.0",
        "colorama>=0.4.6",
        "requests>=2.31.0",
        "cryptography>=41.0.0",
    ],
    entry_points={
        "console_scripts": [
            "cert-watch=cert_watch.cli:main",
        ],
    },
)
