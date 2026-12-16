# bap-ltd-server: the BAP control plane and gateway for Linux servers, published to PyPI next to bap-ltd.
# Built by the publish-pypi-server job in ci.yml, which compiles the binaries into bap_ltd_server/bin first.
import os

from setuptools import setup

setup(
    name="bap-ltd-server",
    version=os.environ["BAP_SERVER_VERSION"],
    description="BAP control plane and gateway (Linux x86_64)",
    long_description="The BAP control plane (`bapcontrolplane`) and gateway (`bapgateway`), "
                     "with the load test used to measure them (`bap-loadtest`). Clients: see the bap-ltd package.",
    long_description_content_type="text/markdown",
    license="Apache-2.0",
    url="https://github.com/anandbap/bapltd",
    packages=["bap_ltd_server"],
    package_data={"bap_ltd_server": ["bin/*", "perf/*"]},
    python_requires=">=3.8",
    entry_points={"console_scripts": [
        "bapcontrolplane = bap_ltd_server:controlplane",
        "bapgateway = bap_ltd_server:gateway",
        "bap-loadtest = bap_ltd_server:loadtest",
    ]},
    options={"bdist_wheel": {"plat_name": "manylinux2014_x86_64", "python_tag": "py3"}},
)
