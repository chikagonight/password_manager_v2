FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends software-properties-common ca-certificates \
    && add-apt-repository -y ppa:deadsnakes/ppa \
    && apt-get update \
    && apt-get install -y --no-install-recommends python3.14 libpython3.14 python3.14-venv python3.14-tk binutils libx11-6 libxext6 libxrender1 libxft2 libfontconfig1 fonts-dejavu-core xvfb xauth

COPY requirements-build.lock /opt/requirements-build.lock
RUN python3.14 -m venv /opt/build-venv \
    && /opt/build-venv/bin/python -m pip install --no-deps -r /opt/requirements-build.lock \
    && /opt/build-venv/bin/python -m pip check
ENV PATH="/opt/build-venv/bin:${PATH}" \
    TMPDIR=/work/tmp \
    PYINSTALLER_CONFIG_DIR=/work/pyinstaller-cache
WORKDIR /src
