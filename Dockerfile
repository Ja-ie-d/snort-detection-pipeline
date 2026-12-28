# Snort 3 has no official Ubuntu package, so stage 1 compiles it from source.
# Stage 2 copies only the results, which keeps the final image small.
FROM ubuntu:24.04 AS build
ARG DAQ_VERSION=v3.0.29
ARG SNORT_VERSION=3.13.3.0
ARG JOBS=2
RUN apt-get update && apt-get install -y --no-install-recommends \
    autoconf automake bison build-essential ca-certificates cmake flex git \
    libdumbnet-dev libfl-dev libhwloc-dev libluajit-5.1-dev liblzma-dev libmnl-dev \
    libpcap-dev libpcre2-dev libssl-dev libtool pkg-config uuid-dev zlib1g-dev
WORKDIR /src
RUN git clone --depth 1 -b ${DAQ_VERSION} https://github.com/snort3/libdaq \
    && cd libdaq && ./bootstrap && ./configure --prefix=/usr/local \
    && make -j${JOBS} install && ldconfig
RUN git clone --depth 1 -b ${SNORT_VERSION} https://github.com/snort3/snort3 \
    && cd snort3 && ./configure_cmake.sh --prefix=/usr/local \
    && cd build && make -j${JOBS} install && strip /usr/local/bin/snort

FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    libdumbnet1 libhwloc15 libluajit-5.1-2 liblzma5 libmnl0 libnuma1 libpcap0.8t64 \
    libpcre2-8-0 libssl3t64 libuuid1 zlib1g \
    python3 python3-pytest python3-scapy python3-yaml tcpdump \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local /usr/local
RUN ldconfig && snort -V
WORKDIR /lab
CMD ["python3", "-m", "pytest", "-v"]
