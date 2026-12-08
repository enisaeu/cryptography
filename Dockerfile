FROM debian:trixie
WORKDIR /sogis
RUN apt-get update                                           && \
    apt-get install -yq --no-install-recommends                 \
        python3.13                                              \
        python3-pip                                             \
        libgmp-dev                                              \
        build-essential                                         \
        git                                                  && \
    apt-get clean                                            && \
    rm -rf /var/lib/apt/lists/                               && \
    pip install --no-cache-dir --break-system-packages          \
        gmpy2                                                   \
        pyfinite                                                \
        fastecdsa                                               \
        pycryptodome
USER 1000
COPY KATs ./KATs/
COPY check ./check/
WORKDIR /sogis/check
