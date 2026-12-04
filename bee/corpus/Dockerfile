# The image the corpus is written in (bee/corpus/make.sh): the judge's base system and the system's libpcap, which
# the judge's own images do not hold. Built with network; it holds nothing of the project.
FROM mirror.gcr.io/library/ubuntu@sha256:24737cef17f4e22b1977df7d9a05e77c4e28b7da5b8911f8d8ccda136bf3573c
RUN apt-get -o Acquire::Retries=5 update -q \
 && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y -q --no-install-recommends \
      gcc libc6-dev libpcap-dev \
 && rm -rf /var/lib/apt/lists/*
USER 65534:65534
