FROM python:3.12-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        yara \
        binutils \
        file \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 analyst \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/analyst --shell /usr/sbin/nologin analyst

WORKDIR /sandbox

COPY agent.py /sandbox/agent.py
RUN chown 10001:10001 /sandbox/agent.py && chmod 555 /sandbox/agent.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001

ENTRYPOINT ["python3", "/sandbox/agent.py"]
