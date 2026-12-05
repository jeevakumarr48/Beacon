FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY beacon ./beacon
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home beacon
COPY --from=build /install /usr/local
COPY config /app/config
WORKDIR /app
ENV BEACON_CONFIG_DIR=/app/config BEACON_DB=/data/beacon.db PYTHONUNBUFFERED=1
USER 10001
EXPOSE 8080
ENTRYPOINT ["beacon"]
CMD ["serve", "--port", "8080"]
