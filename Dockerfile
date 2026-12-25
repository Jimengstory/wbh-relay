# Root Dockerfile for Free Container PaaS (Back4App Containers / Render / HuggingFace Spaces)
FROM dart:stable AS build
WORKDIR /src

COPY packages/wbh_protocol ./packages/wbh_protocol
COPY server/pubspec.yaml ./server/pubspec.yaml
RUN cd server && dart pub get

COPY server ./server
RUN cd server && dart compile exe bin/server.dart -o /wbh-server

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data && chmod 777 /data

WORKDIR /app
COPY --from=build /wbh-server /app/wbh-server

ENV TLS=proxy
ENV PORT=8080
ENV DATA_DIR=/data
ENV RETENTION_DAYS=30

EXPOSE 8080

ENTRYPOINT ["/app/wbh-server"]
