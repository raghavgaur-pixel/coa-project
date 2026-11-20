# Sandboxed container for the Trojan Sentinel backend.
# Build from the project root (the folder containing index.html):
#   docker build -f backend/Dockerfile -t trojan-sentinel .
# Run locked down (read-only FS, no capabilities, non-root, resource caps):
#   docker run --rm -p 127.0.0.1:8080:8080 \
#     --read-only --cap-drop ALL --security-opt no-new-privileges \
#     --pids-limit 64 --memory 128m --cpus 1 trojan-sentinel
# The access token is printed in the container log (it binds 0.0.0.0 inside).

FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends g++ make \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY backend/ backend/
RUN make -C backend clean all test

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin sentinel
COPY --from=build /src/backend/build/trojan-sentinel /usr/local/bin/trojan-sentinel
COPY index.html app.js engine.js /srv/www/
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/trojan-sentinel", "--www", "/srv/www", "--host", "0.0.0.0", "--port", "8080"]
