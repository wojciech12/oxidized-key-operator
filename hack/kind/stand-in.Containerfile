# A stand-in for the Keycloak image in the CI cluster. It serves the health paths on the management
# port, and it exits at once while STAND_IN_FAIL is yes, which makes a broken pod.
FROM docker.io/library/debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends busybox-static \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /srv/health && touch /srv/health/ready /srv/health/live /srv/health/started
# The operator passes arguments that this shell ignores.
ENTRYPOINT ["/bin/sh", "-c", "[ \"$STAND_IN_FAIL\" != yes ] || exit 1; exec busybox httpd -f -p 9000 -h /srv"]
