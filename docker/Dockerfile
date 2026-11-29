FROM node:22-alpine3.24

# Knot DNS signs and serves the zones; knot-utils brings kdig, keymgr and
# kzonecheck. Pinned to the 3.5 series (Alpine 3.24 ships 3.5.10), the same
# version as the ns2 kit's cznic/knot image. su-exec drops root after fixing
# ownership; tini reaps and forwards signals.
RUN apk add --no-cache 'knot~3.5' 'knot-utils~3.5' su-exec tini

# Arrel has no npm dependencies, only Node's standard library
COPY web /opt/arrel
RUN chmod 755 /opt/arrel/entrypoint.sh

ENV NODE_ENV=production \
    PORT=3000 \
    ARREL_DATA=/data \
    ARREL_KNOT_PORT=5354

# 3000: the web UI (behind the Umbrel login); 5354: Knot, udp and tcp
EXPOSE 3000 5354/udp 5354/tcp
VOLUME /data

# The entrypoint starts as root to fix /data ownership, then runs Arrel (and
# knotd, its child) as uid/gid 1000 (the node image's "node" user, like
# Umbrel's app data). Knot listens on 5354, so it needs no privileges.
ENTRYPOINT ["/sbin/tini", "--", "/opt/arrel/entrypoint.sh"]
CMD ["node", "/opt/arrel/server.js"]
