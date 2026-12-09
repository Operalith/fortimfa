FROM freeradius/freeradius-server:3.2.10-alpine@sha256:91acbee4a1f532e3a266ae3d7f153a5cf21f5faa9bc14116d5d1fe2c2a746c27

COPY clients.conf /opt/etc/raddb/clients.conf
COPY proxy.conf /opt/etc/raddb/proxy.conf
COPY eap /opt/etc/raddb/mods-available/eap
COPY inner-tunnel /opt/etc/raddb/sites-available/inner-tunnel
COPY default /opt/etc/raddb/sites-available/default
COPY docker-entrypoint.sh /usr/local/bin/fortimfa-radius-entrypoint

RUN chmod 0755 /usr/local/bin/fortimfa-radius-entrypoint \
    && sed -i 's/^[[:space:]]*#[[:space:]]*suppress_secrets = yes/suppress_secrets = yes/' /opt/etc/raddb/radiusd.conf \
    && chmod -R a+rX /opt/etc/raddb

ENTRYPOINT ["/usr/local/bin/fortimfa-radius-entrypoint"]
CMD ["radiusd"]
