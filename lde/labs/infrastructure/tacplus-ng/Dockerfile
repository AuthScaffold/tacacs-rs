FROM alpine:3.23

RUN apk add --no-cache \
    build-base \
    c-ares-dev \
    curl \
    curl-dev \
    freeradius-client-dev \
    libretls-dev \
    linux-headers \
    linux-pam-dev \
    openssl-dev \
    pcre2-dev \
    perl \
    perl-authen-radius \
    perl-ldap \
    perl-net-ip \
    perl-sys-syslog

ARG TACPLUS_REF=5f77f05eb38f92d163e8b45b656939105ff4de2e
ARG TACPLUS_CONFIGURE_OPTIONS=
ARG TACPLUS_CC="gcc -Wno-error=old-style-definition -Wno-error=unterminated-string-initialization"

RUN wget -O /tmp/tacplus.tar.gz https://github.com/MarcJHuber/event-driven-servers/archive/${TACPLUS_REF}.tar.gz \
    && mkdir /tmp/tacplus-build \
    && tar -xzf /tmp/tacplus.tar.gz --strip-components=1 -C /tmp/tacplus-build \
    && cd /tmp/tacplus-build \
    && ./configure ${TACPLUS_CONFIGURE_OPTIONS} \
    && make CC="${TACPLUS_CC}" \
    && make install \
    && cd / \
    && rm -rf /tmp/tacplus-build \
    && rm /tmp/tacplus.tar.gz

CMD ["/usr/local/sbin/tac_plus-ng", "/usr/local/etc/tac_plus.cfg"]
