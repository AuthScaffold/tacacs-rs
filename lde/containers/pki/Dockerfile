FROM alpine:3.23

RUN apk add --no-cache openssl flock

COPY openssl.cnf pki.sh /opt/lde/

ENTRYPOINT ["sh", "/opt/lde/pki.sh"]
CMD ["serve"]
