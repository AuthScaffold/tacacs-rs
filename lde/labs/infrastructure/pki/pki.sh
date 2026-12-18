#!/bin/sh
set -eu
umask 077

export CRL_DISTRIBUTION_URL="${CRL_DISTRIBUTION_URL:-http://127.0.0.1:8080/crl/ca.crl}"
config=/opt/lde/openssl.cnf

fail() {
    echo "$*" >&2
    exit 1
}

server_directory() {
    case "${1:-}" in
        1|2|3) printf '/certificates/%s\n' "$1" ;;
        *) fail "Specify server 1, 2, or 3." ;;
    esac
}

issue() {
    directory=$(server_directory "$1")
    openssl req -new -newkey rsa:3072 -nodes \
        -keyout "$directory/server.key.next" -out /pki/server.csr -subj /CN=MyServer
    openssl ca -batch -notext -config "$config" \
        -in /pki/server.csr -out "$directory/server.crt.next"
    openssl verify -CAfile /pki/ca.crt "$directory/server.crt.next"
    mv "$directory/server.key.next" "$directory/server.key"
    mv "$directory/server.crt.next" "$directory/server.crt"
    cp /pki/ca.crt "$directory/ca.crt"
    chmod 644 "$directory/server.crt" "$directory/ca.crt"
    rm /pki/server.csr
}

refresh() {
    openssl ca -batch -config "$config" -gencrl -out /pki/ca.crl.pem
    openssl crl -in /pki/ca.crl.pem -verify -CAfile /pki/ca.crt -noout
    openssl crl -in /pki/ca.crl.pem -outform DER -out /public/crl/.ca.crl.next
    chmod 644 /public/crl/.ca.crl.next
    mv /public/crl/.ca.crl.next /public/crl/ca.crl
}

initialize() {
    case "$CRL_DISTRIBUTION_URL" in
        http://*) ;;
        *) fail "CRL_DISTRIBUTION_URL must be an HTTP URL reachable from the agent." ;;
    esac
    if test -f /pki/distribution-url; then
        test "$(cat /pki/distribution-url)" = "$CRL_DISTRIBUTION_URL" ||
            fail "The CRL URL differs from the issued certificates. Restore CRL_DISTRIBUTION_URL."
    else
        printf '%s\n' "$CRL_DISTRIBUTION_URL" > /pki/distribution-url
    fi
    rm -f /pki/ready
    if ! test -f /pki/ca.crt; then
        test ! -f /pki/ca.key && test ! -f /pki/index.txt && test ! -f /pki/serial ||
            fail "Incomplete CA state. Restore the matching CA certificate, key, and database."
        for server in 1 2 3; do
            directory=$(server_directory "$server")
            test ! -f "$directory/server.crt" && test ! -f "$directory/server.key" ||
                fail "Server credentials exist without their CA. Restore the matching PKI state."
        done
        openssl req -x509 -newkey rsa:3072 -nodes -days 3650 \
            -keyout /pki/ca.key.next -out /pki/ca.crt.next \
            -subj '/CN=tacacs-rs LDE CA' \
            -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
            -addext 'keyUsage=critical,keyCertSign,cRLSign' \
            -addext 'subjectKeyIdentifier=hash'
        mv /pki/ca.key.next /pki/ca.key
        mv /pki/ca.crt.next /pki/ca.crt
    fi
    test -f /pki/ca.key ||
        fail "The CA private key is missing. Restore the matching PKI state."
    openssl x509 -in /pki/ca.crt -checkend 604800 -noout ||
        fail "The development CA expires in less than seven days. Replace the development PKI."
    mkdir -p /pki/issued /public/crl
    chmod 700 /pki
    chmod 755 /public /public/crl
    test -f /pki/index.txt || touch /pki/index.txt
    test -f /pki/serial || openssl rand -hex 16 > /pki/serial
    test -f /pki/crlnumber || printf '1000\n' > /pki/crlnumber
    cp /pki/ca.crt /public/ca.crt
    chmod 644 /public/ca.crt
    for server in 1 2 3; do
        directory=$(server_directory "$server")
        if ! test -f "$directory/server.crt"; then
            issue "$server"
        fi
    done
    refresh
    touch /pki/ready
}

command="${1:-serve}"
if test "$command" = check; then
    test -f /pki/ready
    test -n "$(find /public/crl/ca.crl -mmin -10)"
    exec openssl crl -inform DER -in /public/crl/ca.crl -verify -CAfile /pki/ca.crt -noout
fi

if test "$command" = serve; then
    sh "$0" init
    trap 'exit 0' TERM INT
    while true; do
        sleep 300 &
        wait $!
        sh "$0" refresh
    done
fi

exec 9>/pki/ca.lock
flock -x 9
case "$command" in
    init) initialize ;;
    refresh)
        test -f /pki/ready || fail "Initialize the development PKI first."
        refresh
        ;;
    revoke)
        directory=$(server_directory "${2:-}")
        openssl ca -batch -config "$config" -revoke "$directory/server.crt" \
            -crl_reason keyCompromise
        refresh
        ;;
    renew)
        issue "${2:-}"
        refresh
        ;;
    *) fail "Usage: pki.sh {serve|init|refresh|revoke SERVER|renew SERVER|check}" ;;
esac
