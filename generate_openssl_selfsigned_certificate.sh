#!/bin/sh
set -eu
umask 077

# OpenSSL 3.5+ can generate ML-DSA-65. Use the seed-only PKCS#8 format
# accepted by Go. Older OpenSSL users can run ssh3-server -generate-selfsigned-cert.
if [ -e priv.key ] || [ -e cert.pem ]; then
    echo "Refusing to overwrite an existing priv.key or cert.pem" >&2
    exit 1
fi
openssl req -x509 -nodes -newkey ML-DSA-65 -provparam ml-dsa.output_formats=seed-only \
    -keyout priv.key -days 3660 -out cert.pem -subj "/CN=selfsigned.ssh3" \
    -addext "subjectAltName = DNS:selfsigned.ssh3"
