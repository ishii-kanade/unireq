#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CERT_DIR="${1:-$SCRIPT_DIR/.certs}"
ANDROID_ASSETS_DIR="$REPO_ROOT/examples/android-graphql-sample/app/src/main/assets"
IOS_RESOURCES_DIR="$REPO_ROOT/examples/ios-graphql-sample/Resources"

mkdir -p "$CERT_DIR" "$ANDROID_ASSETS_DIR" "$IOS_RESOURCES_DIR"

echo "Using openssl: $(openssl version)"

# 1. Generate ephemeral ECDSA P-256 Root CA using a portable OpenSSL config file
#    (works identically across OpenSSL 1.1.1, OpenSSL 3.x, and Apple LibreSSL)
cat > "$CERT_DIR/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = unireq Mock GraphQL Root CA

[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always, issuer
EOF

openssl ecparam -name prime256v1 -genkey -noout -out "$CERT_DIR/ca.key"
openssl req -x509 -new -nodes \
  -key "$CERT_DIR/ca.key" \
  -sha256 -days 30 \
  -config "$CERT_DIR/ca.cnf" \
  -extensions v3_ca \
  -out "$CERT_DIR/ca.crt"

# 2. Generate ephemeral ECDSA P-256 Server key (PKCS#8) and CSR
openssl ecparam -name prime256v1 -genkey -noout -out "$CERT_DIR/server_raw.key"
openssl pkcs8 -topk8 -nocrypt -in "$CERT_DIR/server_raw.key" -out "$CERT_DIR/server.key"
rm -f "$CERT_DIR/server_raw.key"

openssl req -new \
  -key "$CERT_DIR/server.key" \
  -subj "/CN=localhost" \
  -out "$CERT_DIR/server.csr"

cat > "$CERT_DIR/ext.cnf" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:10.0.2.2
EOF

# 3. Sign Server cert with SAN for localhost, 127.0.0.1, and Android Emulator host alias 10.0.2.2
openssl x509 -req \
  -in "$CERT_DIR/server.csr" \
  -CA "$CERT_DIR/ca.crt" \
  -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial \
  -out "$CERT_DIR/server.crt" \
  -days 30 -sha256 \
  -extfile "$CERT_DIR/ext.cnf"

rm -f "$CERT_DIR/ca.cnf" "$CERT_DIR/server.csr" "$CERT_DIR/ext.cnf" "$CERT_DIR/ca.srl"

# Verify the signed certificate chain immediately
openssl verify -CAfile "$CERT_DIR/ca.crt" "$CERT_DIR/server.crt"

# 4. Copy ONLY the public Root CA cert into Android assets & iOS bundle resources
cp "$CERT_DIR/ca.crt" "$ANDROID_ASSETS_DIR/mock_root_ca.pem"
cp "$CERT_DIR/ca.crt" "$IOS_RESOURCES_DIR/mock_root_ca.pem"

echo "Generated TLS 1.3 mock certificates in: $CERT_DIR"
echo "Copied public Root CA to Android assets and iOS resources"
