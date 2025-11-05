
PRIVATE_KEY="key.pem"
CERTIFICATE="cert.pem"

# Generate private key
openssl genrsa -out ${PRIVATE_KEY} 2048

# Create certificate and sign it with the private key
openssl req -new -x509 -key ${PRIVATE_KEY} \
    -sha256 -days 3650 -out ${CERTIFICATE} \
    -subj "/CN=sso.example.com/O=Example/C=IT"

chmod 600 ${PRIVATE_KEY}
chmod 666 ${CERTIFICATE}

echo "key: ${PWD}/${PRIVATE_KEY}"
echo "cert: ${PWD}/${CERTIFICATE}"
