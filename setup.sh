#!/bin/bash
# Quick setup script for transparent MITM proxy testing

echo "=== Transparent MITM Proxy Quick Setup ==="
echo ""

# Create .envConfig directory
mkdir -p .envConfig
mkdir -p certs

# Copy example configs if they don't exist
if [ ! -f .envConfig/server.yaml ]; then
    echo "Creating .envConfig/server.yaml..."
    cat > .envConfig/server.yaml << 'EOF'
server:
  tcpPort: ":443"
  websocketPort: ":8080"
  serverHost: "localhost"
  sessionStoreSecret: "test-secret-key-change-me"
  serverLoggerConstant: "TEST"
  enableDebuggingMode: true
  bypassDatabaseSessionCheck: true
EOF
fi

if [ ! -f .envConfig/auth.yaml ]; then
    echo "Creating .envConfig/auth.yaml..."
    cat > .envConfig/auth.yaml << 'EOF'
auth:
  jwtSigningKey: "test-jwt-key-change-me"
  internalApiKey: "test-internal-key"
  ipProApiKey: ""
  ipProApiQueryKey: ""
  cookieEncryptionKey: "test-cookie-key-16bytes"
  aesEncryptionKey: "test-aes-key-32bytes-long"
  authTokenHeaderName: "X-Auth-Token"
  proxyAuthenticationUsername: ""
  proxyAuthenticationPassword: ""
EOF
fi

if [ ! -f .envConfig/cert.yaml ]; then
    echo "Creating .envConfig/cert.yaml..."
    cat > .envConfig/cert.yaml << 'EOF'
cert:
  certificateAuthorityPath: "./certs"
EOF
fi

if [ ! -f .envConfig/staticEnv.yaml ]; then
    echo "Creating .envConfig/staticEnv.yaml..."
    cat > .envConfig/staticEnv.yaml << 'EOF'
staticEnv:
  serverOperationName: "test"
  serverOperationsId: "test-123"
EOF
fi

echo ""
echo "✓ Configuration files created"
echo ""
echo "To start the proxy server, run:"
echo "  go run main.go -transparent_mode=true -addr=0.0.0.0:443 -debug=1"
echo ""
echo "Or use environment config:"
echo "  go run main.go -transparent_mode=true -debug=1"
echo ""

