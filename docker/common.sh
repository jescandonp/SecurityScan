#!/bin/sh
# Usado SOLO en etapas de construcción. Si se montó el secreto build_ca (bundle completo de CA,
# p. ej. sistema + proxy corporativo), lo exporta para Python, pip, Go y Node. Nunca se copia a
# la imagen final.
if [ -s /run/secrets/build_ca ]; then
  export WARSCAN_BUILD_CA=/run/secrets/build_ca
  export SSL_CERT_FILE=/run/secrets/build_ca
  export PIP_CERT=/run/secrets/build_ca
  export NODE_EXTRA_CA_CERTS=/run/secrets/build_ca
  export REQUESTS_CA_BUNDLE=/run/secrets/build_ca
fi
exec "$@"
