#!/bin/sh
set -eu
mkdir -p /tmp/nginx /tmp/storefront-runtime
/usr/local/bin/generate-storefront-config.sh /tmp/storefront-runtime/storefront-config.json
exec nginx -g 'daemon off;'
