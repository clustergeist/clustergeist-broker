#!/bin/sh
set -eu

case ${1-}:$# in
    --system:1|--destdir:2)
        exec /bin/sh "$(dirname -- "$0")/install-broker.sh" --remove "$@" ;;
    *)
        echo 'Usage: sh ./uninstall-broker.sh --destdir /absolute/staging/directory'
        echo '       sudo sh ./uninstall-broker.sh --system'
        echo 'Stop and disable the service. Keep accounts, configuration and encrypted credentials.'
        [ "${1-}" = --help ] || exit 2 ;;
esac
