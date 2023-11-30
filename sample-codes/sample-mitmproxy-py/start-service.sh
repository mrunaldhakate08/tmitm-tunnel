#!/bin/bash
# Starts the proxy (if it crashes with a non-graceful exit code it will auto-restart)

# Grab directory this script is located in
DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

#CMD="/usr/local/bin/mitmdump --set listen_port=8000 --set block_global=false -s ${DIR}/script.py &"
CMD="nohup mitmdump --set listen_port=8000 --set block_global=false -s ${DIR}/service.py &"
until eval $CMD; do
        echo "Proxy crashed with exit code $?, restarting..." >&2
        sleep 1
done

exit 0

