#!/usr/bin/env bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

pkill -9 weed 2>/dev/null || true
sleep 1
rm -rf /tmp/weed_data
mkdir -p /tmp/weed_data

/home/bsbhadauria/.local/bin/weed server -ip=127.0.0.1 -ip.bind=127.0.0.1 -s3 -s3.port=9000 -dir=/tmp/weed_data >/tmp/weed.log 2>&1 &
WEED_PID=$!
trap 'kill $WEED_PID 2>/dev/null || true; rm -rf /tmp/weed_data' EXIT

for i in $(seq 1 30); do
  if curl -s -o /dev/null http://127.0.0.1:9000/; then
    echo "SeaweedFS S3 ready on :9000"
    break
  fi
  sleep 1
done

cd /home/bsbhadauria/PQWrap
./target/release/pqwrap bench-migration --endpoint http://127.0.0.1:9000 --include-1gb
python3 scripts/analyze_benchmarks.py results
