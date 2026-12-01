#!/bin/sh
# Generate the Python modules (ferrosip/v1/ferrosip_pb2*.py) from the .proto.
set -e
cd "$(dirname "$0")"
python3 -m grpc_tools.protoc -I ../../../crates/mod-grpc/proto \
  --python_out=. --grpc_python_out=. ferrosip/v1/ferrosip.proto
