#!/bin/sh
# Generate the Go package (gen/ferrosipv1) from the .proto. Needs protoc and
# the two plugins:
#   go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
#   go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
set -e
cd "$(dirname "$0")"
PROTO=ferrosip/v1/ferrosip.proto
PKG=example.com/ferrosip-grpc/gen/ferrosipv1
mkdir -p gen/ferrosipv1
protoc -I ../../../crates/mod-grpc/proto \
  --go_out=gen/ferrosipv1 --go_opt=paths=source_relative --go_opt="M$PROTO=$PKG" \
  --go-grpc_out=gen/ferrosipv1 --go-grpc_opt=paths=source_relative --go-grpc_opt="M$PROTO=$PKG" \
  "$PROTO"
# paths=source_relative keeps ferrosip/v1/: flatten it into the package dir.
mv gen/ferrosipv1/ferrosip/v1/*.go gen/ferrosipv1/
rm -r gen/ferrosipv1/ferrosip
