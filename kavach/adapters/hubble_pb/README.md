# Hubble observer API stubs (generated)

Source: `api/v1/{flow,relay,observer}/*.proto` of Cilium **v1.16.5** (the version measured on the demo
cluster), copied unchanged to `proto/` (Apache-2.0, Copyright Authors of Hubble / Cilium).

Generated with grpcio-tools 1.62.3 (matches the pinned protobuf 4.25.6), from `proto/`:

    python -m grpc_tools.protoc -I . --python_out=OUT --grpc_python_out=OUT flow/flow.proto relay/relay.proto observer/observer.proto

then `flow_pb2.py`, `relay_pb2.py`, `observer_pb2.py` and `observer_pb2_grpc.py` were copied here and their
imports made package-relative (`from flow import ...` -> `from ..flow import ...`,
`from observer import ...` -> `from . import ...`). The empty `*_pb2_grpc.py` of flow and relay are left out.
For another Cilium version, download the same three files from
`https://raw.githubusercontent.com/cilium/cilium/<version>/api/v1/...` and repeat.
