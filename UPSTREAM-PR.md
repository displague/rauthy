# Make CIMD discovery metadata reflect configuration

## Summary

Advertise `client_id_metadata_document_supported` only when ephemeral clients
are enabled.

## Problem

The discovery document currently always advertises support for Client ID
Metadata Documents, even when ephemeral clients are disabled. Clients can
therefore select CIMD and receive behavior that the server configuration has
explicitly disabled, instead of selecting another supported registration
mechanism.

## Proposed change

Set the discovery field from
`vars.ephemeral_clients.enable`. Extend the discovery test so an enabled
configuration verifies the advertised capability.

This keeps discovery aligned with the feature gate and does not change the
ephemeral-client implementation or registration behavior.

## Validation

- `cargo fmt --all -- --check`
- `cargo check -p rauthy-data`
- `cargo test -p rauthy-data`
- `cargo build -p rauthy`
