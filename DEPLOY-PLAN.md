# Patched image rollout plan

1. Build the patched Rauthy source from this worktree using the repository's
   existing container build workflow, without changing the source tag or
   publishing a release tag.
2. Push the resulting image to a controlled OCI registry, using an immutable
   tag containing the patch revision. Do not overwrite the existing release
   tag.
3. Update the Rauthy StatefulSet manifest at `apps/rauthy/rauthy.yaml` to use
   that immutable image reference.
4. Submit the manifest change through the normal deployment review workflow.
   The workflow should render the manifests, show the image-only diff, and
   wait for the rollout and readiness checks.
5. Verify both discovery endpoints return the same metadata and that
   `client_id_metadata_document_supported` matches the configured
   `ENABLE_EPHEMERAL_CLIENTS` value. Roll back by restoring the prior image
   reference if readiness or discovery checks fail.

This plan does not require a proxy response rewrite; the application should
emit the correct metadata directly.
