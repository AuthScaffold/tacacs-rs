# YANG configuration reference

This reference lists the `tacacsrs` configuration nodes for runtime policy, local services and certificate revocation. Paths start at the module-qualified container. `runtime-policy` and `local-services` augment `ietf-system:system`. `certificate-revocation` augments the TACACS+ container under that system.

The entries show schema defaults after grouping expansion and refinement. The [SONiC](sonic.md#runtime-policy-in-config-db) and [KubeSONiC](kubesonic.md#runtime-policy) guides describe platform-specific names, restrictions and overrides. For example, the schema defaults revocation enforcement to `disabled`, while SONiC defaults to `hard-fail` when the revocation row is present.

```{include} ../libraries/tacacsrs_config/yang/reference.md
```
