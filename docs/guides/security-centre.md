# Security Centre

Security Centre is an optional, vendor-neutral visibility module for homelab and small infrastructure environments. It is disabled by default and does not make external network requests while disabled.

Phase 1B adds a read-only PatchMon integration. Kaya uses the documented PatchMon Integration API with a credential scoped to `host:get`; it reads hosts, host statistics and package evidence only. It never calls destructive endpoints or performs remediation. PatchMon server code is not bundled with Kaya.

Administrators configure the integration at **Site Administration → Security Centre**. Enter the PatchMon HTTPS origin, an Integration API key and secret, then use **Test current PatchMon fields** before enabling the source. Credentials are encrypted at rest and are not displayed again. For private PatchMon deployments, add only the approved destination CIDR ranges; TLS certificate verification remains enabled and an optional private CA bundle may be supplied.

The integration accepts PatchMon API responses that provide `effective_status` (PatchMon 2.0.3 and later) and falls back to the older `status` field. Unsupported or malformed responses fail closed and are recorded as redacted integration errors. Polling remains disabled until Security Centre is active and the source has been successfully validated. A restored database requires revalidation before polling resumes.

Security Centre access is a separate per-user module permission; administrator status alone does not grant module access. PatchMon hosts are retained as read-only evidence. Asset Manager associations are never automatic: an administrator must explicitly select an existing asset from the host detail page. Kaya does not install agents, change PatchMon state, or execute package updates.
