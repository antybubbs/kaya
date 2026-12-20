# Security Centre

Security Centre is an optional, vendor-neutral visibility module for homelab and small infrastructure environments. It is disabled by default and does not make external network requests while disabled.

Phase 1A provides the configuration, lifecycle, encrypted credential storage and future polling lease foundation. It does not connect to PatchMon, Wazuh, Graylog or public vulnerability feeds, and it cannot be activated with simulated data in a production installation.

Administrators can review the foundation at **Site Administration → Security Centre**. A future integration phase will add provider-specific validation and capabilities. Security Centre access is a separate per-user module permission; administrator status alone does not grant module access.
