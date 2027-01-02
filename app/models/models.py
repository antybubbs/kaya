from datetime import date, datetime
from uuid import uuid4
from sqlalchemy import BigInteger, Boolean, Date, DateTime, Float, ForeignKey, Index, Integer, LargeBinary, String, Text, UniqueConstraint, false, text, true
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db.session import Base
from app.services.user_names import user_display_name


BYTE_COUNT = BigInteger().with_variant(Integer(), "sqlite")


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    first_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    last_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    role: Mapped[str] = mapped_column(String(30), default="viewer")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    totp_secret: Mapped[str | None] = mapped_column(Text, nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    authentication_type: Mapped[str] = mapped_column(String(30), default="local", index=True)
    is_break_glass: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    role_source: Mapped[str] = mapped_column(String(30), default="local", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    external_identities = relationship("ExternalIdentity", foreign_keys="ExternalIdentity.user_id", back_populates="user")
    module_permissions = relationship(
        "UserModulePermission",
        foreign_keys="UserModulePermission.user_id",
        back_populates="user",
        cascade="all, delete-orphan",
    )

    @property
    def display_name(self) -> str:
        return user_display_name(self.first_name, self.last_name, self.email)


class UserModulePermission(Base):
    __tablename__ = "user_module_permissions"
    __table_args__ = (
        UniqueConstraint("user_id", "module_key", name="uq_user_module_permissions_user_module"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    module_key: Mapped[str] = mapped_column(String(80), index=True)
    allowed: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    user = relationship("User", foreign_keys=[user_id], back_populates="module_permissions")
    creator = relationship("User", foreign_keys=[created_by])


class OIDCProvider(Base):
    __tablename__ = "oidc_providers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), default="OpenID Connect")
    issuer: Mapped[str] = mapped_column(String(1000), default="")
    client_id: Mapped[str] = mapped_column(String(500), default="")
    encrypted_client_secret: Mapped[str | None] = mapped_column(Text, nullable=True)
    scopes: Mapped[str] = mapped_column(String(500), default="openid profile email")
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=10)
    use_userinfo: Mapped[bool] = mapped_column(Boolean, default=True)
    require_verified_email: Mapped[bool] = mapped_column(Boolean, default=True)
    allow_jit_provisioning: Mapped[bool] = mapped_column(Boolean, default=False)
    email_matching_mode: Mapped[str] = mapped_column(String(40), default="disabled")
    allowed_email_domains: Mapped[str | None] = mapped_column(Text, nullable=True)
    default_role: Mapped[str] = mapped_column(String(30), default="viewer")
    sync_roles_on_login: Mapped[bool] = mapped_column(Boolean, default=False)
    update_names_on_login: Mapped[bool] = mapped_column(Boolean, default=True)
    update_email_on_login: Mapped[bool] = mapped_column(Boolean, default=False)
    end_session_on_logout: Mapped[bool] = mapped_column(Boolean, default=False)
    email_claim: Mapped[str] = mapped_column(String(255), default="email")
    email_verified_claim: Mapped[str] = mapped_column(String(255), default="email_verified")
    name_claim: Mapped[str] = mapped_column(String(255), default="name")
    first_name_claim: Mapped[str] = mapped_column(String(255), default="given_name")
    last_name_claim: Mapped[str] = mapped_column(String(255), default="family_name")
    preferred_username_claim: Mapped[str] = mapped_column(String(255), default="preferred_username")
    group_claim: Mapped[str] = mapped_column(String(255), default="groups")
    role_mappings_json: Mapped[str] = mapped_column(Text, default="[]")
    group_matching_case_sensitive: Mapped[bool] = mapped_column(Boolean, default=False)
    discovery_status: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    discovery_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_fetched_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_tested_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    test_login_succeeded_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    identities = relationship("ExternalIdentity", back_populates="provider")


class ExternalIdentity(Base):
    __tablename__ = "external_identities"
    __table_args__ = (
        UniqueConstraint("provider_id", "issuer", "subject", name="uq_external_identity_security_key"),
        UniqueConstraint("provider_id", "user_id", name="uq_external_identity_provider_user"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    provider_id: Mapped[int] = mapped_column(ForeignKey("oidc_providers.id", ondelete="CASCADE"), index=True)
    issuer: Mapped[str] = mapped_column(String(1000), index=True)
    subject: Mapped[str] = mapped_column(String(500), index=True)
    email_at_link_time: Mapped[str | None] = mapped_column(String(255), nullable=True)
    current_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    preferred_username: Mapped[str | None] = mapped_column(String(255), nullable=True)
    claims_summary_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    role_management: Mapped[str] = mapped_column(String(30), default="local")
    linked_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    link_method: Mapped[str] = mapped_column(String(40))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    user = relationship("User", foreign_keys=[user_id], back_populates="external_identities")
    linked_by = relationship("User", foreign_keys=[linked_by_user_id])
    provider = relationship("OIDCProvider", back_populates="identities")


class OIDCTransaction(Base):
    __tablename__ = "oidc_transactions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    transaction_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    state_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    encrypted_nonce: Mapped[str] = mapped_column(Text)
    encrypted_code_verifier: Mapped[str] = mapped_column(Text)
    provider_id: Mapped[int] = mapped_column(ForeignKey("oidc_providers.id", ondelete="CASCADE"), index=True)
    flow_type: Mapped[str] = mapped_column(String(40), default="login", index=True)
    target_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    initiated_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    link_invitation_id: Mapped[int | None] = mapped_column(ForeignKey("oidc_link_invitations.id", ondelete="SET NULL"), nullable=True, index=True)
    return_path: Mapped[str] = mapped_column(String(500), default="/dashboard")
    validated_claims_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)


class OIDCLinkInvitation(Base):
    __tablename__ = "oidc_link_invitations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    provider_id: Mapped[int] = mapped_column(ForeignKey("oidc_providers.id", ondelete="CASCADE"), index=True)
    created_by_user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    recipient_binding_hash: Mapped[str] = mapped_column(String(64))
    provider_binding_hash: Mapped[str] = mapped_column(String(64))
    redemption_session_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)

    @property
    def lifecycle_status(self) -> str:
        if self.revoked_at is not None:
            return "revoked"
        if self.completed_at is not None:
            return "completed"
        if self.expires_at < datetime.utcnow():
            return "expired"
        if self.used_at is not None:
            return "claimed"
        return "pending"


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    user = relationship("User")


class AppSession(Base):
    __tablename__ = "app_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    session_id: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    ip_address: Mapped[str | None] = mapped_column(String(80), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(500), nullable=True)
    encrypted_oidc_id_token: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    user = relationship("User")


class Licence(Base):
    __tablename__ = "licences"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    licence_id: Mapped[str | None] = mapped_column(String(120), index=True, nullable=True)
    parent_program: Mapped[str | None] = mapped_column(String(255), nullable=True)
    organisation: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    product: Mapped[str] = mapped_column(String(500), index=True)
    vendor: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    encrypted_product_key: Mapped[str] = mapped_column(Text)
    licence_type: Mapped[str | None] = mapped_column(String(120), index=True, nullable=True)
    activations: Mapped[str | None] = mapped_column(String(120), nullable=True)
    seats: Mapped[int | None] = mapped_column(Integer, nullable=True)
    osa_status: Mapped[str | None] = mapped_column(String(120), nullable=True)
    expiry_date: Mapped[datetime | None] = mapped_column(Date, nullable=True)
    is_favourite: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class IPAddress(Base):
    __tablename__ = "ip_addresses"
    __table_args__ = (UniqueConstraint("vlan_id", "address", name="uq_ip_addresses_vlan_address"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vlan_id: Mapped[int | None] = mapped_column(ForeignKey("vlans.id"), nullable=True, index=True)
    address: Mapped[str] = mapped_column(String(80), index=True)
    category: Mapped[str | None] = mapped_column(String(120), index=True, nullable=True)
    name: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    mac_address: Mapped[str | None] = mapped_column(String(17), index=True, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    assignment_type: Mapped[str] = mapped_column(String(20), default="Static")
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    vlan = relationship("VLAN")
    traffic_monitoring = relationship("TrafficDeviceMonitoring", uselist=False, cascade="all, delete-orphan", back_populates="ip_address")


class VLAN(Base):
    __tablename__ = "vlans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    subnet_cidr: Mapped[str | None] = mapped_column(String(80), index=True, nullable=True)
    # An administrator allowed Native Network Scan to probe this subnet.
    scan_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class NetworkScan(Base):
    """One Native Network Scan. ``active_slot`` is unique while queued or running."""

    __tablename__ = "network_scans"
    __table_args__ = (Index("ix_network_scans_vlan_queued", "vlan_id", "queued_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vlan_id: Mapped[int] = mapped_column(ForeignKey("vlans.id", ondelete="CASCADE"))
    subnet_cidr: Mapped[str] = mapped_column(String(80))
    start_address: Mapped[str] = mapped_column(String(45))
    end_address: Mapped[str] = mapped_column(String(45))
    trigger: Mapped[str] = mapped_column(String(20), default="manual")
    requested_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    active_slot: Mapped[str | None] = mapped_column(String(20), nullable=True, unique=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    stage: Mapped[str | None] = mapped_column(String(20), nullable=True)
    stage_done: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    stage_total: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    total: Mapped[int] = mapped_column(Integer)
    checked: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    responded: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    errors: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    message: Mapped[str | None] = mapped_column(String(300), nullable=True)
    queued_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class NetworkScanSchedule(Base):
    """Automatic scans of one VLAN. No row means that automatic scanning is off. Empty addresses mean the whole subnet."""

    __tablename__ = "network_scan_schedules"
    vlan_id: Mapped[int] = mapped_column(ForeignKey("vlans.id", ondelete="CASCADE"), primary_key=True, autoincrement=False)
    interval_hours: Mapped[int] = mapped_column(Integer)
    start_address: Mapped[str] = mapped_column(String(45), default="", server_default="")
    end_address: Mapped[str] = mapped_column(String(45), default="", server_default="")
    next_run_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    skipped_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    skip_reason: Mapped[str | None] = mapped_column(String(300), nullable=True)


class NetworkScanObservation(Base):
    """Address activity seen by Native Network Scan. Never a managed record or a device identity."""

    __tablename__ = "network_scan_observations"
    __table_args__ = (
        UniqueConstraint("vlan_id", "address", name="uq_network_scan_observations_vlan_address"),
        Index("ix_network_scan_observations_vlan_number", "vlan_id", "address_number"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vlan_id: Mapped[int] = mapped_column(ForeignKey("vlans.id", ondelete="CASCADE"))
    address: Mapped[str] = mapped_column(String(45))
    address_number: Mapped[int] = mapped_column(BigInteger)
    hostname: Mapped[str | None] = mapped_column(String(253), nullable=True)
    method: Mapped[str] = mapped_column(String(24))
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_result: Mapped[str] = mapped_column(String(20), default="responded")
    first_seen_at: Mapped[datetime] = mapped_column(DateTime)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime)
    last_checked_at: Mapped[datetime] = mapped_column(DateTime)
    dismissed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class NetworkMonitor(Base):
    __tablename__ = "network_monitors"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_address_id: Mapped[int] = mapped_column(ForeignKey("ip_addresses.id"), unique=True, index=True)
    check_type: Mapped[str] = mapped_column(String(30), default="icmp")
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    interval_seconds: Mapped[int] = mapped_column(Integer, default=300)
    timeout_ms: Mapped[int] = mapped_column(Integer, default=2000)
    notify_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    use_default_thresholds: Mapped[bool] = mapped_column(Boolean, default=True)
    failure_threshold: Mapped[int] = mapped_column(Integer, default=3)
    latency_warning_ms: Mapped[int] = mapped_column(Integer, default=100)
    latency_critical_ms: Mapped[int] = mapped_column(Integer, default=250)
    packet_loss_warning_percent: Mapped[int] = mapped_column(Integer, default=5)
    packet_loss_critical_percent: Mapped[int] = mapped_column(Integer, default=25)
    degraded_threshold: Mapped[int] = mapped_column(Integer, default=2)
    recovery_state_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    consecutive_degraded: Mapped[int] = mapped_column(Integer, default=0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    recovery_threshold: Mapped[int] = mapped_column(Integer, default=3)
    consecutive_successes: Mapped[int] = mapped_column(Integer, default=0)
    last_status: Mapped[str | None] = mapped_column(String(30), nullable=True, index=True)
    state_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    state_changed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    is_in_maintenance: Mapped[bool] = mapped_column(Boolean, default=False)
    last_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_packet_loss_percent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    ip_address = relationship("IPAddress")


class NetworkMonitorCheck(Base):
    __tablename__ = "network_monitor_checks"
    __table_args__ = (Index("ix_network_monitor_checks_monitor_checked_at", "monitor_id", "checked_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    monitor_id: Mapped[int] = mapped_column(ForeignKey("network_monitors.id"), index=True)
    status: Mapped[str] = mapped_column(String(30), index=True)
    health_state: Mapped[str | None] = mapped_column(String(30), nullable=True, index=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    packet_loss_percent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_time_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    checked_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    monitor = relationship("NetworkMonitor")


class NetworkMonitorTransition(Base):
    """A durable derived-state change linked to the observation that caused it."""

    __tablename__ = "network_monitor_transitions"
    __table_args__ = (
        Index(
            "ix_network_monitor_transitions_monitor_transitioned",
            "monitor_id",
            "transitioned_at",
        ),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    monitor_id: Mapped[int] = mapped_column(
        ForeignKey("network_monitors.id", ondelete="CASCADE"), index=True
    )
    previous_state: Mapped[str] = mapped_column(String(30))
    new_state: Mapped[str] = mapped_column(String(30), index=True)
    transitioned_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, index=True
    )
    # Retained as an immutable audit reference even after raw observation
    # retention compacts the corresponding check row.
    triggering_observation_id: Mapped[int] = mapped_column(Integer, index=True)
    consecutive_successes: Mapped[int] = mapped_column(Integer, default=0)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    reason: Mapped[str] = mapped_column(String(500))
    correlation_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)


class NetworkMonitorEvent(Base):
    __tablename__ = "network_monitor_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    monitor_id: Mapped[int] = mapped_column(ForeignKey("network_monitors.id"), index=True)
    event_type: Mapped[str] = mapped_column(String(40), index=True)
    severity: Mapped[str] = mapped_column(String(20), default="info", index=True)
    message: Mapped[str] = mapped_column(String(500))
    occurred_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    monitor = relationship("NetworkMonitor")


class NetworkMonitorOutage(Base):
    __tablename__ = "network_monitor_outages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    monitor_id: Mapped[int] = mapped_column(ForeignKey("network_monitors.id"), index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    incident_type: Mapped[str] = mapped_column(String(30), default="offline", index=True)
    failure_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    details_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    monitor = relationship("NetworkMonitor")


class NetworkMonitorStatistic(Base):
    __tablename__ = "network_monitor_statistics"
    __table_args__ = (Index("ix_network_monitor_statistics_monitor_bucket_start", "monitor_id", "bucket_start"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    monitor_id: Mapped[int] = mapped_column(ForeignKey("network_monitors.id"), index=True)
    bucket_start: Mapped[datetime] = mapped_column(DateTime, index=True)
    bucket_seconds: Mapped[int] = mapped_column(Integer, index=True)
    sample_count: Mapped[int] = mapped_column(Integer, default=0)
    up_count: Mapped[int] = mapped_column(Integer, default=0)
    latency_sample_count: Mapped[int] = mapped_column(Integer, default=0)
    avg_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    min_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    max_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    jitter_sample_count: Mapped[int] = mapped_column(Integer, default=0)
    avg_jitter_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    max_jitter_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    loss_sample_count: Mapped[int] = mapped_column(Integer, default=0)
    avg_packet_loss_percent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    health_state: Mapped[str | None] = mapped_column(String(30), nullable=True)
    monitor = relationship("NetworkMonitor")


class TrafficMonitoringConfiguration(Base):
    """Singleton feature and retention policy for the separate traffic domain."""

    __tablename__ = "traffic_monitoring_configurations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    high_resolution_retention_hours: Mapped[int] = mapped_column(Integer, default=24)
    five_minute_retention_days: Mapped[int] = mapped_column(Integer, default=7)
    hourly_retention_days: Mapped[int] = mapped_column(Integer, default=90)
    daily_retention_days: Mapped[int] = mapped_column(Integer, default=365)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class TrafficSource(Base):
    """Vendor-neutral traffic source configuration and observed health."""

    __tablename__ = "traffic_sources"
    __table_args__ = (
        UniqueConstraint("name", name="uq_traffic_sources_name"),
        Index("ix_traffic_sources_active_state", "is_deleted", "is_enabled", "configuration_state"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    provider_key: Mapped[str] = mapped_column(String(60), index=True)
    source_category: Mapped[str] = mapped_column(String(30), index=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    configuration_state: Mapped[str] = mapped_column(String(30), default="unconfigured", index=True)
    health_state: Mapped[str] = mapped_column(String(30), default="unconfigured", index=True)
    health_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    destination_port: Mapped[int] = mapped_column(Integer, default=161)
    security_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    snmp_auth_protocol: Mapped[str | None] = mapped_column(String(20), nullable=True)
    snmp_privacy_protocol: Mapped[str | None] = mapped_column(String(20), nullable=True)
    encrypted_snmp_authentication: Mapped[str | None] = mapped_column(Text, nullable=True)
    encrypted_snmp_privacy: Mapped[str | None] = mapped_column(Text, nullable=True)
    exporter_allowlist_json: Mapped[str] = mapped_column(Text, default="[]")
    collector_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    polling_interval_seconds: Mapped[int] = mapped_column(Integer, default=60)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    last_received_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    last_failed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    last_error_category: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    last_poll_duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    backoff_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    last_counter_observation_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_rate_in_bps: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    last_rate_out_bps: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    interfaces = relationship("TrafficInterface", cascade="all, delete-orphan", back_populates="source")


class TrafficInterface(Base):
    __tablename__ = "traffic_interfaces"
    __table_args__ = (
        UniqueConstraint("source_id", "interface_key", name="uq_traffic_interfaces_source_key"),
        Index("ix_traffic_interfaces_source_wan", "source_id", "is_wan", "is_enabled"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    interface_key: Mapped[str] = mapped_column(String(120))
    interface_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    display_name: Mapped[str] = mapped_column(String(255))
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    is_wan: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    inbound_direction: Mapped[str] = mapped_column(String(20), default="download")
    outbound_direction: Mapped[str] = mapped_column(String(20), default="upload")
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    admin_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    oper_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_discovered_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    speed_bps: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    source = relationship("TrafficSource", back_populates="interfaces")


class TrafficLocalNetwork(Base):
    __tablename__ = "traffic_local_networks"
    __table_args__ = (UniqueConstraint("network_cidr", name="uq_traffic_local_networks_cidr"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    network_cidr: Mapped[str] = mapped_column(String(80), index=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class TrafficDiscoveryConfiguration(Base):
    """Independent, disabled-by-default configuration for flow IP discovery."""

    __tablename__ = "traffic_discovery_configurations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    detailed_retention_hours: Mapped[int] = mapped_column(Integer, default=72)
    summary_retention_days: Mapped[int] = mapped_column(Integer, default=30)
    max_detail_rows: Mapped[int] = mapped_column(Integer, default=100000)
    max_summary_rows: Mapped[int] = mapped_column(Integer, default=100000)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class TrafficDiscoveryNetworkMapping(Base):
    """Explicit exporter-to-VLAN trust scope for discovery only."""

    __tablename__ = "traffic_discovery_network_mappings"
    __table_args__ = (
        UniqueConstraint("source_id", "exporter_identity", "vlan_id", name="uq_traffic_discovery_mapping_identity"),
        Index("ix_traffic_discovery_mappings_source_exporter", "source_id", "exporter_identity", "is_enabled"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    exporter_identity: Mapped[str] = mapped_column(String(45), index=True)
    vlan_id: Mapped[int] = mapped_column(ForeignKey("vlans.id", ondelete="RESTRICT"), index=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    updated_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class TrafficDiscoveryObservation(Base):
    """Bounded endpoint observations; never stores raw flows or counters."""

    __tablename__ = "traffic_discovery_observations"
    __table_args__ = (
        UniqueConstraint(
            "source_id", "exporter_identity", "endpoint_ip", "endpoint_role", "bucket_start",
            name="uq_traffic_discovery_observation_bucket",
        ),
        Index("ix_traffic_discovery_observations_source_time", "source_id", "bucket_start"),
        Index("ix_traffic_discovery_observations_endpoint_time", "endpoint_ip", "bucket_start"),
        Index("ix_traffic_discovery_observations_last_seen", "last_seen_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    exporter_identity: Mapped[str] = mapped_column(String(45))
    endpoint_ip: Mapped[str] = mapped_column(String(45), index=True)
    address_family: Mapped[int] = mapped_column(Integer)
    endpoint_role: Mapped[str] = mapped_column(String(32))
    bucket_start: Mapped[datetime] = mapped_column(DateTime, index=True)
    bucket_seconds: Mapped[int] = mapped_column(Integer, default=300)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime)
    observation_count: Mapped[int] = mapped_column(Integer, default=0)
    classification: Mapped[str] = mapped_column(String(20), default="internal")
    confidence: Mapped[str] = mapped_column(String(20), default="unknown")
    ambiguity_reason: Mapped[str | None] = mapped_column(String(120), nullable=True)


class TrafficDiscoverySummary(Base):
    """Compact hourly discovery history retained independently from traffic usage."""

    __tablename__ = "traffic_discovery_summaries"
    __table_args__ = (
        UniqueConstraint(
            "source_id", "exporter_identity", "endpoint_ip", "endpoint_role", "bucket_start",
            name="uq_traffic_discovery_summary_bucket",
        ),
        Index("ix_traffic_discovery_summaries_source_time", "source_id", "bucket_start"),
        Index("ix_traffic_discovery_summaries_endpoint_time", "endpoint_ip", "bucket_start"),
        Index("ix_traffic_discovery_summaries_last_seen", "last_seen_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    exporter_identity: Mapped[str] = mapped_column(String(45))
    endpoint_ip: Mapped[str] = mapped_column(String(45), index=True)
    address_family: Mapped[int] = mapped_column(Integer)
    endpoint_role: Mapped[str] = mapped_column(String(32))
    bucket_start: Mapped[datetime] = mapped_column(DateTime, index=True)
    bucket_seconds: Mapped[int] = mapped_column(Integer, default=3600)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime)
    observation_count: Mapped[int] = mapped_column(Integer, default=0)
    classification: Mapped[str] = mapped_column(String(20), default="internal")
    confidence: Mapped[str] = mapped_column(String(20), default="unknown")
    ambiguity_reason: Mapped[str | None] = mapped_column(String(120), nullable=True)


class TrafficDiscoveryLink(Base):
    """Current administrator decision for one discovered endpoint identity."""

    __tablename__ = "traffic_discovery_links"
    __table_args__ = (
        UniqueConstraint(
            "source_id", "exporter_identity", "endpoint_ip", "endpoint_role",
            name="uq_traffic_discovery_link_identity_role",
        ),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    exporter_identity: Mapped[str] = mapped_column(String(45))
    endpoint_ip: Mapped[str] = mapped_column(String(45), index=True)
    endpoint_role: Mapped[str] = mapped_column(String(32), index=True)
    managed_ip_address_id: Mapped[int | None] = mapped_column(ForeignKey("ip_addresses.id", ondelete="SET NULL"), nullable=True)
    state: Mapped[str] = mapped_column(String(20), default="linked", index=True)
    reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mapping_vlan_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    mapping_network_cidr: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    updated_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class TrafficCounterObservation(Base):
    """Bounded future interface-counter observations; never stores packet payloads or flows."""

    __tablename__ = "traffic_counter_observations"
    __table_args__ = (
        UniqueConstraint("observation_key", name="uq_traffic_counter_observations_key"),
        Index("ix_traffic_counter_observations_interface_time", "interface_id", "observed_at"),
        Index("ix_traffic_counter_observations_source_time", "source_id", "observed_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    interface_id: Mapped[int] = mapped_column(ForeignKey("traffic_interfaces.id", ondelete="CASCADE"), index=True)
    observation_key: Mapped[str] = mapped_column(String(180))
    observed_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    inbound_counter: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    outbound_counter: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    counter_bits: Mapped[int] = mapped_column(Integer, default=64)
    reset_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    exporter_epoch: Mapped[str | None] = mapped_column(String(120), nullable=True)
    discontinuity_ticks: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    inbound_bps: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    outbound_bps: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)


class TrafficAggregate(Base):
    """Future dashboard aggregate; source totals remain separate from flow totals."""

    __tablename__ = "traffic_aggregates"
    __table_args__ = (
        UniqueConstraint(
            "source_id", "interface_id", "bucket_start", "bucket_seconds", "direction", "traffic_class",
            name="uq_traffic_aggregates_bucket",
        ),
        Index("ix_traffic_aggregates_source_time", "source_id", "bucket_start"),
        Index("ix_traffic_aggregates_interface_time", "interface_id", "bucket_start"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    interface_id: Mapped[int] = mapped_column(ForeignKey("traffic_interfaces.id", ondelete="CASCADE"), index=True)
    bucket_start: Mapped[datetime] = mapped_column(DateTime, index=True)
    bucket_seconds: Mapped[int] = mapped_column(Integer)
    direction: Mapped[str] = mapped_column(String(20))
    traffic_class: Mapped[str] = mapped_column(String(30))
    bytes_total: Mapped[int] = mapped_column(BYTE_COUNT, default=0)
    sample_count: Mapped[int] = mapped_column(Integer, default=0)
    is_approximate: Mapped[bool] = mapped_column(Boolean, default=False)
    first_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class TrafficPollingLease(Base):
    """Single expiring ownership lease preventing duplicate in-process schedulers."""

    __tablename__ = "traffic_polling_leases"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_token: Mapped[str | None] = mapped_column(String(80), nullable=True)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class TrafficFlowCollectorState(Base):
    """Redacted, bounded operational state for the provisioned flow collector."""

    __tablename__ = "traffic_flow_collector_states"
    __table_args__ = (UniqueConstraint("source_id", name="uq_traffic_flow_collector_states_source"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    listener_state: Mapped[str] = mapped_column(String(30), default="stopped", index=True)
    last_datagram_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    last_valid_flow_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    packets_accepted: Mapped[int] = mapped_column(Integer, default=0)
    packets_rejected: Mapped[int] = mapped_column(Integer, default=0)
    unknown_exporter_packets: Mapped[int] = mapped_column(Integer, default=0)
    malformed_packets: Mapped[int] = mapped_column(Integer, default=0)
    unknown_templates: Mapped[int] = mapped_column(Integer, default=0)
    last_unknown_template_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_unknown_template_exporter: Mapped[str | None] = mapped_column(String(45), nullable=True)
    last_unknown_template_source_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_template_error_category: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_unknown_template_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    template_lifecycle_json: Mapped[str] = mapped_column(Text, default="[]")
    template_lifecycle_summary_json: Mapped[str] = mapped_column(Text, default="{}")
    template_cache_size: Mapped[int] = mapped_column(Integer, default=0)
    queue_depth: Mapped[int] = mapped_column(Integer, default=0)
    queue_drops: Mapped[int] = mapped_column(Integer, default=0)
    duplicate_events: Mapped[int] = mapped_column(Integer, default=0)
    out_of_order_events: Mapped[int] = mapped_column(Integer, default=0)
    persistence_failures: Mapped[int] = mapped_column(Integer, default=0)
    decode_failures: Mapped[int] = mapped_column(Integer, default=0)
    sequence_gaps: Mapped[int] = mapped_column(Integer, default=0)
    exporter_restarts: Mapped[int] = mapped_column(Integer, default=0)
    last_aggregate_write_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error_category: Mapped[str | None] = mapped_column(String(40), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class TrafficFlowCollectorGlobalState(Base):
    """Collector-wide state for packets that cannot be bound to a source."""

    __tablename__ = "traffic_flow_collector_global_states"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    listener_state: Mapped[str] = mapped_column(String(30), default="stopped", index=True)
    last_datagram_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    packets_received: Mapped[int] = mapped_column(Integer, default=0)
    unknown_exporter_packets: Mapped[int] = mapped_column(Integer, default=0)
    rate_limited_packets: Mapped[int] = mapped_column(Integer, default=0)
    oversized_packets: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class TrafficFlowDeduplication(Base):
    """Short-lived event keys preventing duplicate UDP exports from double counting."""

    __tablename__ = "traffic_flow_deduplication"
    __table_args__ = (
        UniqueConstraint("event_key", name="uq_traffic_flow_deduplication_key"),
        Index("ix_traffic_flow_deduplication_expiry", "expires_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    event_key: Mapped[str] = mapped_column(String(64))
    processed_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)


class TrafficFlowCounterState(Base):
    """Durable cumulative-counter state scoped to an exporter and connection."""

    __tablename__ = "traffic_flow_counter_states"
    __table_args__ = (
        UniqueConstraint("source_id", "exporter_identity", "connection_id", name="uq_traffic_flow_counter_state_identity"),
        Index("ix_traffic_flow_counter_state_expiry", "expires_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    exporter_identity: Mapped[str] = mapped_column(String(45))
    connection_id: Mapped[str] = mapped_column(String(80))
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_bytes: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    last_packets: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    last_event_type: Mapped[str | None] = mapped_column(String(30), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)


class TrafficFlowAggregate(Base):
    """Bounded flow totals kept separate from SNMP interface aggregates."""

    __tablename__ = "traffic_flow_aggregates"
    __table_args__ = (
        UniqueConstraint("source_id", "exporter_identity", "bucket_start", "bucket_seconds", "direction", "traffic_class", name="uq_traffic_flow_aggregates_bucket"),
        Index("ix_traffic_flow_aggregates_source_time", "source_id", "bucket_start"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    exporter_identity: Mapped[str] = mapped_column(String(45))
    bucket_start: Mapped[datetime] = mapped_column(DateTime, index=True)
    bucket_seconds: Mapped[int] = mapped_column(Integer)
    direction: Mapped[str] = mapped_column(String(20))
    traffic_class: Mapped[str] = mapped_column(String(30), default="flow_total")
    bytes_total: Mapped[int] = mapped_column(BYTE_COUNT, default=0)
    packets_total: Mapped[int] = mapped_column(BYTE_COUNT, default=0)
    sample_count: Mapped[int] = mapped_column(Integer, default=0)
    data_quality: Mapped[str] = mapped_column(String(20), default="complete")
    first_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class TrafficFlowAccountingAggregate(Base):
    """Topology-aware flow accounting kept separate from legacy flow totals."""

    __tablename__ = "traffic_flow_accounting_aggregates"
    __table_args__ = (
        UniqueConstraint(
            "source_id", "exporter_identity", "bucket_start", "bucket_seconds", "traffic_class",
            name="uq_traffic_flow_accounting_bucket",
        ),
        Index("ix_traffic_flow_accounting_source_time", "source_id", "bucket_start"),
        Index("ix_traffic_flow_accounting_class_time", "traffic_class", "bucket_start"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    exporter_identity: Mapped[str] = mapped_column(String(45), nullable=False)
    bucket_start: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    bucket_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    traffic_class: Mapped[str] = mapped_column(String(30), nullable=False)
    bytes_total: Mapped[int] = mapped_column(BYTE_COUNT, default=0)
    packets_total: Mapped[int] = mapped_column(BYTE_COUNT, default=0)
    sample_count: Mapped[int] = mapped_column(Integer, default=0)
    data_quality: Mapped[str] = mapped_column(String(20), default="complete")
    classification_confidence: Mapped[str] = mapped_column(String(20), default="unknown")
    attribution_state: Mapped[str] = mapped_column(String(20), default="unknown")
    unresolved_reason: Mapped[str | None] = mapped_column(String(80), nullable=True)
    first_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class TrafficFlowReconciliation(Base):
    """Comparable-window metadata; SNMP and flow totals are never combined."""

    __tablename__ = "traffic_flow_reconciliations"
    __table_args__ = (
        UniqueConstraint("source_id", "interface_id", "window_start", "window_end", name="uq_traffic_flow_reconciliation_window"),
        Index("ix_traffic_flow_reconciliations_source_window", "source_id", "window_start"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    interface_id: Mapped[int | None] = mapped_column(ForeignKey("traffic_interfaces.id", ondelete="SET NULL"), nullable=True, index=True)
    window_start: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    snmp_bytes: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    flow_bytes: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    unattributed_bytes: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    unclassified_bytes: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    comparable: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    coverage_percent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="unavailable", index=True)
    reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class TrafficDeviceMonitoring(Base):
    """Administrator-controlled opt-in state for one authoritative IP record."""

    __tablename__ = "traffic_device_monitoring"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_address_id: Mapped[int | None] = mapped_column(ForeignKey("ip_addresses.id", ondelete="CASCADE"), nullable=True, index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("hardware_assets.id", ondelete="CASCADE"), nullable=True, index=True)
    assignment_id: Mapped[int | None] = mapped_column(ForeignKey("asset_network_assignments.id", ondelete="CASCADE"), nullable=True, index=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    enabled_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_attributed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    last_source_id: Mapped[int | None] = mapped_column(ForeignKey("traffic_sources.id", ondelete="SET NULL"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(30), default="disabled", index=True)
    status_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    ip_address = relationship("IPAddress", back_populates="traffic_monitoring")
    asset = relationship("HardwareAsset")
    assignment = relationship("AssetNetworkAssignment")


class TrafficDeviceMonitoringPeriod(Base):
    """A closed activation interval; aggregates cannot exist outside an interval."""

    __tablename__ = "traffic_device_monitoring_periods"
    __table_args__ = (Index("ix_traffic_device_monitoring_periods_ip_started", "ip_address_id", "started_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    monitoring_id: Mapped[int] = mapped_column(ForeignKey("traffic_device_monitoring.id", ondelete="CASCADE"), index=True)
    ip_address_id: Mapped[int | None] = mapped_column(ForeignKey("ip_addresses.id", ondelete="CASCADE"), nullable=True, index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("hardware_assets.id", ondelete="CASCADE"), nullable=True, index=True)
    assignment_id: Mapped[int | None] = mapped_column(ForeignKey("asset_network_assignments.id", ondelete="CASCADE"), nullable=True, index=True)
    endpoint_address: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    address_family: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    exporter_identity: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    monitoring = relationship("TrafficDeviceMonitoring")
    ip_address = relationship("IPAddress")
    asset = relationship("HardwareAsset")
    assignment = relationship("AssetNetworkAssignment")


class TrafficDeviceAggregate(Base):
    """Bounded usage for an opted-in activation period, never raw flow records."""

    __tablename__ = "traffic_device_aggregates"
    __table_args__ = (
        Index("uq_traffic_device_aggregate_legacy_bucket", "period_id", "source_id", "interface_id", "bucket_start", "bucket_seconds", "direction", unique=True, sqlite_where=text("assignment_id IS NULL"), postgresql_where=text("assignment_id IS NULL")),
        Index("uq_traffic_device_aggregate_assignment_bucket", "period_id", "assignment_id", "source_id", "interface_id", "bucket_start", "bucket_seconds", "direction", unique=True, sqlite_where=text("assignment_id IS NOT NULL"), postgresql_where=text("assignment_id IS NOT NULL")),
        Index("ix_traffic_device_aggregates_ip_time", "ip_address_id", "bucket_start"),
        Index("ix_traffic_device_aggregates_period_time", "period_id", "bucket_start"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    period_id: Mapped[int] = mapped_column(ForeignKey("traffic_device_monitoring_periods.id", ondelete="CASCADE"), index=True)
    ip_address_id: Mapped[int | None] = mapped_column(ForeignKey("ip_addresses.id", ondelete="CASCADE"), nullable=True, index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("hardware_assets.id", ondelete="CASCADE"), nullable=True, index=True)
    assignment_id: Mapped[int | None] = mapped_column(ForeignKey("asset_network_assignments.id", ondelete="CASCADE"), nullable=True, index=True)
    endpoint_address: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    address_family: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    exporter_identity: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("traffic_sources.id", ondelete="CASCADE"), index=True)
    interface_id: Mapped[int | None] = mapped_column(ForeignKey("traffic_interfaces.id", ondelete="SET NULL"), nullable=True, index=True)
    bucket_start: Mapped[datetime] = mapped_column(DateTime, index=True)
    bucket_seconds: Mapped[int] = mapped_column(Integer)
    direction: Mapped[str] = mapped_column(String(20), index=True)
    bytes_total: Mapped[int] = mapped_column(BYTE_COUNT, default=0)
    packets_total: Mapped[int] = mapped_column(BYTE_COUNT, default=0)
    sample_count: Mapped[int] = mapped_column(Integer, default=0)
    data_quality: Mapped[str] = mapped_column(String(20), default="complete")
    attribution_confidence: Mapped[str] = mapped_column(String(20), default="unknown")
    first_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    asset = relationship("HardwareAsset")
    assignment = relationship("AssetNetworkAssignment")


class TrafficEndpointAggregate(Base):
    """Automatic usage per observed endpoint IP, scoped to source and exporter.

    Written by the existing flow pipeline at 5-minute, hourly and daily UTC
    resolution for original (pre-NAT) endpoints inside enabled local networks.
    Holds no raw flows, identity or monitoring preference; identity is joined at
    report time through confirmed, time-bound assignments. The primary key is the
    upsert target and the per-IP history path; the time index serves reports and
    retention. No foreign keys, to keep the per-flow write path minimal.
    """

    __tablename__ = "traffic_endpoint_aggregates"
    __table_args__ = (
        Index("ix_traffic_endpoint_aggregates_time", "bucket_seconds", "bucket_start"),
    )
    endpoint_ip: Mapped[str] = mapped_column(String(45), primary_key=True)
    bucket_seconds: Mapped[int] = mapped_column(Integer, primary_key=True)
    bucket_start: Mapped[datetime] = mapped_column(DateTime, primary_key=True)
    source_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    exporter_identity: Mapped[str] = mapped_column(String(45), primary_key=True)
    direction: Mapped[str] = mapped_column(String(8), primary_key=True)
    address_family: Mapped[int] = mapped_column(Integer)
    bytes_total: Mapped[int] = mapped_column(BYTE_COUNT, default=0)
    packets_total: Mapped[int] = mapped_column(BYTE_COUNT, default=0)
    sample_count: Mapped[int] = mapped_column(Integer, default=0)
    data_quality: Mapped[str] = mapped_column(String(10), default="complete")
    last_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class TrafficAddressOwner(Base):
    """Which asset held an address while stored usage was recorded.

    Endpoint usage holds only the address. Reports find its asset through network
    assignments, and through these rows once the assignment itself was purged.
    Written only by the assignment purge; removed when the usage expires.
    """

    __tablename__ = "traffic_address_owners"
    __table_args__ = (Index("ix_traffic_address_owners_address", "address", "started_at"),)
    # Reports read a row like the confirmed assignment it replaces, which never
    # belonged to one source or exporter.
    status = "confirmed"
    source_id = None
    exporter_identity = None
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("hardware_assets.id", ondelete="SET NULL"), nullable=True, index=True)
    address: Mapped[str] = mapped_column(String(80), nullable=False)
    vlan_id: Mapped[int | None] = mapped_column(ForeignKey("vlans.id", ondelete="SET NULL"), nullable=True)
    network_cidr: Mapped[str | None] = mapped_column(String(80), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    ended_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    asset = relationship("HardwareAsset")
    vlan = relationship("VLAN")


class NetworkMonitorWallboard(Base):
    __tablename__ = "network_monitor_wallboards"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), default="Network Operations Wallboard")
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    public_token_hash: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True, index=True)
    encrypted_public_token: Mapped[str | None] = mapped_column(Text, nullable=True)
    passcode_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    passcode_type: Mapped[str] = mapped_column(String(20), default="numeric")
    session_lifetime_seconds: Mapped[int] = mapped_column(Integer, default=86400)
    remember_display_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    remember_display_lifetime_seconds: Mapped[int] = mapped_column(Integer, default=2592000)
    default_columns: Mapped[str] = mapped_column(String(10), default="auto")
    default_density: Mapped[str] = mapped_column(String(20), default="comfortable")
    display_options_json: Mapped[str] = mapped_column(Text, default="{}")
    all_active_monitors: Mapped[bool] = mapped_column(Boolean, default=True)
    show_paused_monitors: Mapped[bool] = mapped_column(Boolean, default=True)
    permissions_json: Mapped[str] = mapped_column(Text, default="{}")
    session_revision: Mapped[int] = mapped_column(Integer, default=1)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    memberships = relationship("NetworkMonitorWallboardMembership", cascade="all, delete-orphan", back_populates="wallboard")
    sessions = relationship("NetworkMonitorWallboardSession", cascade="all, delete-orphan", back_populates="wallboard")


class NetworkMonitorWallboardMembership(Base):
    __tablename__ = "network_monitor_wallboard_memberships"
    __table_args__ = (UniqueConstraint("wallboard_id", "monitor_id", name="uq_network_monitor_wallboard_membership"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    wallboard_id: Mapped[int] = mapped_column(ForeignKey("network_monitor_wallboards.id", ondelete="CASCADE"), index=True)
    monitor_id: Mapped[int] = mapped_column(ForeignKey("network_monitors.id", ondelete="CASCADE"), index=True)
    display_order: Mapped[int] = mapped_column(Integer, default=0, index=True)
    wallboard = relationship("NetworkMonitorWallboard", back_populates="memberships")
    monitor = relationship("NetworkMonitor")


class NetworkMonitorWallboardSession(Base):
    __tablename__ = "network_monitor_wallboard_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    wallboard_id: Mapped[int] = mapped_column(ForeignKey("network_monitor_wallboards.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    csrf_hash: Mapped[str] = mapped_column(String(64))
    session_revision: Mapped[int] = mapped_column(Integer)
    remembered: Mapped[bool] = mapped_column(Boolean, default=False)
    display_options_json: Mapped[str] = mapped_column(Text, default="{}")
    monitor_order_json: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    wallboard = relationship("NetworkMonitorWallboard", back_populates="sessions")


class NetworkMonitorWallboardAttempt(Base):
    __tablename__ = "network_monitor_wallboard_attempts"
    __table_args__ = (UniqueConstraint("wallboard_id", "source_hash", name="uq_network_monitor_wallboard_attempt_source"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    wallboard_id: Mapped[int] = mapped_column(ForeignKey("network_monitor_wallboards.id", ondelete="CASCADE"), index=True)
    source_hash: Mapped[str] = mapped_column(String(64), index=True)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    window_started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class RemoteAccess(Base):
    __tablename__ = "remote_access"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip_address_id: Mapped[int] = mapped_column(ForeignKey("ip_addresses.id"), unique=True, index=True)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    protocol: Mapped[str] = mapped_column(String(20), default="ssh", index=True)
    port: Mapped[int] = mapped_column(Integer, default=22)
    username: Mapped[str | None] = mapped_column(String(120), nullable=True)
    host_key_fingerprint: Mapped[str | None] = mapped_column(String(120), nullable=True)
    rdp_cert_fingerprints: Mapped[str | None] = mapped_column(Text, nullable=True)
    rdp_trust_invalidated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    rdp_trust_invalidated_reason: Mapped[str | None] = mapped_column(String(40), nullable=True)
    terminal_settings: Mapped[str | None] = mapped_column(Text, nullable=True)
    rdp_settings: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    ip_address = relationship("IPAddress")


class RemoteManagerSetting(Base):
    __tablename__ = "remote_manager_settings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    value: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class SecurityCentreConfiguration(Base):
    __tablename__ = "security_centre_configurations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    lifecycle_state: Mapped[str] = mapped_column(String(30), default="disabled", index=True)
    configuration_generation: Mapped[int] = mapped_column(Integer, default=1)
    sync_interval_seconds: Mapped[int] = mapped_column(Integer, default=3600)
    retention_days: Mapped[int] = mapped_column(Integer, default=90)
    intelligence_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    catalogue_scope: Mapped[str] = mapped_column(String(10), default="focused", server_default="focused")
    # The PostgreSQL cluster and database this row was last running in. A restore or copy changes it.
    database_identity: Mapped[str | None] = mapped_column(String(100), nullable=True)
    updated_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    updated_by = relationship("User", foreign_keys=[updated_by_user_id])


class SecurityCentreSource(Base):
    __tablename__ = "security_centre_sources"
    __table_args__ = (
        UniqueConstraint("source_key", name="uq_security_centre_sources_source_key"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_key: Mapped[str] = mapped_column(String(80), index=True)
    provider_key: Mapped[str] = mapped_column(String(40), index=True)
    display_name: Mapped[str] = mapped_column(String(120))
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    validation_state: Mapped[str] = mapped_column(String(30), default="not_configured", index=True)
    validation_method: Mapped[str | None] = mapped_column(String(30), nullable=True)
    capabilities_json: Mapped[str] = mapped_column(Text, default="[]")
    encrypted_credentials: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_validated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    validation_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    endpoint_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    network_scope_json: Mapped[str] = mapped_column(Text, default="[]")
    encrypted_ca_bundle: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class SecurityCentreSyncState(Base):
    __tablename__ = "security_centre_sync_states"
    __table_args__ = (
        UniqueConstraint("source_id", name="uq_security_centre_sync_states_source"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("security_centre_sources.id", ondelete="CASCADE"), index=True)
    checkpoint_cursor: Mapped[str | None] = mapped_column(String(500), nullable=True)
    worker_id: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    lease_generation: Mapped[int] = mapped_column(Integer, default=0)
    configuration_generation: Mapped[int] = mapped_column(Integer, default=1)
    last_started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    failure_count: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    requested_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    progress_done: Mapped[int | None] = mapped_column(Integer, nullable=True)
    progress_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    source = relationship("SecurityCentreSource")


class SecurityCentrePatchMonHost(Base):
    __tablename__ = "security_centre_patchmon_hosts"
    __table_args__ = (
        UniqueConstraint("source_id", "provider_host_id", name="uq_sc_patchmon_hosts_source_provider"),
        Index("ix_sc_patchmon_hosts_source_status", "source_id", "effective_status"),
        Index("ix_sc_patchmon_hosts_source_last_update", "source_id", "last_update_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("security_centre_sources.id", ondelete="CASCADE"), index=True)
    provider_host_id: Mapped[str] = mapped_column(String(120), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    friendly_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    os_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    agent_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    config_version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[str | None] = mapped_column(String(40), nullable=True)
    effective_status: Mapped[str | None] = mapped_column(String(40), nullable=True)
    reporting_state: Mapped[str | None] = mapped_column(String(40), nullable=True)
    host_groups_json: Mapped[str] = mapped_column(Text, default="[]")
    system_info_json: Mapped[str] = mapped_column(Text, default="{}")
    stats_json: Mapped[str] = mapped_column(Text, default="{}")
    last_update_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("hardware_assets.id", ondelete="SET NULL"), nullable=True, index=True)
    mapping_state: Mapped[str] = mapped_column(String(30), default="unmatched", index=True)
    # Set by an administrator. A retired host keeps its evidence, but imports skip it and no current figure counts it.
    retired_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # The agent's latest check-in with PatchMon since the host was retired, if there was one.
    reported_again_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    source = relationship("SecurityCentreSource")
    asset = relationship("HardwareAsset")


class SecurityCentreDeletedHost(Base):
    """A PatchMon host an administrator deleted from Kaya, so that later imports don't bring it back."""
    __tablename__ = "security_centre_deleted_hosts"
    __table_args__ = (UniqueConstraint("source_id", "provider_host_id", name="uq_sc_deleted_hosts_source_provider"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("security_centre_sources.id", ondelete="CASCADE"))
    provider_host_id: Mapped[str] = mapped_column(String(120), nullable=False)
    # Only so that an administrator can recognise it.
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    deleted_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    reported_again_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    source = relationship("SecurityCentreSource")


class SecurityCentrePatchMonSnapshot(Base):
    __tablename__ = "security_centre_patchmon_snapshots"
    __table_args__ = (Index("ix_sc_patchmon_snapshots_source_completed", "source_id", "completed_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("security_centre_sources.id", ondelete="CASCADE"), index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="running", index=True)
    host_count: Mapped[int] = mapped_column(Integer, default=0)
    up_to_date_count: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    outdated_count: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    security_update_count: Mapped[int | None] = mapped_column(Integer, nullable=True, default=None)
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(500), nullable=True)
    source = relationship("SecurityCentreSource")


class SecurityCentrePatchMonPackage(Base):
    __tablename__ = "security_centre_patchmon_packages"
    __table_args__ = (
        Index("ix_sc_patchmon_packages_host_snapshot", "host_id", "snapshot_id"),
        Index("ix_sc_patchmon_packages_security", "snapshot_id", "is_security_update"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("security_centre_patchmon_snapshots.id", ondelete="CASCADE"), index=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("security_centre_patchmon_hosts.id", ondelete="CASCADE"), index=True)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False)
    installed_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    available_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    package_type: Mapped[str | None] = mapped_column(String(80), nullable=True)
    is_security_update: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    evidence_json: Mapped[str] = mapped_column(Text, default="{}")
    observed_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class SecurityCentrePatchMonHostImport(Base):
    """One host in one import. An unchanged package list isn't stored again: packages_snapshot_id names the import that holds it."""
    __tablename__ = "security_centre_patchmon_host_imports"
    __table_args__ = (
        UniqueConstraint("snapshot_id", "host_id", name="uq_sc_patchmon_host_imports_snapshot_host"),
        Index("ix_sc_patchmon_host_imports_host_snapshot", "host_id", "snapshot_id"),
        Index("ix_sc_patchmon_host_imports_packages", "packages_snapshot_id", "host_id"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("security_centre_patchmon_snapshots.id", ondelete="CASCADE"))
    host_id: Mapped[int] = mapped_column(ForeignKey("security_centre_patchmon_hosts.id", ondelete="CASCADE"))
    # No cascade: retention moves the rows to a newer import before deleting an older one, and fails loudly if it didn't.
    packages_snapshot_id: Mapped[int] = mapped_column(ForeignKey("security_centre_patchmon_snapshots.id"))
    # Hash of the stored package rows. Null for imports saved before Kaya compared them.
    inventory_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    package_count: Mapped[int] = mapped_column(Integer, default=0)
    update_count: Mapped[int] = mapped_column(Integer, default=0)
    security_count: Mapped[int] = mapped_column(Integer, default=0)


class SecurityIntelligenceFeed(Base):
    """One public intelligence source, or the local matching job, with its lease and progress."""
    __tablename__ = "security_intelligence_feeds"
    key: Mapped[str] = mapped_column(String(40), primary_key=True)
    mode: Mapped[str] = mapped_column(String(10), default="auto")
    interval_seconds: Mapped[int] = mapped_column(Integer, default=86400)
    # False until a first import is complete, so partial data is never shown.
    is_ready: Mapped[bool] = mapped_column(Boolean, default=False)
    active_generation: Mapped[int] = mapped_column(Integer, default=0)
    cursor_json: Mapped[str] = mapped_column(Text, default="{}")
    source_data_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    record_count: Mapped[int] = mapped_column(Integer, default=0)
    last_download_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    total_download_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    requested_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    worker_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    lease_generation: Mapped[int] = mapped_column(Integer, default=0)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    phase: Mapped[str | None] = mapped_column(String(20), nullable=True)
    progress_done: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    progress_total: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    last_started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    failure_count: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class SecurityVulnerability(Base):
    """One canonical CVE, whichever source or detector mentions it."""
    __tablename__ = "security_vulnerabilities"
    __table_args__ = (
        UniqueConstraint("cve_id", name="uq_security_vulnerabilities_cve_id"),
        Index("ix_security_vulnerabilities_published", "published_at", "id"),
        Index("ix_security_vulnerabilities_kev", "kev_added_on"),
        Index("ix_security_vulnerabilities_local", "affected_hosts", "potential_hosts"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), nullable=False)
    state: Mapped[str] = mapped_column(String(12), default="published")
    title: Mapped[str | None] = mapped_column(String(300), nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # As published by score_source. Null means not scored, never low.
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    severity: Mapped[str | None] = mapped_column(String(10), nullable=True)
    score_version: Mapped[str | None] = mapped_column(String(5), nullable=True)
    score_source: Mapped[str | None] = mapped_column(String(60), nullable=True)
    detail: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    record_source: Mapped[str] = mapped_column(String(40), default="cve_list")
    kev_added_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    kev_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Totals across every detector, refreshed after matching. A mapped asset counts once.
    affected_hosts: Mapped[int] = mapped_column(Integer, default=0)
    potential_hosts: Mapped[int] = mapped_column(Integer, default=0)
    # Hosts whose newest installed kernel predates the fix. Kept apart because one kernel can lack thousands.
    kernel_hosts: Mapped[int] = mapped_column(Integer, default=0)
    fix_available: Mapped[bool] = mapped_column(Boolean, default=False)


class SecurityVulnerabilityAlias(Base):
    """Other names for a CVE, such as a vendor notice. One notice can cover several CVEs."""
    __tablename__ = "security_vulnerability_aliases"
    alias: Mapped[str] = mapped_column(String(60), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True, index=True)
    feed_key: Mapped[str] = mapped_column(String(40))


class SecurityAdvisory(Base):
    """What a distribution says about one CVE in one source package and release."""
    __tablename__ = "security_advisories"
    __table_args__ = (
        Index("ix_security_advisories_lookup", "feed_key", "generation", "release", "source_name"),
        Index("ix_security_advisories_cve", "cve_id"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    feed_key: Mapped[str] = mapped_column(String(40))
    generation: Mapped[int] = mapped_column(Integer)
    release: Mapped[str] = mapped_column(String(20))
    source_name: Mapped[str] = mapped_column(String(160))
    cve_id: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(20))
    fixed_version: Mapped[str | None] = mapped_column(String(160), nullable=True)
    # Fixed versions of binary packages numbered differently from their source.
    binary_versions_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    needs_subscription: Mapped[bool] = mapped_column(Boolean, default=False)
    priority: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # Why the distribution hasn't fixed it, in its own terms: "postponed", "ignored" (a minor issue it doesn't
    # plan to fix) or "end_of_life" (no more security support). Null when it gives no reason.
    deferral: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # The distribution's bug tracking the issue, when it names one.
    vendor_bug: Mapped[str | None] = mapped_column(String(20), nullable=True)


class SecurityVendorNotice(Base):
    """A distribution's security notice, such as Debian's DSA or DLA, and the version it published for one package."""
    __tablename__ = "security_vendor_notices"
    __table_args__ = (Index("ix_security_vendor_notices_lookup", "feed_key", "generation", "release", "source_name"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    feed_key: Mapped[str] = mapped_column(String(40))
    generation: Mapped[int] = mapped_column(Integer)
    notice_id: Mapped[str] = mapped_column(String(30))
    published_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    release: Mapped[str] = mapped_column(String(20))
    source_name: Mapped[str] = mapped_column(String(160))
    fixed_version: Mapped[str] = mapped_column(String(160))
    cve_count: Mapped[int] = mapped_column(Integer, default=0)


class SecurityPackageSource(Base):
    """Which source package a binary package is built from, per release."""
    __tablename__ = "security_package_sources"
    __table_args__ = (Index("ix_security_package_sources_lookup", "feed_key", "generation", "release", "binary_name"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    feed_key: Mapped[str] = mapped_column(String(40))
    generation: Mapped[int] = mapped_column(Integer)
    release: Mapped[str] = mapped_column(String(20))
    binary_name: Mapped[str] = mapped_column(String(255))
    source_name: Mapped[str] = mapped_column(String(160))
    # Set only when the binary and source versions differ by more than a rebuild suffix.
    binary_version: Mapped[str | None] = mapped_column(String(160), nullable=True)
    source_version: Mapped[str | None] = mapped_column(String(160), nullable=True)


class SecurityInventorySubject(Base):
    """A host as one inventory provider describes it. Assets are linked only by an administrator."""
    __tablename__ = "security_inventory_subjects"
    __table_args__ = (UniqueConstraint("source_id", "external_id", name="uq_security_inventory_subjects_external"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("security_centre_sources.id", ondelete="CASCADE"))
    external_id: Mapped[str] = mapped_column(String(120))
    patchmon_host_id: Mapped[int | None] = mapped_column(ForeignKey("security_centre_patchmon_hosts.id", ondelete="CASCADE"), nullable=True, index=True)
    distribution: Mapped[str | None] = mapped_column(String(20), nullable=True)
    release: Mapped[str | None] = mapped_column(String(20), nullable=True)
    coverage: Mapped[str] = mapped_column(String(20), default="no_packages")
    package_count: Mapped[int] = mapped_column(Integer, default=0)
    identified_count: Mapped[int] = mapped_column(Integer, default=0)
    inventory_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    matched_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Set with every change that can alter this host's findings. Cleared only together with saving them.
    findings_pending: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    kernel_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kernel_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kernel_fixed_version: Mapped[str | None] = mapped_column(String(160), nullable=True)
    kernel_fixed_cves: Mapped[int] = mapped_column(Integer, default=0)
    kernel_open_cves: Mapped[int] = mapped_column(Integer, default=0)
    patchmon_host = relationship("SecurityCentrePatchMonHost")


class SecurityPackage(Base):
    """One package version in one release, shared by every host that has it."""
    __tablename__ = "security_packages"
    __table_args__ = (UniqueConstraint("distribution", "release", "name", "version", name="uq_security_packages_identity"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    distribution: Mapped[str] = mapped_column(String(20))
    release: Mapped[str] = mapped_column(String(20))
    name: Mapped[str] = mapped_column(String(255))
    version: Mapped[str] = mapped_column(String(255))
    source_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    identity: Mapped[str] = mapped_column(String(20), default="unidentified")
    # The advisory generations these cached matches were worked out from.
    matched_with: Mapped[str | None] = mapped_column(String(80), nullable=True)


class SecuritySubjectPackage(Base):
    __tablename__ = "security_subject_packages"
    subject_id: Mapped[int] = mapped_column(ForeignKey("security_inventory_subjects.id", ondelete="CASCADE"), primary_key=True)
    package_id: Mapped[int] = mapped_column(ForeignKey("security_packages.id", ondelete="CASCADE"), primary_key=True, index=True)
    # How far the provider's evidence proves that the package is installed.
    install_evidence: Mapped[str] = mapped_column(String(20), default="unverified")


class SecurityPackageMatch(Base):
    """A cached result: this package version is affected by this CVE."""
    __tablename__ = "security_package_matches"
    package_id: Mapped[int] = mapped_column(ForeignKey("security_packages.id", ondelete="CASCADE"), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    certainty: Mapped[str] = mapped_column(String(20), default="exact")
    fixed_version: Mapped[str | None] = mapped_column(String(160), nullable=True)
    needs_subscription: Mapped[bool] = mapped_column(Boolean, default=False)
    priority: Mapped[str | None] = mapped_column(String(20), nullable=True)


class SecurityFinding(Base):
    """One detector's conclusion about one CVE in one component of one host."""
    __tablename__ = "security_findings"
    __table_args__ = (
        UniqueConstraint("subject_id", "cve_id", "detector", "component", name="uq_security_findings_identity"),
        Index("ix_security_findings_cve_state", "cve_id", "state"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_id: Mapped[int] = mapped_column(ForeignKey("security_inventory_subjects.id", ondelete="CASCADE"))
    cve_id: Mapped[str] = mapped_column(String(32))
    detector: Mapped[str] = mapped_column(String(40), default="kaya")
    # The detector's own identifier, for providers that have one.
    external_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    component: Mapped[str] = mapped_column(String(160))
    package_name: Mapped[str] = mapped_column(String(255))
    installed_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    fixed_version: Mapped[str | None] = mapped_column(String(160), nullable=True)
    needs_subscription: Mapped[bool] = mapped_column(Boolean, default=False)
    priority: Mapped[str | None] = mapped_column(String(20), nullable=True)
    state: Mapped[str] = mapped_column(String(20))
    reason: Mapped[str] = mapped_column(String(40))
    # "component" when the affected code must be in an installed package: the source builds only one package, or
    # the host has every package it builds. "source" when only the source version is known to be vulnerable,
    # because the distribution doesn't say which of the source's packages contain the affected code.
    exposure: Mapped[str] = mapped_column(String(20), default="source", server_default="source")
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    subject = relationship("SecurityInventorySubject")


class RemoteSessionRecording(Base):
    __tablename__ = "remote_session_recordings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    remote_access_id: Mapped[int | None] = mapped_column(ForeignKey("remote_access.id", ondelete="SET NULL"), nullable=True, index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    remote_label: Mapped[str] = mapped_column(String(255), index=True)
    remote_address: Mapped[str | None] = mapped_column(String(80), nullable=True)
    protocol: Mapped[str] = mapped_column(String(20), index=True)
    category: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    trigger: Mapped[str] = mapped_column(String(30), default="manual", index=True)
    status: Mapped[str] = mapped_column(String(30), default="complete", index=True)
    stored_filename: Mapped[str] = mapped_column(String(500))
    original_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    duration_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    remote = relationship("RemoteAccess")
    user = relationship("User")


class DomainRecord(Base):
    __tablename__ = "domain_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    registrar: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    dns_provider: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    status: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    auto_renew: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    nameservers: Mapped[str | None] = mapped_column(Text, nullable=True)
    lookup_registrar: Mapped[str | None] = mapped_column(String(255), nullable=True)
    lookup_dns_provider: Mapped[str | None] = mapped_column(String(255), nullable=True)
    lookup_status: Mapped[str | None] = mapped_column(String(120), nullable=True)
    lookup_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    lookup_nameservers: Mapped[str | None] = mapped_column(Text, nullable=True)
    dns_records: Mapped[str | None] = mapped_column(Text, nullable=True)
    lookup_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_lookup_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class DomainRecordHistory(Base):
    __tablename__ = "domain_record_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain_id: Mapped[int | None] = mapped_column(ForeignKey("domain_records.id", ondelete="SET NULL"), nullable=True, index=True)
    domain_name: Mapped[str] = mapped_column(String(255), index=True)
    source: Mapped[str] = mapped_column(String(30), default="scheduled", index=True)
    changes: Mapped[str] = mapped_column(Text)
    checked_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    domain = relationship("DomainRecord")


class DNSProviderConfig(Base):
    __tablename__ = "dns_providers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    provider_type: Mapped[str] = mapped_column(String(40), default="pihole", index=True)
    ha_cluster_id: Mapped[int | None] = mapped_column(ForeignKey("ha_clusters.id", ondelete="SET NULL"), nullable=True, index=True)
    base_url: Mapped[str] = mapped_column(String(500))
    auth_method: Mapped[str] = mapped_column(String(40), default="password")
    encrypted_secret: Mapped[str | None] = mapped_column(Text, nullable=True)
    ssl_verify: Mapped[bool] = mapped_column(Boolean, default=True)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=10)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    ha_cluster = relationship("HACluster", foreign_keys=[ha_cluster_id], back_populates="dns_providers")


class DNSInvestigation(Base):
    __tablename__ = "dns_investigations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider_id: Mapped[int | None] = mapped_column(ForeignKey("dns_providers.id", ondelete="SET NULL"), nullable=True, index=True)
    domain: Mapped[str] = mapped_column(String(500), index=True)
    client_name: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    client_ip: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    query_type: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(40), default="open", index=True)
    reply_type: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    reply_time: Mapped[str | None] = mapped_column(String(80), nullable=True)
    upstream: Mapped[str | None] = mapped_column(String(255), nullable=True)
    observed_at: Mapped[str | None] = mapped_column(String(80), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    provider = relationship("DNSProviderConfig")
    created_by = relationship("User")


class DNSInsight(Base):
    __tablename__ = "dns_insights"
    __table_args__ = (UniqueConstraint("provider_id", "insight_key", name="uq_dns_insights_provider_key"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider_id: Mapped[int] = mapped_column(ForeignKey("dns_providers.id", ondelete="CASCADE"), index=True)
    insight_key: Mapped[str] = mapped_column(String(500), index=True)
    rule_key: Mapped[str] = mapped_column(String(120), index=True)
    category: Mapped[str] = mapped_column(String(40), index=True)
    severity: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(20), default="active", index=True)
    title: Mapped[str] = mapped_column(String(255))
    summary: Mapped[str] = mapped_column(String(1000))
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    entity_type: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    entity_identifier: Mapped[str | None] = mapped_column(String(500), nullable=True, index=True)
    current_value: Mapped[str | None] = mapped_column(String(255), nullable=True)
    comparison_value: Mapped[str | None] = mapped_column(String(255), nullable=True)
    percentage_change: Mapped[float | None] = mapped_column(Float, nullable=True)
    action_type: Mapped[str | None] = mapped_column(String(60), nullable=True)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    first_detected_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    last_detected_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    acknowledged_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    dismissed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    provider = relationship("DNSProviderConfig")
    acknowledged_by = relationship("User")


class DHCPRange(Base):
    __tablename__ = "dhcp_ranges"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    vlan_id: Mapped[int | None] = mapped_column(ForeignKey("vlans.id", ondelete="SET NULL"), nullable=True, index=True)
    start_address: Mapped[str] = mapped_column(String(80), index=True)
    end_address: Mapped[str] = mapped_column(String(80), index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    vlan = relationship("VLAN")


class DNSStatisticsSnapshot(Base):
    __tablename__ = "dns_statistics_snapshots"
    __table_args__ = (UniqueConstraint("provider_id", "period_start", name="uq_dns_snapshots_provider_period"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider_id: Mapped[int] = mapped_column(ForeignKey("dns_providers.id", ondelete="CASCADE"), index=True)
    period_start: Mapped[datetime] = mapped_column(DateTime, index=True)
    period_end: Mapped[datetime] = mapped_column(DateTime, index=True)
    total_queries: Mapped[int | None] = mapped_column(Integer, nullable=True)
    blocked_queries: Mapped[int | None] = mapped_column(Integer, nullable=True)
    failed_queries: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cached_queries: Mapped[int | None] = mapped_column(Integer, nullable=True)
    forwarded_queries: Mapped[int | None] = mapped_column(Integer, nullable=True)
    active_clients: Mapped[int | None] = mapped_column(Integer, nullable=True)
    blocking_enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    provider_connected: Mapped[bool] = mapped_column(Boolean, default=True)
    client_aggregates_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    domain_aggregates_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_aggregates_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    capabilities_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    analysis_summary_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    provider = relationship("DNSProviderConfig")


class DNSRecognisedDevice(Base):
    __tablename__ = "dns_recognised_devices"
    __table_args__ = (
        UniqueConstraint("provider_id", "identity_type", "identity_value", name="uq_dns_devices_provider_identity"),
        UniqueConstraint("logical_provider_key", "identity_key", name="uq_dns_devices_logical_identity"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider_id: Mapped[int] = mapped_column(ForeignKey("dns_providers.id", ondelete="CASCADE"), index=True)
    logical_provider_key: Mapped[str] = mapped_column(String(80), default="", index=True)
    identity_key: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    identity_type: Mapped[str] = mapped_column(String(30), index=True)
    identity_value: Mapped[str] = mapped_column(String(500), index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    previous_hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    current_ip: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    previous_ip: Mapped[str | None] = mapped_column(String(80), nullable=True)
    mac_address: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    provider_client_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    provider_type: Mapped[str] = mapped_column(String(40), default="pihole", index=True)
    friendly_name: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    normalised_hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    normalised_mac: Mapped[str | None] = mapped_column(String(17), nullable=True, index=True)
    is_known: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    is_ignored: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    linked_ip_record_id: Mapped[int | None] = mapped_column(ForeignKey("ip_addresses.id", ondelete="SET NULL"), nullable=True, index=True)
    suggested_ip_record_id: Mapped[int | None] = mapped_column(ForeignKey("ip_addresses.id", ondelete="SET NULL"), nullable=True, index=True)
    match_confidence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    match_method: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    observation_source: Mapped[str | None] = mapped_column(String(255), nullable=True)
    query_count: Mapped[int] = mapped_column(Integer, default=0)
    blocked_query_count: Mapped[int] = mapped_column(Integer, default=0)
    observation_count: Mapped[int] = mapped_column(Integer, default=0)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    hardware_asset_id: Mapped[int | None] = mapped_column(ForeignKey("hardware_assets.id", ondelete="SET NULL"), nullable=True, index=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    is_suppressed: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    provider = relationship("DNSProviderConfig")
    hardware_asset = relationship("HardwareAsset")
    linked_ip_record = relationship("IPAddress", foreign_keys=[linked_ip_record_id])
    suggested_ip_record = relationship("IPAddress", foreign_keys=[suggested_ip_record_id])
    ip_history = relationship("DNSClientIPHistory", cascade="all, delete-orphan", back_populates="client")
    hostname_history = relationship("DNSClientHostnameHistory", cascade="all, delete-orphan", back_populates="client")
    events = relationship("DNSClientEvent", cascade="all, delete-orphan", back_populates="client")
    traffic_history = relationship("DNSClientTrafficEvent", cascade="all, delete-orphan", back_populates="client")
    observations = relationship("DNSClientObservation", cascade="all, delete-orphan", back_populates="client")


class DNSClientObservation(Base):
    """One retained sighting of a logical DNS client."""

    __tablename__ = "dns_client_observations"
    __table_args__ = (UniqueConstraint("provider_id", "observation_key", name="uq_dns_client_observation_provider_key"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dns_client_id: Mapped[int] = mapped_column(ForeignKey("dns_recognised_devices.id", ondelete="CASCADE"), index=True)
    provider_id: Mapped[int | None] = mapped_column(ForeignKey("dns_providers.id", ondelete="SET NULL"), nullable=True, index=True)
    observation_key: Mapped[str] = mapped_column(String(64), index=True)
    ip_address: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    mac_address: Mapped[str | None] = mapped_column(String(17), nullable=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    logical_provider_key: Mapped[str] = mapped_column(String(80), index=True)
    source: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_member: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    client = relationship("DNSRecognisedDevice", back_populates="observations")
    provider = relationship("DNSProviderConfig")


class DNSClientIPHistory(Base):
    __tablename__ = "dns_client_ip_history"
    __table_args__ = (
        UniqueConstraint("dns_client_id", "ip_address", name="uq_dns_client_ip_history"),
        Index("ix_dns_client_ip_history_client_last_seen", "dns_client_id", "last_seen_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dns_client_id: Mapped[int] = mapped_column(ForeignKey("dns_recognised_devices.id", ondelete="CASCADE"), index=True)
    ip_address: Mapped[str] = mapped_column(String(80), index=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    observation_count: Mapped[int] = mapped_column(Integer, default=1)
    provider_id: Mapped[int | None] = mapped_column(ForeignKey("dns_providers.id", ondelete="SET NULL"), nullable=True, index=True)
    source: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    client = relationship("DNSRecognisedDevice", back_populates="ip_history")


class DNSClientHostnameHistory(Base):
    __tablename__ = "dns_client_hostname_history"
    __table_args__ = (
        UniqueConstraint("dns_client_id", "normalised_hostname", name="uq_dns_client_hostname_history"),
        Index("ix_dns_client_hostname_history_client_last_seen", "dns_client_id", "last_seen_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dns_client_id: Mapped[int] = mapped_column(ForeignKey("dns_recognised_devices.id", ondelete="CASCADE"), index=True)
    hostname: Mapped[str] = mapped_column(String(255), index=True)
    normalised_hostname: Mapped[str] = mapped_column(String(255), index=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    observation_count: Mapped[int] = mapped_column(Integer, default=1)
    provider_id: Mapped[int | None] = mapped_column(ForeignKey("dns_providers.id", ondelete="SET NULL"), nullable=True, index=True)
    source: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    client = relationship("DNSRecognisedDevice", back_populates="hostname_history")


class DNSClientEvent(Base):
    __tablename__ = "dns_client_events"
    __table_args__ = (Index("ix_dns_client_events_client_created", "dns_client_id", "created_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dns_client_id: Mapped[int] = mapped_column(ForeignKey("dns_recognised_devices.id", ondelete="CASCADE"), index=True)
    event_type: Mapped[str] = mapped_column(String(60), index=True)
    event_summary: Mapped[str] = mapped_column(String(500))
    old_value: Mapped[str | None] = mapped_column(String(500), nullable=True)
    new_value: Mapped[str | None] = mapped_column(String(500), nullable=True)
    source: Mapped[str | None] = mapped_column(String(255), nullable=True)
    provider_id: Mapped[int | None] = mapped_column(ForeignKey("dns_providers.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    client = relationship("DNSRecognisedDevice", back_populates="events")


class DNSClientTrafficEvent(Base):
    __tablename__ = "dns_client_traffic_events"
    __table_args__ = (
        UniqueConstraint("provider_id", "event_key", name="uq_dns_client_traffic_provider_event"),
        Index("ix_dns_client_traffic_client_observed", "dns_client_id", "observed_at"),
        Index("ix_dns_client_traffic_client_blocked_observed", "dns_client_id", "is_blocked", "observed_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dns_client_id: Mapped[int] = mapped_column(ForeignKey("dns_recognised_devices.id", ondelete="CASCADE"), index=True)
    provider_id: Mapped[int] = mapped_column(ForeignKey("dns_providers.id", ondelete="CASCADE"), index=True)
    dhcp_lease_id: Mapped[int | None] = mapped_column(ForeignKey("dhcp_lease_history.id", ondelete="SET NULL"), nullable=True, index=True)
    event_key: Mapped[str] = mapped_column(String(64), index=True)
    client_ip: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    domain: Mapped[str] = mapped_column(String(500), index=True)
    query_type: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    status: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    reply_type: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    reply_time_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    upstream: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_blocked: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    client = relationship("DNSRecognisedDevice", back_populates="traffic_history")
    provider = relationship("DNSProviderConfig")


class HAProviderConnection(Base):
    """A provider connection created and managed from the HA module."""

    __tablename__ = "ha_provider_connections"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(36), default=lambda: str(uuid4()), unique=True, index=True)
    provider_key: Mapped[str] = mapped_column(String(40), index=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    api_base_url: Mapped[str] = mapped_column(String(500))
    auth_method: Mapped[str] = mapped_column(String(40), default="password")
    encrypted_secret: Mapped[str | None] = mapped_column(Text, nullable=True)
    ssl_verify: Mapped[bool] = mapped_column(Boolean, default=True)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=10)
    created_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_by = relationship("User", foreign_keys=[created_by_user_id])


class HACluster(Base):
    __tablename__ = "ha_clusters"
    __table_args__ = (
        Index(
            "uq_ha_clusters_active_virtual_ip",
            "virtual_ip",
            unique=True,
            sqlite_where=text("virtual_ip IS NOT NULL AND deleted_at IS NULL"),
            postgresql_where=text("virtual_ip IS NOT NULL AND deleted_at IS NULL"),
        ),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(36), default=lambda: str(uuid4()), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120), index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    provider_key: Mapped[str] = mapped_column(String(40), default="pihole", index=True)
    deployment_mode: Mapped[str | None] = mapped_column(String(30), nullable=True, index=True)
    external_dhcp_provider: Mapped[str | None] = mapped_column(String(40), nullable=True)
    gateway_address: Mapped[str | None] = mapped_column(String(80), nullable=True)
    status: Mapped[str] = mapped_column(String(40), default="DRAFT", index=True)
    virtual_ip: Mapped[str | None] = mapped_column(String(80), nullable=True)
    prefix_length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    authoritative_node_id: Mapped[int | None] = mapped_column(ForeignKey("ha_nodes.id", ondelete="SET NULL"), nullable=True)
    current_active_node_id: Mapped[int | None] = mapped_column(ForeignKey("ha_nodes.id", ondelete="SET NULL"), nullable=True)
    preferred_node_id: Mapped[int | None] = mapped_column(ForeignKey("ha_nodes.id", ondelete="SET NULL"), nullable=True)
    automatic_failover_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    automatic_failback_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    automatic_sync_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    automatic_sync_allow_deletions: Mapped[bool] = mapped_column(Boolean, default=False)
    sync_mode: Mapped[str] = mapped_column(String(40), default="active_authoritative")
    sync_interval_seconds: Mapped[int] = mapped_column(Integer, default=300)
    drift_check_interval_seconds: Mapped[int] = mapped_column(Integer, default=300)
    maintenance_mode: Mapped[bool] = mapped_column(Boolean, default=False)
    automatic_sync_hold: Mapped[bool] = mapped_column(Boolean, default=False)
    maintenance_latch_acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    maintenance_latch_acknowledged_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    maintenance_latch_acknowledgement_json: Mapped[str] = mapped_column(Text, default="{}")
    maintenance_latch_released_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    maintenance_latch_released_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    maintenance_latch_release_json: Mapped[str] = mapped_column(Text, default="{}")
    cluster_generation: Mapped[int] = mapped_column(Integer, default=1)
    role_generation: Mapped[int] = mapped_column(Integer, default=1)
    desired_sync_generation: Mapped[int] = mapped_column(Integer, default=0)
    vrrp_router_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    keepalived_generation: Mapped[int] = mapped_column(Integer, default=0)
    keepalived_status: Mapped[str] = mapped_column(String(40), default="NOT_CONFIGURED", index=True)
    keepalived_requested_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    keepalived_deployed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_healthy_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_failover_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # When Kaya first observed the VIP and DHCP on different nodes / more than one VIP owner
    # (cleared when resolved).  Used only to confirm a condition before notifying.
    ownership_mismatch_since: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    split_brain_since: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    missing_owner_since: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # Outstanding restoration of the stable Keepalived baseline (nopreempt everywhere) after an
    # operation granted a node a preempt-capable configuration; NULL when the baseline holds.
    keepalived_restoration_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Which node holds DHCP authority and at which epoch (proposal); NULL until established.
    dhcp_authority_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    nodes = relationship("HANode", foreign_keys="HANode.cluster_id", cascade="all, delete-orphan", back_populates="cluster")
    health_checks = relationship("HAHealthCheck", cascade="all, delete-orphan", back_populates="cluster")
    events = relationship("HAEvent", cascade="all, delete-orphan", back_populates="cluster")
    dns_providers = relationship("DNSProviderConfig", foreign_keys="DNSProviderConfig.ha_cluster_id", back_populates="ha_cluster")
    sync_runs = relationship("HASyncRun", cascade="all, delete-orphan", back_populates="cluster")
    lease_replication = relationship("HALeaseReplicationState", uselist=False, cascade="all, delete-orphan", back_populates="cluster")
    lease_snapshots = relationship("HALeaseSnapshot", cascade="all, delete-orphan", back_populates="cluster")
    failover_runs = relationship("HAFailoverRun", cascade="all, delete-orphan", back_populates="cluster")
    maintenance_runs = relationship("HAMaintenanceRun", cascade="all, delete-orphan", back_populates="cluster")
    created_by = relationship("User", foreign_keys=[created_by_user_id])


class HANode(Base):
    __tablename__ = "ha_nodes"
    __table_args__ = (
        UniqueConstraint("cluster_id", "integration_reference_id", name="uq_ha_nodes_cluster_integration"),
        UniqueConstraint("cluster_id", "ha_connection_id", name="uq_ha_nodes_cluster_connection"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cluster_id: Mapped[int] = mapped_column(ForeignKey("ha_clusters.id", ondelete="CASCADE"), index=True)
    public_id: Mapped[str] = mapped_column(String(36), default=lambda: str(uuid4()), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(255))
    management_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    api_base_url: Mapped[str] = mapped_column(String(500))
    integration_reference_id: Mapped[int | None] = mapped_column(ForeignKey("dns_providers.id", ondelete="SET NULL"), nullable=True, index=True)
    ha_connection_id: Mapped[int | None] = mapped_column(ForeignKey("ha_provider_connections.id", ondelete="SET NULL"), nullable=True, index=True)
    role: Mapped[str] = mapped_column(String(30), index=True)
    desired_role: Mapped[str] = mapped_column(String(30), index=True)
    status: Mapped[str] = mapped_column(String(40), default="UNVALIDATED", index=True)
    network_interface: Mapped[str | None] = mapped_column(String(80), nullable=True)
    vrrp_priority: Mapped[int | None] = mapped_column(Integer, nullable=True)
    agent_id: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    agent_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    provider_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    capabilities_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    configuration_snapshot_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    configuration_checksum: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_health_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    observed_role: Mapped[str | None] = mapped_column(String(30), nullable=True)
    observed_generation: Mapped[int] = mapped_column(Integer, default=0)
    vip_owned: Mapped[bool] = mapped_column(Boolean, default=False)
    vip_stable_since: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    dhcp_running: Mapped[bool] = mapped_column(Boolean, default=False)
    dhcp_configured: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    dhcp_listener_active: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    ftl_active: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    dhcp_runtime_state: Mapped[str] = mapped_column(String(30), default="UNKNOWN")
    dhcp_observation_status: Mapped[str] = mapped_column(String(30), default="UNKNOWN")
    dhcp_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_report_sequence: Mapped[int] = mapped_column(Integer, default=0)
    last_agent_reported_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    dns_healthy: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    peer_reachable: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    peer_icmp_probe_status: Mapped[str | None] = mapped_column(String(30), nullable=True)
    peer_dns_reachable: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    resolver_manager: Mapped[str | None] = mapped_column(String(30), nullable=True)
    resolver_nameservers_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolver_observation_status: Mapped[str | None] = mapped_column(String(30), nullable=True)
    resolver_repair_generation: Mapped[int] = mapped_column(Integer, default=0)
    resolver_repair_status: Mapped[str | None] = mapped_column(String(30), nullable=True)
    resolver_repair_last_error: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    # Signed, agent-reported local automation gates; None when not reported.
    agent_automation_gates_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_peer_attempt_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_peer_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_peer_dns_attempt_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_peer_dns_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    lease_generation: Mapped[int] = mapped_column(Integer, default=0)
    # Newest DHCP authority epoch this node reports having seen (proposal); NULL for older agents.
    dhcp_authority_epoch: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # "dns_only" while Pi-hole FTL runs with DHCP forced off by Kaya's boot guard (proposal); NULL if not reported.
    dhcp_guard_mode: Mapped[str | None] = mapped_column(String(20), nullable=True)
    config_generation: Mapped[int] = mapped_column(Integer, default=0)
    recovery_state: Mapped[str] = mapped_column(String(30), default="STANDBY", index=True)
    recovery_started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    recovery_stable_since: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    keepalived_status: Mapped[str] = mapped_column(String(40), default="NOT_CONFIGURED", index=True)
    keepalived_config_checksum: Mapped[str | None] = mapped_column(String(64), nullable=True)
    keepalived_backup_reference: Mapped[str | None] = mapped_column(String(255), nullable=True)
    keepalived_last_error: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    keepalived_reported_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    keepalived_runtime_state: Mapped[str] = mapped_column(String(30), default="UNKNOWN")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    cluster = relationship("HACluster", foreign_keys=[cluster_id], back_populates="nodes")
    integration = relationship("DNSProviderConfig")
    ha_connection = relationship("HAProviderConnection")
    agent_credential = relationship("HAAgentCredential", uselist=False, cascade="all, delete-orphan", back_populates="node")


class HAAgentCredential(Base):
    __tablename__ = "ha_agent_credentials"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("ha_nodes.id", ondelete="CASCADE"), unique=True, index=True)
    agent_id: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    public_key: Mapped[str | None] = mapped_column(Text, nullable=True, unique=True)
    bootstrap_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True, index=True)
    bootstrap_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    registered_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    last_rotated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    node = relationship("HANode", back_populates="agent_credential")
    requests = relationship("HAAgentRequest", cascade="all, delete-orphan", back_populates="credential")


class HAAgentRequest(Base):
    __tablename__ = "ha_agent_requests"
    __table_args__ = (UniqueConstraint("credential_id", "request_id", name="uq_ha_agent_request_replay"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    credential_id: Mapped[int] = mapped_column(ForeignKey("ha_agent_credentials.id", ondelete="CASCADE"), index=True)
    request_id: Mapped[str] = mapped_column(String(80), index=True)
    request_timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    credential = relationship("HAAgentCredential", back_populates="requests")


class HAEvent(Base):
    __tablename__ = "ha_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cluster_id: Mapped[int] = mapped_column(ForeignKey("ha_clusters.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[int | None] = mapped_column(ForeignKey("ha_nodes.id", ondelete="CASCADE"), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(80), index=True)
    severity: Mapped[str] = mapped_column(String(20), index=True)
    source: Mapped[str] = mapped_column(String(40), index=True)
    message: Mapped[str] = mapped_column(String(1000))
    details_json_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)
    agent_event_id: Mapped[str | None] = mapped_column(String(80), nullable=True, unique=True, index=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    acknowledged_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    cluster = relationship("HACluster", back_populates="events")
    node = relationship("HANode")
    acknowledged_by = relationship("User")


class HAAgentActionResult(Base):
    __tablename__ = "ha_agent_action_results"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    action_id: Mapped[str] = mapped_column(String(180), unique=True, index=True)
    cluster_id: Mapped[int] = mapped_column(ForeignKey("ha_clusters.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("ha_nodes.id", ondelete="CASCADE"), index=True)
    action_type: Mapped[str] = mapped_column(String(60), index=True)
    generation: Mapped[int] = mapped_column(Integer, index=True)
    status: Mapped[str] = mapped_column(String(30), index=True)
    checksum: Mapped[str | None] = mapped_column(String(64), nullable=True)
    backup_reference: Mapped[str | None] = mapped_column(String(255), nullable=True)
    message_redacted: Mapped[str] = mapped_column(String(1000))
    received_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    cluster = relationship("HACluster")
    node = relationship("HANode")


class HALeaseReplicationState(Base):
    """Current lease staging state, deliberately separate from DNS Manager history."""

    __tablename__ = "ha_lease_replication_states"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cluster_id: Mapped[int] = mapped_column(ForeignKey("ha_clusters.id", ondelete="CASCADE"), unique=True, index=True)
    source_node_id: Mapped[int | None] = mapped_column(ForeignKey("ha_nodes.id", ondelete="SET NULL"), nullable=True, index=True)
    target_node_id: Mapped[int | None] = mapped_column(ForeignKey("ha_nodes.id", ondelete="SET NULL"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(30), default="NOT_APPLICABLE", index=True)
    desired_generation: Mapped[int] = mapped_column(Integer, default=0)
    applied_generation: Mapped[int] = mapped_column(Integer, default=0)
    # Latest generation whose lease set changed (expiry-only renewals excluded); None = unknown.
    material_generation: Mapped[int | None] = mapped_column(Integer, nullable=True)
    lease_count: Mapped[int] = mapped_column(Integer, default=0)
    difference_count: Mapped[int] = mapped_column(Integer, default=0)
    conflict_count: Mapped[int] = mapped_column(Integer, default=0)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_full_reconciliation_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    last_applied_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error_redacted: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    cluster = relationship("HACluster", back_populates="lease_replication")
    source_node = relationship("HANode", foreign_keys=[source_node_id])
    target_node = relationship("HANode", foreign_keys=[target_node_id])


class HALeaseSnapshot(Base):
    """Encrypted, validated HA lease snapshot; never used as DNS Manager history."""

    __tablename__ = "ha_lease_snapshots"
    __table_args__ = (UniqueConstraint("cluster_id", "generation", name="uq_ha_lease_snapshot_generation"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(36), default=lambda: str(uuid4()), unique=True, index=True)
    cluster_id: Mapped[int] = mapped_column(ForeignKey("ha_clusters.id", ondelete="CASCADE"), index=True)
    source_node_id: Mapped[int] = mapped_column(ForeignKey("ha_nodes.id", ondelete="CASCADE"), index=True)
    target_node_id: Mapped[int] = mapped_column(ForeignKey("ha_nodes.id", ondelete="CASCADE"), index=True)
    generation: Mapped[int] = mapped_column(Integer, index=True)
    checksum: Mapped[str] = mapped_column(String(64), index=True)
    encrypted_payload: Mapped[str] = mapped_column(Text)
    lease_count: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(30), default="PENDING", index=True)
    validation_summary_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    staged_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    cluster = relationship("HACluster", back_populates="lease_snapshots")
    source_node = relationship("HANode", foreign_keys=[source_node_id])
    target_node = relationship("HANode", foreign_keys=[target_node_id])


class HAFailoverRun(Base):
    """Auditable, generation-fenced manual failover or failback workflow."""

    __tablename__ = "ha_failover_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(36), default=lambda: str(uuid4()), unique=True, index=True)
    cluster_id: Mapped[int] = mapped_column(ForeignKey("ha_clusters.id", ondelete="CASCADE"), index=True)
    source_node_id: Mapped[int] = mapped_column(ForeignKey("ha_nodes.id", ondelete="CASCADE"), index=True)
    target_node_id: Mapped[int] = mapped_column(ForeignKey("ha_nodes.id", ondelete="CASCADE"), index=True)
    preferred_node_id: Mapped[int | None] = mapped_column(ForeignKey("ha_nodes.id", ondelete="SET NULL"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(30), default="RUNNING", index=True)
    phase: Mapped[str] = mapped_column(String(50), default="PREFLIGHT", index=True)
    dhcp_managed: Mapped[bool] = mapped_column(Boolean, default=False)
    lease_generation: Mapped[int] = mapped_column(Integer, default=0)
    role_generation: Mapped[int] = mapped_column(Integer, index=True)
    error_redacted: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    report_json: Mapped[str] = mapped_column(Text, default="{}")
    requested_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    cluster = relationship("HACluster", back_populates="failover_runs")
    source_node = relationship("HANode", foreign_keys=[source_node_id])
    target_node = relationship("HANode", foreign_keys=[target_node_id])
    preferred_node = relationship("HANode", foreign_keys=[preferred_node_id])
    requested_by = relationship("User", foreign_keys=[requested_by_user_id])


class HAMaintenanceRun(Base):
    """Auditable reconciliation/reinitialisation state without replacing HA history."""

    __tablename__ = "ha_maintenance_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(36), default=lambda: str(uuid4()), unique=True, index=True)
    cluster_id: Mapped[int] = mapped_column(ForeignKey("ha_clusters.id", ondelete="CASCADE"), index=True)
    operation: Mapped[str] = mapped_column(String(30), index=True)
    status: Mapped[str] = mapped_column(String(30), default="RUNNING", index=True)
    phase: Mapped[str] = mapped_column(String(60), default="WAITING_FOR_REPORTS", index=True)
    desired_active_node_id: Mapped[int | None] = mapped_column(ForeignKey("ha_nodes.id", ondelete="SET NULL"), nullable=True, index=True)
    authoritative_node_id: Mapped[int | None] = mapped_column(ForeignKey("ha_nodes.id", ondelete="SET NULL"), nullable=True, index=True)
    sync_run_id: Mapped[int | None] = mapped_column(ForeignKey("ha_sync_runs.id", ondelete="SET NULL"), nullable=True, index=True)
    previous_state_json: Mapped[str] = mapped_column(Text, default="{}")
    result_json: Mapped[str] = mapped_column(Text, default="{}")
    error_redacted: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    requested_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    phase_started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    cluster = relationship("HACluster", back_populates="maintenance_runs")
    desired_active_node = relationship("HANode", foreign_keys=[desired_active_node_id])
    authoritative_node = relationship("HANode", foreign_keys=[authoritative_node_id])
    sync_run = relationship("HASyncRun", foreign_keys=[sync_run_id])
    requested_by = relationship("User", foreign_keys=[requested_by_user_id])


class HASyncRun(Base):
    __tablename__ = "ha_sync_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(36), default=lambda: str(uuid4()), unique=True, index=True)
    cluster_id: Mapped[int] = mapped_column(ForeignKey("ha_clusters.id", ondelete="CASCADE"), index=True)
    source_node_id: Mapped[int] = mapped_column(ForeignKey("ha_nodes.id", ondelete="CASCADE"), index=True)
    target_node_id: Mapped[int] = mapped_column(ForeignKey("ha_nodes.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(30), default="PLANNED", index=True)
    plan_json: Mapped[str] = mapped_column(Text)
    error_redacted: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    created_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    cluster = relationship("HACluster", back_populates="sync_runs")
    source_node = relationship("HANode", foreign_keys=[source_node_id])
    target_node = relationship("HANode", foreign_keys=[target_node_id])
    created_by = relationship("User")
    backups = relationship("HABackup", cascade="all, delete-orphan", back_populates="sync_run")
    drift_items = relationship("HADriftItem", cascade="all, delete-orphan", back_populates="sync_run")


class HABackup(Base):
    __tablename__ = "ha_backups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sync_run_id: Mapped[int] = mapped_column(ForeignKey("ha_sync_runs.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[int] = mapped_column(ForeignKey("ha_nodes.id", ondelete="CASCADE"), index=True)
    encrypted_snapshot: Mapped[str] = mapped_column(Text)
    checksum: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    sync_run = relationship("HASyncRun", back_populates="backups")
    node = relationship("HANode")


class HADriftItem(Base):
    __tablename__ = "ha_drift_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sync_run_id: Mapped[int] = mapped_column(ForeignKey("ha_sync_runs.id", ondelete="CASCADE"), index=True)
    group_key: Mapped[str] = mapped_column(String(80), index=True)
    risk: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(30), default="DRIFT", index=True)
    source_checksum: Mapped[str] = mapped_column(String(64))
    target_checksum: Mapped[str] = mapped_column(String(64))
    message: Mapped[str] = mapped_column(String(1000))
    sync_run = relationship("HASyncRun", back_populates="drift_items")


class HAHealthCheck(Base):
    __tablename__ = "ha_health_checks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cluster_id: Mapped[int] = mapped_column(ForeignKey("ha_clusters.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[int | None] = mapped_column(ForeignKey("ha_nodes.id", ondelete="CASCADE"), nullable=True, index=True)
    check_key: Mapped[str] = mapped_column(String(120), index=True)
    status: Mapped[str] = mapped_column(String(30), index=True)
    severity: Mapped[str] = mapped_column(String(20), index=True)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    summary: Mapped[str] = mapped_column(String(1000))
    technical_detail_redacted: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    cluster = relationship("HACluster", back_populates="health_checks")
    node = relationship("HANode")


class DHCPLeaseHistory(Base):
    """A time-bounded DHCP address assignment retained independently of the provider."""

    __tablename__ = "dhcp_lease_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider_id: Mapped[int | None] = mapped_column(ForeignKey("dns_providers.id", ondelete="SET NULL"), nullable=True, index=True)
    dns_client_id: Mapped[int | None] = mapped_column(ForeignKey("dns_recognised_devices.id", ondelete="SET NULL"), nullable=True, index=True)
    dhcp_range_id: Mapped[int | None] = mapped_column(ForeignKey("dhcp_ranges.id", ondelete="SET NULL"), nullable=True, index=True)
    ip_address: Mapped[str] = mapped_column(String(80), index=True)
    mac_address: Mapped[str | None] = mapped_column(String(17), nullable=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    provider_lease_id: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    lease_started_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    source: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    provider = relationship("DNSProviderConfig")
    client = relationship("DNSRecognisedDevice")
    dhcp_range = relationship("DHCPRange")


class DashboardPreference(Base):
    __tablename__ = "dashboard_preferences"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), unique=True, index=True)
    preference_version: Mapped[int] = mapped_column(Integer, default=1)
    layout_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    user = relationship("User")


class HardwareAsset(Base):
    __tablename__ = "hardware_assets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_tag: Mapped[str | None] = mapped_column(String(120), unique=True, index=True, nullable=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    category: Mapped[str | None] = mapped_column(String(120), index=True, nullable=True)
    status: Mapped[str] = mapped_column(String(80), default="In use", index=True)
    manufacturer: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    model: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    serial_number: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    location: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    assigned_to: Mapped[str | None] = mapped_column(String(255), index=True, nullable=True)
    purchase_date: Mapped[datetime | None] = mapped_column(Date, nullable=True)
    purchase_cost: Mapped[str | None] = mapped_column(String(80), nullable=True)
    warranty_expires: Mapped[datetime | None] = mapped_column(Date, nullable=True)
    supplier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    photo_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    photos = relationship("HardwareAssetPhoto", back_populates="asset", cascade="all, delete-orphan", order_by="HardwareAssetPhoto.sort_order, HardwareAssetPhoto.id")


class HardwareAssetTagSequence(Base):
    __tablename__ = "hardware_asset_tag_sequences"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    next_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class HardwareAssetPhoto(Base):
    __tablename__ = "hardware_asset_photos"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("hardware_assets.id", ondelete="CASCADE"), index=True)
    original_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    storage_filename: Mapped[str] = mapped_column(String(255))
    thumbnail_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    content_type: Mapped[str] = mapped_column(String(120), default="image/webp")
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    sort_order: Mapped[int] = mapped_column(Integer, default=0)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    asset = relationship("HardwareAsset", back_populates="photos")


class HardwareAssetAttachment(Base):
    __tablename__ = "hardware_asset_attachments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("hardware_assets.id"), index=True)
    original_filename: Mapped[str] = mapped_column(String(255))
    stored_filename: Mapped[str] = mapped_column(String(255))
    content_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    asset = relationship("HardwareAsset")


class AssetIdentityEvidence(Base):
    """Administrator-reviewed identity evidence for a hardware asset."""

    __tablename__ = "asset_identity_evidence"
    __table_args__ = (
        Index("ix_asset_identity_evidence_asset_status", "asset_id", "status"),
        Index("ix_asset_identity_evidence_type_value", "evidence_type", "normalised_value"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("hardware_assets.id", ondelete="SET NULL"), nullable=True, index=True)
    evidence_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    normalised_value: Mapped[str] = mapped_column(String(255), nullable=False)
    source: Mapped[str] = mapped_column(String(80), nullable=False)
    source_scope: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    first_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_observed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    confirmed_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    conflict_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    asset = relationship("HardwareAsset")
    confirmer = relationship("User", foreign_keys=[confirmed_by])


class AssetNetworkAssignment(Base):
    """A time-bounded, reviewed relationship between an asset and an address."""

    __tablename__ = "asset_network_assignments"
    __table_args__ = (
        Index("ix_asset_network_assignments_asset_interval", "asset_id", "started_at", "ended_at"),
        Index("ix_asset_network_assignments_address_context", "address", "address_family", "vlan_id", "source_id", "exporter_identity"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("hardware_assets.id", ondelete="SET NULL"), nullable=True, index=True)
    address: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    address_family: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    vlan_id: Mapped[int | None] = mapped_column(ForeignKey("vlans.id", ondelete="SET NULL"), nullable=True, index=True)
    network_cidr: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    ip_address_id: Mapped[int | None] = mapped_column(ForeignKey("ip_addresses.id", ondelete="SET NULL"), nullable=True, index=True)
    dhcp_lease_id: Mapped[int | None] = mapped_column(ForeignKey("dhcp_lease_history.id", ondelete="SET NULL"), nullable=True, index=True)
    source_id: Mapped[int | None] = mapped_column(ForeignKey("traffic_sources.id", ondelete="SET NULL"), nullable=True, index=True)
    exporter_identity: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    provenance: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    confirmed_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    conflict_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    asset = relationship("HardwareAsset")
    vlan = relationship("VLAN")
    ip_address = relationship("IPAddress")
    dhcp_lease = relationship("DHCPLeaseHistory")
    source = relationship("TrafficSource")
    confirmer = relationship("User", foreign_keys=[confirmed_by])

class Rack(Base):
    __tablename__ = "racks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    location: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    height_u: Mapped[int] = mapped_column(Integer, default=42)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    sort_order: Mapped[int] = mapped_column(Integer, default=0, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    items = relationship("RackItem", back_populates="rack", cascade="all, delete-orphan")


class RackItem(Base):
    __tablename__ = "rack_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rack_id: Mapped[int] = mapped_column(ForeignKey("racks.id"), index=True)
    hardware_asset_id: Mapped[int | None] = mapped_column(ForeignKey("hardware_assets.id"), nullable=True, index=True)
    name: Mapped[str] = mapped_column(String(255))
    start_u: Mapped[int] = mapped_column(Integer)
    height_u: Mapped[int] = mapped_column(Integer, default=1)
    mount_side: Mapped[str] = mapped_column(String(20), default="front", index=True)
    color: Mapped[str | None] = mapped_column(String(40), nullable=True)
    category: Mapped[str | None] = mapped_column(String(120), nullable=True, index=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    rack = relationship("Rack", back_populates="items")
    hardware_asset = relationship("HardwareAsset")

class CustomField(Base):
    __tablename__ = "custom_fields"
    __table_args__ = (UniqueConstraint("module", "field_key", name="uq_custom_fields_module_key"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    module: Mapped[str] = mapped_column(String(80), index=True)
    label: Mapped[str] = mapped_column(String(120))
    field_key: Mapped[str] = mapped_column(String(120), index=True)
    field_type: Mapped[str] = mapped_column(String(30), default="text")
    options: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_required: Mapped[bool] = mapped_column(Boolean, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    sort_order: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class CustomFieldValue(Base):
    __tablename__ = "custom_field_values"
    __table_args__ = (UniqueConstraint("field_id", "entity_type", "entity_id", name="uq_custom_field_values_entity"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    field_id: Mapped[int] = mapped_column(ForeignKey("custom_fields.id"), index=True)
    entity_type: Mapped[str] = mapped_column(String(80), index=True)
    entity_id: Mapped[int] = mapped_column(Integer, index=True)
    value: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    field = relationship("CustomField")


class ManagedListItem(Base):
    __tablename__ = "managed_list_items"
    __table_args__ = (UniqueConstraint("module", "list_key", "value", name="uq_managed_list_items_value"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    module: Mapped[str] = mapped_column(String(80), index=True)
    list_key: Mapped[str] = mapped_column(String(80), index=True)
    value: Mapped[str] = mapped_column(String(120), index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    sort_order: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class RunbookSpace(Base):
    __tablename__ = "runbook_spaces"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(160), unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    sort_order: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class RunbookPage(Base):
    __tablename__ = "runbook_pages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    space_id: Mapped[int | None] = mapped_column(ForeignKey("runbook_spaces.id"), nullable=True, index=True)
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("runbook_pages.id"), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(255), index=True)
    slug: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    summary: Mapped[str | None] = mapped_column(String(500), nullable=True)
    body: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[str | None] = mapped_column(String(500), nullable=True, index=True)
    is_pinned: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    view_count: Mapped[int] = mapped_column(Integer, default=0, index=True)
    last_viewed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    updated_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    space = relationship("RunbookSpace")
    parent = relationship("RunbookPage", remote_side=[id])
    created_by = relationship("User", foreign_keys=[created_by_id])
    updated_by = relationship("User", foreign_keys=[updated_by_id])


class RunbookPageHistory(Base):
    __tablename__ = "runbook_page_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    page_id: Mapped[int] = mapped_column(ForeignKey("runbook_pages.id"), index=True)
    title: Mapped[str] = mapped_column(String(255))
    summary: Mapped[str | None] = mapped_column(String(500), nullable=True)
    body: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[str | None] = mapped_column(String(500), nullable=True)
    saved_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    saved_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    page = relationship("RunbookPage")
    saved_by = relationship("User")


class RunbookImage(Base):
    __tablename__ = "runbook_images"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    original_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    content_type: Mapped[str] = mapped_column(String(120))
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    data: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    uploaded_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    uploaded_by = relationship("User")


class ComputeHost(Base):
    __tablename__ = "compute_hosts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    platform: Mapped[str] = mapped_column(String(30), index=True)
    base_url: Mapped[str] = mapped_column(String(500))
    token_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    encrypted_token: Mapped[str | None] = mapped_column(Text, nullable=True)
    agent_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True, index=True)
    # Retained only so startup can migrate tokens created by early agent builds.
    # New and regenerated tokens never write to this column.
    encrypted_agent_token: Mapped[str | None] = mapped_column(Text, nullable=True)
    agent_last_seen_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    poll_interval_seconds: Mapped[int] = mapped_column(Integer, default=30)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="pending", index=True)
    version: Mapped[str | None] = mapped_column(String(120), nullable=True)
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_used: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    memory_total: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    storage_used: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    storage_total: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class ComputeWorkload(Base):
    __tablename__ = "compute_workloads"
    __table_args__ = (UniqueConstraint("host_id", "kind", "external_id", name="uq_compute_workload_external"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("compute_hosts.id"), index=True)
    external_id: Mapped[str] = mapped_column(String(255), index=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    kind: Mapped[str] = mapped_column(String(30), index=True)
    node: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(30), default="unknown", index=True)
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    cpu_total: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_used: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    memory_total: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    storage_used: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    storage_total: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    uptime_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    backup_policy: Mapped[str | None] = mapped_column(String(255), nullable=True)
    tags: Mapped[str | None] = mapped_column(String(500), nullable=True, index=True)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    host = relationship("ComputeHost")


class ComputeInventoryItem(Base):
    __tablename__ = "compute_inventory_items"
    __table_args__ = (UniqueConstraint("host_id", "kind", "external_id", name="uq_compute_inventory_external"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("compute_hosts.id"), index=True)
    external_id: Mapped[str] = mapped_column(String(500), index=True)
    name: Mapped[str] = mapped_column(String(500), index=True)
    kind: Mapped[str] = mapped_column(String(30), index=True)
    status: Mapped[str | None] = mapped_column(String(30), nullable=True, index=True)
    size_bytes: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    host = relationship("ComputeHost")


class ComputeMetric(Base):
    __tablename__ = "compute_metrics"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("compute_hosts.id"), index=True)
    workload_id: Mapped[int | None] = mapped_column(ForeignKey("compute_workloads.id"), nullable=True, index=True)
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_used: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    memory_total: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    storage_used: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    storage_total: Mapped[int | None] = mapped_column(BYTE_COUNT, nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class ComputeEvent(Base):
    __tablename__ = "compute_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("compute_hosts.id"), index=True)
    workload_id: Mapped[int | None] = mapped_column(ForeignKey("compute_workloads.id"), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(50), index=True)
    detail: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class BackupRecord(Base):
    __tablename__ = "backup_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    source_type: Mapped[str] = mapped_column(String(40), default="manual", index=True)
    source_ref: Mapped[str | None] = mapped_column(String(500), nullable=True, index=True)
    target: Mapped[str | None] = mapped_column(String(500), nullable=True)
    schedule: Mapped[str | None] = mapped_column(String(255), nullable=True)
    owner: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    last_status: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class BackupJob(Base):
    __tablename__ = "backup_jobs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("compute_hosts.id"), index=True)
    workload_id: Mapped[int | None] = mapped_column(ForeignKey("compute_workloads.id"), nullable=True, index=True)
    operation: Mapped[str] = mapped_column(String(30), index=True)
    status: Mapped[str] = mapped_column(String(40), default="queued", index=True)
    encryption_enabled: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    encrypted_backup_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    artifact_path: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    log: Mapped[str | None] = mapped_column(Text, nullable=True)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    dispatched_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    host = relationship("ComputeHost")
    workload = relationship("ComputeWorkload")
    requested_by = relationship("User")


class BackupAgentIdentity(Base):
    __tablename__ = "backup_agent_identities"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    host_id: Mapped[int] = mapped_column(ForeignKey("compute_hosts.id", ondelete="CASCADE"), unique=True, index=True)
    state: Mapped[str] = mapped_column(String(30), default="pending", index=True)
    scopes_json: Mapped[str] = mapped_column(Text, default="[]")
    envelope_public_key: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    host = relationship("ComputeHost")


class BackupAgentKey(Base):
    __tablename__ = "backup_agent_keys"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("backup_agent_identities.id", ondelete="CASCADE"), index=True)
    key_id: Mapped[str] = mapped_column(String(36), unique=True, index=True)
    signing_public_key: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20), default="active", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    retired_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    identity = relationship("BackupAgentIdentity")


class BackupAgentBootstrap(Base):
    __tablename__ = "backup_agent_bootstraps"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("compute_hosts.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class BackupAgentRequest(Base):
    __tablename__ = "backup_agent_requests"
    __table_args__ = (UniqueConstraint("identity_id", "request_id", name="uq_backup_agent_request_replay"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    identity_id: Mapped[str] = mapped_column(ForeignKey("backup_agent_identities.id", ondelete="CASCADE"), index=True)
    request_id: Mapped[str] = mapped_column(String(36), index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class BackupAgentDispatch(Base):
    __tablename__ = "backup_agent_dispatches"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    backup_job_id: Mapped[int] = mapped_column(ForeignKey("backup_jobs.id", ondelete="CASCADE"), unique=True, index=True)
    identity_id: Mapped[str | None] = mapped_column(ForeignKey("backup_agent_identities.id", ondelete="SET NULL"), nullable=True, index=True)
    claim_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    state: Mapped[str] = mapped_column(String(30), default="offered", index=True)
    grant_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True, index=True)
    grant_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    envelope_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    job = relationship("BackupJob")


class BackupAgentServerKey(Base):
    __tablename__ = "backup_agent_server_keys"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key_id: Mapped[str] = mapped_column(String(36), unique=True, index=True)
    public_key: Mapped[str] = mapped_column(String(64))
    wrapped_private_key: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="active", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class BackupAgentMigrationWindow(Base):
    __tablename__ = "backup_agent_migration_window"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime)
    cutoff_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    legacy_hashes_cleared_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    action: Mapped[str] = mapped_column(String(80), index=True)
    entity: Mapped[str] = mapped_column(String(80), index=True)
    entity_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(80), nullable=True)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    category: Mapped[str] = mapped_column(String(40), default="activity", index=True)
    severity: Mapped[str] = mapped_column(String(20), default="info", index=True)
    request_method: Mapped[str | None] = mapped_column(String(10), nullable=True)
    request_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    user_agent: Mapped[str | None] = mapped_column(Text, nullable=True)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    capture_tier: Mapped[str] = mapped_column(String(20), default="standard", index=True)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    user = relationship("User")


class NotificationEvent(Base):
    __tablename__ = "notification_events"
    __table_args__ = (
        Index("ix_notification_events_deduplication_active", "deduplication_key", "resolved_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_type: Mapped[str] = mapped_column(String(120), index=True)
    module: Mapped[str] = mapped_column(String(80), index=True)
    category: Mapped[str] = mapped_column(String(80), index=True)
    severity: Mapped[str] = mapped_column(String(20), index=True)
    title: Mapped[str] = mapped_column(String(160))
    message: Mapped[str] = mapped_column(String(500))
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_route: Mapped[str | None] = mapped_column(String(500), nullable=True)
    source_entity_type: Mapped[str | None] = mapped_column(String(80), nullable=True)
    source_entity_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    deduplication_key: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    created_by_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)


class NotificationOutbox(Base):
    """Durable request to publish an operational event after its source commits."""

    __tablename__ = "notification_outbox"
    __table_args__ = (
        Index("ix_notification_outbox_due", "status", "next_retry_at", "created_at"),
        Index("ix_notification_outbox_dedup_status", "deduplication_key", "status"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    event_type: Mapped[str] = mapped_column(String(120), index=True)
    title: Mapped[str] = mapped_column(String(160))
    message: Mapped[str] = mapped_column(String(500))
    target_route: Mapped[str | None] = mapped_column(String(500), nullable=True)
    source_entity_type: Mapped[str | None] = mapped_column(String(80), nullable=True)
    source_entity_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    deduplication_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    resolve_deduplication_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    recipient_ids_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    correlation_id: Mapped[str] = mapped_column(String(64), index=True)
    resolved: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(30), default="pending", index=True)
    retry_count: Mapped[int] = mapped_column(Integer, default=0)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    quarantined_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    failure_reason_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    result_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    notification_event_id: Mapped[int | None] = mapped_column(
        ForeignKey("notification_events.id", ondelete="SET NULL"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow
    )


class NotificationReconciliationFailure(Base):
    """Durable retry/quarantine state for one reconciliation source item."""

    __tablename__ = "notification_reconciliation_failures"
    __table_args__ = (
        UniqueConstraint(
            "item_type",
            "item_id",
            "operation",
            name="uq_notification_reconciliation_failure_item",
        ),
        Index(
            "ix_notification_reconciliation_failures_due",
            "status",
            "next_retry_at",
        ),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    item_type: Mapped[str] = mapped_column(String(80), index=True)
    item_id: Mapped[str] = mapped_column(String(120), index=True)
    operation: Mapped[str] = mapped_column(String(80), index=True)
    status: Mapped[str] = mapped_column(String(30), default="retry", index=True)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_exception_type: Mapped[str | None] = mapped_column(String(120), nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    correlation_id: Mapped[str] = mapped_column(String(64), index=True)
    quarantined_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow
    )


class UserNotification(Base):
    __tablename__ = "user_notifications"
    __table_args__ = (
        UniqueConstraint("notification_event_id", "user_id", name="uq_user_notification_event_user"),
        Index("ix_user_notifications_user_unread_created", "user_id", "read_at", "dismissed_at", "created_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    notification_event_id: Mapped[int] = mapped_column(ForeignKey("notification_events.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    read_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    dismissed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    event = relationship("NotificationEvent")
    user = relationship("User")


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"
    __table_args__ = (UniqueConstraint("user_id", "event_type", name="uq_notification_preference_user_event"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    event_type: Mapped[str] = mapped_column(String(120), index=True)
    in_app_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    push_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    email_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    minimum_severity: Mapped[str] = mapped_column(String(20), default="info")
    recovery_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    quiet_hours_start: Mapped[str | None] = mapped_column(String(5), nullable=True)
    quiet_hours_end: Mapped[str | None] = mapped_column(String(5), nullable=True)
    timezone: Mapped[str] = mapped_column(String(80), default="UTC")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class NotificationCategoryPolicy(Base):
    __tablename__ = "notification_category_policies"
    event_type: Mapped[str] = mapped_column(String(120), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    in_app_allowed: Mapped[bool] = mapped_column(Boolean, default=True)
    push_allowed: Mapped[bool] = mapped_column(Boolean, default=False)
    email_allowed: Mapped[bool] = mapped_column(Boolean, default=False)
    minimum_severity: Mapped[str] = mapped_column(String(20), default="info")
    user_can_opt_out: Mapped[bool] = mapped_column(Boolean, default=True)
    recovery_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    default_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    cooldown_seconds: Mapped[int] = mapped_column(Integer, default=300)
    repeat_interval_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    acknowledgement_required: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class PushSubscription(Base):
    __tablename__ = "push_subscriptions"
    __table_args__ = (UniqueConstraint("user_id", "endpoint_hash", name="uq_push_subscription_user_endpoint"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    endpoint_hash: Mapped[str] = mapped_column(String(64), index=True)
    encrypted_subscription: Mapped[str] = mapped_column(Text)
    device_label: Mapped[str] = mapped_column(String(120), default="Browser")
    browser_family: Mapped[str | None] = mapped_column(String(80), nullable=True)
    operating_system: Mapped[str | None] = mapped_column(String(80), nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="active", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_failure_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    failure_count: Mapped[int] = mapped_column(Integer, default=0)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)


class NotificationDeliveryAttempt(Base):
    __tablename__ = "notification_delivery_attempts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_notification_id: Mapped[int] = mapped_column(ForeignKey("user_notifications.id", ondelete="CASCADE"), index=True)
    channel: Mapped[str] = mapped_column(String(20), index=True)
    push_subscription_id: Mapped[int | None] = mapped_column(ForeignKey("push_subscriptions.id", ondelete="SET NULL"), nullable=True, index=True)
    attempted_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    processing_started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="queued", index=True)
    retry_count: Mapped[int] = mapped_column(Integer, default=0)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    failure_reason_code: Mapped[str | None] = mapped_column(String(80), nullable=True)


class WebPushConfiguration(Base):
    """Singleton UI-managed VAPID configuration; private material is ciphertext only."""

    __tablename__ = "web_push_configurations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    encrypted_private_key: Mapped[str] = mapped_column(Text)
    public_key: Mapped[str] = mapped_column(String(180))
    public_key_fingerprint: Mapped[str] = mapped_column(String(120))
    subject: Mapped[str] = mapped_column(String(500))
    installation_label: Mapped[str | None] = mapped_column(String(120), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    generated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=datetime.utcnow, onupdate=datetime.utcnow
    )


# Secret Vault stores only encrypted user-facing values.  The small amount of
# plaintext metadata below is deliberately limited to identifiers, versions,
# sizes and access-control state needed before a vault is unlocked.
class Vault(Base):
    __tablename__ = "vaults"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), unique=True, index=True)
    pin_hash: Mapped[str] = mapped_column(String(255))
    pin_salt: Mapped[str] = mapped_column(String(120))
    pin_wrapped_key: Mapped[str] = mapped_column(Text)
    recovery_hash: Mapped[str] = mapped_column(String(255))
    recovery_salt: Mapped[str] = mapped_column(String(120))
    recovery_wrapped_key: Mapped[str] = mapped_column(Text)
    app_wrapped_key: Mapped[str] = mapped_column(Text)
    key_version: Mapped[int] = mapped_column(Integer, default=1)
    schema_version: Mapped[int] = mapped_column(Integer, default=1)
    auto_lock_minutes: Mapped[int] = mapped_column(Integer, default=10)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    recovery_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    owner = relationship("User")


class VaultSession(Base):
    __tablename__ = "vault_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vault_id: Mapped[int] = mapped_column(ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    app_session_id: Mapped[str] = mapped_column(String(120), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    nonce: Mapped[str] = mapped_column(String(120))
    authentication_method: Mapped[str] = mapped_column(String(40), default="pin_totp")
    unlocked_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_activity_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    absolute_expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)


class VaultTotpUse(Base):
    __tablename__ = "vault_totp_uses"
    __table_args__ = (UniqueConstraint("user_id", "counter", name="uq_vault_totp_user_counter"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    counter: Mapped[int] = mapped_column(Integer, index=True)
    used_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class VaultCollection(Base):
    __tablename__ = "vault_collections"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vault_id: Mapped[int] = mapped_column(ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    encrypted_payload: Mapped[str] = mapped_column(Text)
    key_version: Mapped[int] = mapped_column(Integer, default=1)
    is_private: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class VaultCollectionMember(Base):
    __tablename__ = "vault_collection_members"
    __table_args__ = (UniqueConstraint("collection_id", "user_id", name="uq_vault_collection_member"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    collection_id: Mapped[int] = mapped_column(ForeignKey("vault_collections.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    permission: Mapped[str] = mapped_column(String(40), default="viewer")
    encrypted_collection_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)


class VaultItem(Base):
    __tablename__ = "vault_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vault_id: Mapped[int] = mapped_column(ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    collection_id: Mapped[int | None] = mapped_column(ForeignKey("vault_collections.id", ondelete="SET NULL"), nullable=True, index=True)
    item_type: Mapped[str] = mapped_column(String(40), index=True)
    encrypted_payload: Mapped[str] = mapped_column(Text)
    key_version: Mapped[int] = mapped_column(Integer, default=1)
    is_favourite: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    updated_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class VaultItemVersion(Base):
    __tablename__ = "vault_item_versions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("vault_items.id", ondelete="CASCADE"), index=True)
    version: Mapped[int] = mapped_column(Integer)
    encrypted_payload: Mapped[str] = mapped_column(Text)
    key_version: Mapped[int] = mapped_column(Integer, default=1)
    saved_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class VaultAttachment(Base):
    __tablename__ = "vault_attachments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    item_id: Mapped[int] = mapped_column(ForeignKey("vault_items.id", ondelete="CASCADE"), index=True)
    storage_id: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    encrypted_metadata: Mapped[str] = mapped_column(Text)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    ciphertext_size: Mapped[int] = mapped_column(Integer, default=0)
    integrity_hash: Mapped[str] = mapped_column(String(64))
    key_version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class VaultBackupRecord(Base):
    __tablename__ = "vault_backup_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    vault_id: Mapped[int] = mapped_column(ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    operation: Mapped[str] = mapped_column(String(40), index=True)
    status: Mapped[str] = mapped_column(String(40), index=True)
    format_version: Mapped[int] = mapped_column(Integer, default=1)
    size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


# Secure Send retains only encrypted recipient/content metadata. Public URLs,
# PINs and passphrases are represented by hashes or encrypted recovery copies;
# sequential database identifiers are never exposed by recipient routes.
class SecureSendPackage(Base):
    __tablename__ = "secure_send_packages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    internal_recipient_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    recipient_type: Mapped[str] = mapped_column(String(20), default="external", index=True)
    access_token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    encrypted_access_token: Mapped[str] = mapped_column(Text)
    credential_hash: Mapped[str] = mapped_column(String(255))
    credential_salt: Mapped[str] = mapped_column(String(120))
    credential_wrapped_key: Mapped[str] = mapped_column(Text)
    app_wrapped_key: Mapped[str] = mapped_column(Text)
    encrypted_summary: Mapped[str] = mapped_column(Text)
    encrypted_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="active", index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    one_download_only: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    allow_vault_save: Mapped[bool] = mapped_column(Boolean, default=False)
    notify_when_opened: Mapped[bool] = mapped_column(Boolean, default=True)
    download_count: Mapped[int] = mapped_column(Integer, default=0)
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    opened_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    authenticated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    downloaded_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    expired_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    cleaned_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    sender = relationship("User", foreign_keys=[sender_id])
    internal_recipient = relationship("User", foreign_keys=[internal_recipient_id])


class SecureSendFile(Base):
    __tablename__ = "secure_send_files"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    package_id: Mapped[int] = mapped_column(ForeignKey("secure_send_packages.id", ondelete="CASCADE"), index=True)
    storage_id: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    encrypted_metadata: Mapped[str] = mapped_column(Text)
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    ciphertext_size: Mapped[int] = mapped_column(Integer, default=0)
    integrity_hash: Mapped[str] = mapped_column(String(64))
    downloaded_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class SecureSendRecipientSession(Base):
    __tablename__ = "secure_send_recipient_sessions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    package_id: Mapped[int] = mapped_column(ForeignKey("secure_send_packages.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    csrf_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    last_activity_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)


class SecureSendActivity(Base):
    __tablename__ = "secure_send_activities"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    package_id: Mapped[int] = mapped_column(ForeignKey("secure_send_packages.id", ondelete="CASCADE"), index=True)
    event_type: Mapped[str] = mapped_column(String(40), index=True)
    actor_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    encrypted_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)


class DataIntegrityRun(Base):
    """One read-only Data Integrity audit. ``active_slot`` is unique while queued or running."""
    __tablename__ = "data_integrity_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_uuid: Mapped[str] = mapped_column(String(36), unique=True, default=lambda: str(uuid4()))
    trigger: Mapped[str] = mapped_column(String(20), default="manual")
    initiated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    active_slot: Mapped[str | None] = mapped_column(String(20), nullable=True, unique=True)
    check_set_version: Mapped[str] = mapped_column(String(40))
    queued_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    progress_done: Mapped[int] = mapped_column(Integer, default=0)
    progress_total: Mapped[int] = mapped_column(Integer, default=0)
    records_examined: Mapped[int] = mapped_column(Integer, default=0)
    findings_total: Mapped[int] = mapped_column(Integer, default=0)
    new_count: Mapped[int] = mapped_column(Integer, default=0)
    resolved_count: Mapped[int] = mapped_column(Integer, default=0)
    reopened_count: Mapped[int] = mapped_column(Integer, default=0)
    open_count: Mapped[int] = mapped_column(Integer, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    counts_json: Mapped[str] = mapped_column(Text, default="{}")
    errors_json: Mapped[str] = mapped_column(Text, default="[]")


class DataIntegrityFinding(Base):
    """A logical inconsistency with a stable identity across audits."""
    __tablename__ = "data_integrity_findings"
    __table_args__ = (
        Index("ix_data_integrity_findings_status_severity", "status", "severity"),
        Index("ix_data_integrity_findings_type_status", "finding_type", "status"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_key: Mapped[str] = mapped_column(String(64), unique=True)
    finding_type: Mapped[str] = mapped_column(String(60))
    category: Mapped[str] = mapped_column(String(20), index=True)
    severity: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(20))
    required_modules: Mapped[str] = mapped_column(String(255), default="")
    title: Mapped[str] = mapped_column(String(255))
    affected_label: Mapped[str] = mapped_column(String(255))
    search_text: Mapped[str] = mapped_column(String(1000), default="")
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("hardware_assets.id", ondelete="SET NULL"), nullable=True, index=True)
    mac: Mapped[str | None] = mapped_column(String(17), nullable=True, index=True)
    ip_address: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    evidence_fingerprint: Mapped[str] = mapped_column(String(64))
    evidence_json: Mapped[str] = mapped_column(Text, default="{}")
    repairable: Mapped[bool] = mapped_column(Boolean, default=False)
    bulk_repairable: Mapped[bool] = mapped_column(Boolean, default=False)
    first_detected_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_detected_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    last_run_id: Mapped[int | None] = mapped_column(ForeignKey("data_integrity_runs.id", ondelete="SET NULL"), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    resolved_run_id: Mapped[int | None] = mapped_column(ForeignKey("data_integrity_runs.id", ondelete="SET NULL"), nullable=True)
    resolution: Mapped[str | None] = mapped_column(String(60), nullable=True)
    ignored_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    ignored_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    ignore_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    ignored_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reopened_count: Mapped[int] = mapped_column(Integer, default=0)
    notified_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class DataIntegrityFindingEvent(Base):
    """Lifecycle history for a finding; never rewritten when a finding reopens."""
    __tablename__ = "data_integrity_finding_events"
    __table_args__ = (Index("ix_data_integrity_finding_events_finding_created", "finding_id", "created_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("data_integrity_findings.id", ondelete="CASCADE"))
    run_id: Mapped[int | None] = mapped_column(ForeignKey("data_integrity_runs.id", ondelete="SET NULL"), nullable=True, index=True)
    event: Mapped[str] = mapped_column(String(40))
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    detail_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
