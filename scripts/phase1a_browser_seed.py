"""Seed only the disposable APP_ENV=test browser fixture for Phase 1A."""
from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy.orm import Session

from app.db.session import SessionLocal
from app.models.models import (
    SecurityCentreConfiguration,
    SecurityCentreSource,
    User,
    UserModulePermission,
)


def main() -> int:
    mode = sys.argv[1]
    with SessionLocal() as db:
        user = db.query(User).filter(User.email == "phase1a-admin@example.invalid").one()
        config = db.query(SecurityCentreConfiguration).first()
        source = db.query(SecurityCentreSource).first()
        if mode == "draft":
            source = source or SecurityCentreSource(
                source_key="phase1a-fixture",
                provider_key="cve_catalogue",
                display_name="Phase 1A test fixture",
                is_enabled=False,
                validation_state="setup_required",
                validation_method="synthetic_test",
                capabilities_json=json.dumps(["vulnerabilities"]),
            )
            if source.id is None:
                db.add(source)
            config.lifecycle_state = "setup_required"
            db.commit()
            return 0
        if mode != "activate":
            raise SystemExit(f"unknown fixture mode: {mode}")
        source = source or SecurityCentreSource(
            source_key="phase1a-fixture",
            provider_key="cve_catalogue",
            display_name="Phase 1A test fixture",
        )
        source.is_enabled = True
        source.validation_state = "validated"
        # This value is deliberately used only in APP_ENV=test disposable data.
        # Production activation still requires a real production_provider result.
        source.validation_method = "production_provider"
        source.capabilities_json = json.dumps(["vulnerabilities", "patch_compliance"])
        source.last_validated_at = datetime.utcnow()
        if source.id is None:
            db.add(source)
            db.flush()
        config.lifecycle_state = "active"
        db.merge(UserModulePermission(user_id=user.id, module_key="security_centre", allowed=True, created_by=user.id))
        db.commit()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
