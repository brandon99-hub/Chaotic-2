"""
Tables of the redesigned authority. They have new names, so the tables of the
previous design (users, devices, audit_logs) are left untouched.
"""

import datetime

from sqlalchemy import JSON, Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import relationship

try:
    from database import Base
except ImportError:
    from .database import Base


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


class Account(Base):
    __tablename__ = "accounts"

    id = Column(Integer, primary_key=True)
    user_id = Column(String, unique=True, index=True, nullable=False)   # Frappe user
    salt = Column(String, nullable=False)           # hex, public to the client
    commitment = Column(Text, nullable=False)       # Poseidon(X); never returned
    # protocol.KDF_SCHEME for accounts set up with the OPRF; older rows "pbkdf2".
    kdf = Column(String, nullable=False, default="pbkdf2", server_default="pbkdf2")
    created_at = Column(DateTime, default=_now)
    updated_at = Column(DateTime, default=_now, onupdate=_now)

    devices = relationship("TpmDevice", back_populates="account")


class TpmDevice(Base):
    __tablename__ = "tpm_devices"
    __table_args__ = (UniqueConstraint("account_id", "device_id"),)

    id = Column(Integer, primary_key=True)
    account_id = Column(Integer, ForeignKey("accounts.id"), nullable=False, index=True)
    device_id = Column(String, nullable=False, index=True)   # SHA-256 of the public area
    label = Column(String, nullable=False)
    public_area = Column(Text, nullable=False)      # TPMT_PUBLIC, hex
    pcr_baseline = Column(JSON, nullable=False)     # {"0": hex, ...}
    # active | revoked | held (start-up state changed) | released (admin allowed set-up again)
    status = Column(String, nullable=False, default="active")
    created_at = Column(DateTime, default=_now)
    last_seen = Column(DateTime)

    account = relationship("Account", back_populates="devices")


class DeviceAlert(Base):
    """A PC put on hold because its PCRs no longer matched the baseline."""
    __tablename__ = "device_alerts"

    id = Column(Integer, primary_key=True)
    user_id = Column(String, index=True, nullable=False)
    device_id = Column(String, index=True, nullable=False)
    changed_pcrs = Column(JSON, nullable=False)     # ["7", ...]
    reported_pcrs = Column(JSON, nullable=False)    # {"0": hex, ...} as the PC reported them
    created_at = Column(DateTime, default=_now)
    released_at = Column(DateTime)
    released_by = Column(String)


class AuthEvent(Base):
    __tablename__ = "auth_events"

    id = Column(Integer, primary_key=True)
    user_id = Column(String, index=True, nullable=False)
    event = Column(String, nullable=False)          # login | enroll | reset | revoke | release
    success = Column(Boolean, nullable=False)
    reason = Column(String)
    latency_ms = Column(Float)
    created_at = Column(DateTime, default=_now)
