"""Database access for accounts, TPM devices and events."""

from contextlib import contextmanager

from sqlalchemy import func

from database import SessionLocal
from models import Account, AuthEvent, TpmDevice, _now


@contextmanager
def session():
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def _account(db, user):
    return db.query(Account).filter(Account.user_id == user).first()


def _device(db, user, device_id):
    return (db.query(TpmDevice).join(Account)
            .filter(Account.user_id == user, TpmDevice.device_id == device_id).first())


def get_account(user):
    with session() as db:
        row = _account(db, user)
        return {"salt": row.salt, "commitment": row.commitment} if row else None


def get_device(user, device_id):
    with session() as db:
        row = _device(db, user, device_id)
        if not row:
            return None
        return {"public_area": row.public_area, "pcr_baseline": dict(row.pcr_baseline),
                "status": row.status}


def list_devices(user):
    with session() as db:
        rows = (db.query(TpmDevice).join(Account).filter(Account.user_id == user)
                .order_by(TpmDevice.created_at).all())
        return [{
            "device_id": row.device_id,
            "label": row.label,
            "status": row.status,
            "enrolled_at": row.created_at.isoformat() + "Z",
            "last_seen": row.last_seen.isoformat() + "Z" if row.last_seen else None,
        } for row in rows]


def save_enrollment(user, salt, commitment, device_id, label, public_area, pcrs, *, reset=False):
    """
    Create or update the account and one device in a single transaction.
    With reset=True the password changes and every other device is revoked.
    """
    with session() as db:
        account = _account(db, user)
        if account is None:
            account = Account(user_id=user, salt=salt, commitment=commitment)
            db.add(account)
            db.flush()
        elif reset:
            account.salt, account.commitment = salt, commitment
            db.query(TpmDevice).filter(TpmDevice.account_id == account.id).update({"status": "revoked"})

        device = (db.query(TpmDevice)
                  .filter(TpmDevice.account_id == account.id, TpmDevice.device_id == device_id)
                  .first())
        if device is None:
            device = TpmDevice(account_id=account.id, device_id=device_id)
            db.add(device)
        device.label = label
        device.public_area = public_area
        device.pcr_baseline = pcrs
        device.status = "active"


def touch_device(user, device_id):
    with session() as db:
        _device(db, user, device_id).last_seen = _now()


def revoke_device(user, device_id) -> bool:
    with session() as db:
        row = _device(db, user, device_id)
        if not row:
            return False
        row.status = "revoked"
        return True


def add_event(user, event, success, reason=None, latency_ms=None):
    with session() as db:
        db.add(AuthEvent(user_id=user, event=event, success=success,
                         reason=reason, latency_ms=latency_ms))


def counts():
    with session() as db:
        return {
            "accounts": db.query(Account).count(),
            "active_devices": db.query(TpmDevice).filter(TpmDevice.status == "active").count(),
        }


def statistics():
    """Measured figures only."""
    with session() as db:
        logins = db.query(AuthEvent).filter(AuthEvent.event == "login")
        average = (db.query(func.avg(AuthEvent.latency_ms))
                   .filter(AuthEvent.event == "login", AuthEvent.success.is_(True)).scalar())
        rejected = (db.query(AuthEvent.reason, func.count())
                    .filter(AuthEvent.success.is_(False)).group_by(AuthEvent.reason).all())
        return {
            "successful_logins": logins.filter(AuthEvent.success.is_(True)).count(),
            "failed_logins": logins.filter(AuthEvent.success.is_(False)).count(),
            "average_login_ms": round(float(average), 2) if average is not None else None,
            "rejections_by_reason": {reason: count for reason, count in rejected},
        }
