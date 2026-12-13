from datetime import datetime, timedelta, timezone

import pytest

from ml.features import UserHistoryState, compute_features, update_state


def test_first_login_has_neutral_defaults():
    state = UserHistoryState()
    now = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)

    features = compute_features(
        state, country="VN", city="Hanoi", latitude=21.03, longitude=105.85,
        device_fingerprint="fp1", created_at=now,
    )

    assert features["hour_deviation_from_avg"] == 0.0
    assert features["is_new_location"] == 1.0
    assert features["is_new_device"] == 1.0
    assert features["distance_km_from_home"] == 0.0


def test_new_location_and_device_detected_after_history_built():
    state = UserHistoryState()
    now = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)

    compute_features(state, country="VN", city="Hanoi", latitude=21.03, longitude=105.85, device_fingerprint="fp1", created_at=now)
    update_state(state, country="VN", city="Hanoi", latitude=21.03, longitude=105.85, device_fingerprint="fp1", created_at=now)

    later = now + timedelta(days=1)
    f2 = compute_features(state, country="US", city="New York", latitude=40.71, longitude=-74.01, device_fingerprint="fp2", created_at=later)

    assert f2["is_new_location"] == 1.0
    assert f2["is_new_device"] == 1.0
    assert f2["distance_km_from_home"] > 10000


def test_known_location_and_device_not_flagged_as_new():
    state = UserHistoryState()
    now = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)
    update_state(state, country="VN", city="Hanoi", latitude=21.03, longitude=105.85, device_fingerprint="fp1", created_at=now)

    later = now + timedelta(days=1)
    features = compute_features(state, country="VN", city="Hanoi", latitude=21.03, longitude=105.85, device_fingerprint="fp1", created_at=later)

    assert features["is_new_location"] == 0.0
    assert features["is_new_device"] == 0.0


def test_minutes_since_last_login_and_velocity_window():
    state = UserHistoryState()
    t0 = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)
    update_state(state, country="VN", city="Hanoi", latitude=21.03, longitude=105.85, device_fingerprint="fp1", created_at=t0)

    t1 = t0 + timedelta(minutes=5)
    f1 = compute_features(state, country="VN", city="Hanoi", latitude=21.03, longitude=105.85, device_fingerprint="fp1", created_at=t1)
    assert abs(f1["minutes_since_last_login"] - 5.0) < 0.01
    assert f1["logins_last_24h"] == 1.0


def test_hour_deviation_uses_circular_distance():
    state = UserHistoryState()
    base_day = datetime(2026, 1, 1, 23, 0, tzinfo=timezone.utc)
    for i in range(3):
        ts = base_day + timedelta(days=i)
        update_state(state, country="VN", city="Hanoi", latitude=21.03, longitude=105.85, device_fingerprint="fp1", created_at=ts)

    near = datetime(2026, 1, 5, 1, 0, tzinfo=timezone.utc)
    features = compute_features(state, country="VN", city="Hanoi", latitude=21.03, longitude=105.85, device_fingerprint="fp1", created_at=near)
    assert features["hour_deviation_from_avg"] < 3.0


def test_compute_features_does_not_mutate_state():
    state = UserHistoryState()
    now = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)

    compute_features(state, country="VN", city="Hanoi", latitude=21.03, longitude=105.85, device_fingerprint="fp1", created_at=now)

    assert state.known_locations == set()
    assert state.known_devices == set()
    assert state.login_hours == []
    assert state.recent_timestamps == []


def test_compute_realtime_features_tolerates_a_previous_event_read_back_naive_from_sqlite(db_session):
    from ml.features import compute_realtime_features
    from app.models import LoginEvent, User

    user = User(username="alice_realtime", password_hash="x")
    db_session.add(user)
    db_session.flush()
    aware_previous = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)
    db_session.add(LoginEvent(user_id=user.id, attempted_username="alice_realtime", success=True, ip_address="1.2.3.4", is_synthetic=True, created_at=aware_previous))
    db_session.commit()

    now = datetime(2026, 1, 1, 10, 30, tzinfo=timezone.utc)
    features = compute_realtime_features(
        db_session, user_id=user.id, baseline=None, country="VN", city="Hanoi", latitude=21.03, longitude=105.85,
        device_fingerprint="fp1", created_at=now,
    )

    assert features["minutes_since_last_login"] == pytest.approx(90.0)


def test_realtime_features_match_offline_features_when_the_current_login_is_already_recorded(db_session):
    from app.detection.baseline import record_known_device_if_new, record_known_location_if_new, update_baseline_after_successful_login
    from app.models import LoginEvent, User, UserBaseline
    from ml.features import FEATURE_NAMES, compute_realtime_features

    user = User(username="parity", password_hash="x")
    db_session.add(user)
    db_session.flush()
    start = datetime(2026, 3, 1, 8, 15, tzinfo=timezone.utc)
    hanoi, hcmc = ("VN", "Hanoi", 21.03, 105.85), ("VN", "Ho Chi Minh City", 10.82, 106.63)
    logins = [
        (start, hanoi, "fp-laptop"),
        (start + timedelta(days=1, minutes=20), hanoi, "fp-laptop"),
        (start + timedelta(days=2, hours=3), hanoi, "fp-phone"),
        (start + timedelta(days=2, hours=3, minutes=7), hcmc, "fp-phone"),
        (start + timedelta(days=40), hcmc, "fp-tablet"),
    ]
    state = UserHistoryState()
    for ts, (country, city, lat, lon), fp in logins:
        offline = compute_features(state, country=country, city=city, latitude=lat, longitude=lon, device_fingerprint=fp, created_at=ts)
        update_state(state, country=country, city=city, latitude=lat, longitude=lon, device_fingerprint=fp, created_at=ts)

        event = LoginEvent(
            user_id=user.id, attempted_username="parity", success=True, ip_address="1.2.3.4", device_fingerprint=fp,
            country=country, city=city, latitude=lat, longitude=lon, is_synthetic=False, created_at=ts,
        )
        db_session.add(event)
        db_session.flush()
        baseline = db_session.query(UserBaseline).filter(UserBaseline.user_id == user.id).first()
        live = compute_realtime_features(
            db_session, user_id=user.id, baseline=baseline, country=country, city=city, latitude=lat, longitude=lon,
            device_fingerprint=fp, created_at=ts,
        )
        update_baseline_after_successful_login(db_session, user, event)
        record_known_device_if_new(db_session, user, fp, None)
        record_known_location_if_new(db_session, user, country, city)

        for name in FEATURE_NAMES:
            assert live[name] == pytest.approx(offline[name], abs=1e-6), (ts, name, live[name], offline[name])
