"""Chấm một lần thử đăng nhập sau khi `/login` đã kiểm mật khẩu: ghi lần thử, chạy luật và mô hình, gộp điểm,
rồi tạo cảnh báo và phản ứng. Cảnh báo mới được broadcast qua WebSocket sau khi commit.

Mỗi khối chạy trong SAVEPOINT vì trên Postgres một lệnh SQL lỗi làm hỏng cả giao dịch. Hồ sơ tài khoản chỉ
cập nhật sau khi chấm vì đặc trưng mô hình phải thấy hồ sơ trước lần thử này.
"""

from __future__ import annotations

import asyncio
import logging
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterator

from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import SessionLocal
from app.detection import alert_intelligence, hybrid_runtime, ml_model, perf
from app.detection.adaptive_threshold import apply_delta
from app.detection.alert_intelligence import DEDUP_WINDOW, DOWNGRADE_NOTE, UPGRADE_NOTE, Incident, action_vi, format_reasons
from app.detection.baseline import record_successful_login
from app.detection.campaign_correlation import LIVE_CAMPAIGN_WINDOW
from app.detection.engine.registry import REGISTRY
from app.detection.engine.types import Evaluation
from app.detection.geoip import lookup_asn, lookup_ip
from app.detection.hybrid import GEO_LABEL, RiskResult
from app.detection.hybrid_runtime import MlAssessment
from app.detection.login_context import LoginContext, build_login_context
from app.detection.response_execution import LOCK_TTL, lock_kind_and_value
from app.detection.rule_engine_runtime import build_rule_engine, invalidate_blocklist_cache
from app.models import Alert, AuditLog, BlocklistEntry, Campaign, LoginEvent, ResponseAction, User, UserBaseline, UserRiskProfile, completed_login
from app.utils.device import compute_device_fingerprint, parse_user_agent
from app.utils.time import ensure_utc
from app.ws_manager import ws_manager
from ml.features import compute_realtime_features

logger = logging.getLogger("pipeline")

_SEVERITY = {"alert": "medium", "step_up": "high", "lock": "high"}
# Lần thử trong khoảng này sau lần thành công cùng IP và thiết bị coi là cùng phiên.
GEO_SAME_SESSION = timedelta(minutes=30)


@dataclass
class PipelineResult:
    alert_payloads: list[dict]
    login_event_id: int | None
    hybrid_action: str | None
    hybrid_risk_score: int | None
    # Chấm điểm lỗi thì lần thử vẫn được ghi, auth.py xử lý theo SCORING_FAILURE_ACTION.
    scoring_failed: bool = False


@dataclass(frozen=True)
class _Models:
    assessment: MlAssessment
    geo: float | None
    geo_label: str | None


@dataclass
class _Block:
    committed: bool = False


@contextmanager
def _isolated(db: Session, block: str, **where) -> Iterator[_Block]:
    """Lỗi chỉ huỷ phần việc của khối; nơi gọi phải kiểm committed trước khi dùng object tạo trong khối."""
    outcome = _Block()
    try:
        with db.begin_nested():
            yield outcome
        outcome.committed = True
    except Exception:  # noqa: BLE001
        logger.exception("lỗi ở khối %s %s, bỏ qua khối này, lần thử vẫn được ghi", block, where)


def _record_attempt(db: Session, *, username: str, user_id: int | None, success: bool, ip: str, user_agent: str | None, timestamp: datetime) -> LoginEvent:
    geo = lookup_ip(ip)
    asn = lookup_asn(ip)
    parsed_ua = parse_user_agent(user_agent)
    event = LoginEvent(
        user_id=user_id, attempted_username=username, success=success, ip_address=ip, user_agent=user_agent,
        device_fingerprint=compute_device_fingerprint(user_agent),
        country=geo.country if geo else None, city=geo.city if geo else None,
        latitude=geo.latitude if geo else None, longitude=geo.longitude if geo else None,
        asn=asn.asn if asn else None, os_name=parsed_ua.os, browser_name=parsed_ua.browser, device_type=parsed_ua.device_type,
        is_synthetic=False, created_at=timestamp,
    )
    db.add(event)
    db.flush()
    return event


def _continues_last_session(db: Session, event: LoginEvent) -> bool:
    """Lần thử nối tiếp phiên vừa thành công không có thông tin mới nên không chấm mô hình."""
    if event.user_id is None:
        return False
    at = event.created_at
    last = (
        db.query(LoginEvent.ip_address, LoginEvent.device_fingerprint)
        .filter(LoginEvent.user_id == event.user_id, completed_login(), LoginEvent.id != event.id,
                LoginEvent.created_at <= at, LoginEvent.created_at >= at - GEO_SAME_SESSION)
        .order_by(LoginEvent.created_at.desc(), LoginEvent.id.desc())
        .first()
    )
    return last is not None and last.ip_address == event.ip_address and last.device_fingerprint == event.device_fingerprint


def _score_models(db: Session, *, event: LoginEvent, user: User | None, context: LoginContext, features: dict | None) -> _Models:
    engine = hybrid_runtime.get_engine()
    with perf.timer("ml_inference"):
        assessment = engine.ml_assessment(features)

    # Chỉ chấm tài khoản đủ số lần thành công và bỏ qua lần thử nối tiếp phiên vừa thành công.
    geo = geo_label = None
    prior_successes = context.account.n_success if context.account is not None else 0
    if user is not None and prior_successes >= ml_model.cold_start_min_successes() and not _continues_last_session(db, event):
        with perf.timer("geo_model"):
            baseline = db.query(UserBaseline).filter(UserBaseline.user_id == user.id).first()
            geo_features = compute_realtime_features(
                db, user_id=user.id, baseline=baseline, country=event.country, city=event.city, latitude=event.latitude,
                longitude=event.longitude, device_fingerprint=event.device_fingerprint, created_at=event.created_at,
            )
            prediction = ml_model.predict(geo_features)
            if prediction is not None:
                geo = engine.ml_geo_probability(prediction.get("margin"), ml_model.geo_slope())
                if geo is not None:
                    detail = ml_model.explain(geo_features)
                    geo_label = f"{GEO_LABEL}: {detail}" if detail else None
    return _Models(assessment=assessment, geo=geo, geo_label=geo_label)


def _combine(db: Session, *, event: LoginEvent, user_id: int | None, evaluation: Evaluation, models: _Models, features: dict | None) -> RiskResult:
    engine = hybrid_runtime.get_engine()
    # Dùng ngưỡng nới riêng nếu đủ phản hồi báo nhầm.
    bands = None
    if user_id is not None:
        risk_profile = db.get(UserRiskProfile, user_id)
        if risk_profile is not None and risk_profile.threshold_delta > 0:
            bands = apply_delta(engine.profile.bands, risk_profile.threshold_delta)
    risk = engine.evaluate(
        features, evaluation.hits, bands=bands, ml=models.assessment, ml_geo=models.geo, ml_geo_label=models.geo_label,
        password_ok=event.success,
    )
    event.hybrid_risk_score = risk.score
    event.hybrid_action = risk.action
    event.risk_evidence = _evidence_record(evaluation, risk)
    return risk


def _evidence_record(evaluation: Evaluation, risk: RiskResult) -> dict:
    return {
        "hits": [hit.rule_id for hit in evaluation.hits],
        "contributions": [{"source": c.source, "weight": round(float(c.weight), 4)} for c in risk.contributions],
        "forced_by": risk.overridden_by,
        "downgraded_from": risk.downgraded_from,
        "upgraded_from": risk.upgraded_from,
    }


def _open_incident(db: Session, *, user_id: int | None, ip: str, at: datetime) -> Alert | None:
    query = db.query(Alert).filter(Alert.status == "open", Alert.last_seen_at >= at - DEDUP_WINDOW, Alert.last_seen_at <= at + DEDUP_WINDOW)
    if user_id is not None:
        query = query.filter(Alert.user_id == user_id)
    else:
        query = query.join(LoginEvent, Alert.login_event_id == LoginEvent.id).filter(Alert.user_id.is_(None), LoginEvent.ip_address == ip)
    return query.order_by(Alert.last_seen_at.desc(), Alert.id.desc()).first()


def _raise_incident(
    db: Session, *, event: LoginEvent, user: User | None, ip: str, risk: RiskResult, evaluation: Evaluation, models: _Models, context: LoginContext
) -> tuple[Alert, Incident, bool]:
    family, confidence = alert_intelligence.suggest_attack_family(risk, ml_component=models.assessment.component)
    novelty_facts = alert_intelligence.compute_novelty(context.record, context.summary)
    priority = alert_intelligence.priority_score(novelty_facts, confidence, user.importance if user is not None else 1.0)
    evidence = alert_intelligence.evidence_of(evaluation.hits)

    alert = _open_incident(db, user_id=event.user_id, ip=ip, at=event.created_at)
    if alert is None:
        incident = Incident.start(risk, family=family, confidence=confidence, evidence=evidence)
        escalated = True
        alert = Alert(login_event_id=event.id, user_id=event.user_id, status="open")
        db.add(alert)
    else:
        previous = Incident.from_alert(alert)
        incident = previous.extend(risk, family=family, confidence=confidence, evidence=evidence)
        escalated = alert_intelligence.action_escalated(previous.action, incident.action)

    alert.risk_score = incident.score
    alert.severity = _SEVERITY[incident.action]
    alert.message = alert_intelligence.build_alert_message(
        incident, novelty_facts=novelty_facts, family=incident.family, confidence=incident.confidence, occurrence_count=incident.occurrences
    )
    alert.explanation = incident.explanation()
    alert.rule_id = incident.rule_id
    alert.attack_family = incident.family
    alert.attack_family_confidence = incident.confidence
    alert.occurrence_count = incident.occurrences
    if alert.last_seen_at is None or ensure_utc(event.created_at) > ensure_utc(alert.last_seen_at):
        alert.last_seen_at = event.created_at  # Lần thử đến trễ không kéo lùi mốc của cửa sổ trượt
    alert.priority_score = max(alert.priority_score or 0.0, priority)
    db.flush()
    return alert, incident, escalated


def _lock_target(*, event: LoginEvent, risk: RiskResult, username: str, ip: str) -> tuple[str, str]:
    return lock_kind_and_value(
        user_id=event.user_id, username=username, ip=ip, password_ok=bool(event.success), evidence={c.source for c in risk.contributions},
    )


def _needs_execution(db: Session, *, event: LoginEvent, risk: RiskResult, username: str, ip: str) -> bool:
    """Sự cố không tăng hành động vẫn cần thực thi vì mỗi step_up là một mã OTP riêng và lock có thể đổi đối tượng."""
    if risk.action == "step_up":
        return True
    kind, value = _lock_target(event=event, risk=risk, username=username, ip=ip)
    entry = db.query(BlocklistEntry).filter(BlocklistEntry.kind == kind, BlocklistEntry.value == value).first()
    return entry is None or (entry.expires_at is not None and ensure_utc(entry.expires_at) <= ensure_utc(event.created_at))


def _respond(db: Session, *, event: LoginEvent, alert: Alert, risk: RiskResult, username: str, ip: str) -> None:
    """step_up do auth.py thực thi vì phải trả OTP trong response."""
    reasons = format_reasons(risk.contributions)
    if risk.overridden_by is not None:
        spec = REGISTRY.get(risk.overridden_by)
        reasons = f"luật \"{spec.title if spec is not None else risk.overridden_by}\" yêu cầu tối thiểu mức {action_vi(risk.action)}; {reasons}"
    if risk.downgraded_from is not None:
        reasons = f"{reasons}. {DOWNGRADE_NOTE}"
    if risk.upgraded_from is not None:
        reasons = f"{reasons}. {UPGRADE_NOTE}"
    response_action = ResponseAction(
        login_event_id=event.id, alert_id=alert.id, user_id=event.user_id, action=risk.action,
        reason=f"Điểm {risk.score}/100, {action_vi(risk.action)}. Lý do: {reasons}.",
    )
    db.add(response_action)
    db.flush()
    audit_action = f"recommend_{risk.action}"
    audit_detail = {"response_action_id": response_action.id, "alert_id": alert.id, "score": risk.score}

    if risk.action == "lock":
        # Sai mật khẩu thì khoá IP nguồn, trừ dò phân tán hoặc đoán OTP.
        kind, value = _lock_target(event=event, risk=risk, username=username, ip=ip)
        new_expiry = event.created_at + LOCK_TTL
        # Mục đã tồn tại thì chỉ gia hạn, không rút ngắn.
        block_entry = db.query(BlocklistEntry).filter(BlocklistEntry.kind == kind, BlocklistEntry.value == value).first()
        if block_entry is None:
            # Request đồng thời có thể vừa chèn cùng mục nên chèn trong SAVEPOINT.
            try:
                with db.begin_nested():
                    block_entry = BlocklistEntry(kind=kind, value=value, reason=f"Tự động khoá. Lý do: {reasons}.", added_by="system", expires_at=new_expiry)
                    db.add(block_entry)
            except IntegrityError:
                block_entry = db.query(BlocklistEntry).filter(BlocklistEntry.kind == kind, BlocklistEntry.value == value).one()
            invalidate_blocklist_cache()  # Lần thử kế tiếp phải thấy mục khoá mới ngay
        # SQLite đọc lại expires_at không kèm múi giờ.
        elif block_entry.expires_at is not None and ensure_utc(block_entry.expires_at) < ensure_utc(new_expiry):
            block_entry.expires_at = new_expiry
            invalidate_blocklist_cache()
        response_action.status = "executed"
        response_action.executed_at = event.created_at
        audit_action = "execute_lock"
        audit_detail.update(blocklist_entry_id=block_entry.id, blocklist_kind=kind, blocklist_value=value)

    db.add(AuditLog(actor="system", action=audit_action, target_type="login_event", target_id=event.id, detail=audit_detail))


def _correlate_campaign(db: Session, *, event: LoginEvent, alert: Alert) -> None:
    if event.ip_address is None and event.asn is None:
        return
    now = ensure_utc(event.created_at)
    window_start = now - LIVE_CAMPAIGN_WINDOW
    same_infra = []
    if event.ip_address is not None:
        same_infra.append(LoginEvent.ip_address == event.ip_address)
    if event.asn is not None:
        same_infra.append(LoginEvent.asn == event.asn)
    candidates = (
        db.query(Alert, LoginEvent)
        .join(LoginEvent, Alert.login_event_id == LoginEvent.id)
        .filter(Alert.id != alert.id, or_(*same_infra), LoginEvent.created_at >= window_start, LoginEvent.created_at <= now)
    )
    if event.user_id is not None:
        candidates = candidates.filter(or_(LoginEvent.user_id.is_(None), LoginEvent.user_id != event.user_id))
    matches = [
        (a, ensure_utc(le.created_at))
        for a, le in candidates
        if window_start <= ensure_utc(le.created_at) <= now
        and ((event.ip_address is not None and le.ip_address == event.ip_address) or (event.asn is not None and le.asn == event.asn))
        and not (le.user_id is not None and le.user_id == event.user_id)  # Cùng tài khoản lặp lại thuộc về sự cố, không phải chiến dịch
    ]
    existing_campaign_id = next((a.campaign_id for a, _ in matches if a.campaign_id is not None), None)
    campaign = db.get(Campaign, existing_campaign_id) if existing_campaign_id is not None else None
    if campaign is None and matches:
        shared = f"ASN {event.asn}" if event.asn is not None else f"IP {event.ip_address}"
        campaign = Campaign(label=f"Chiến dịch qua {shared}", first_seen_at=min(ts for _, ts in matches), last_seen_at=now)
        db.add(campaign)
        db.flush()
    if campaign is None:
        return
    for member in (*(a for a, _ in matches), alert):
        if member.campaign_id is None:
            member.campaign_id = campaign.id
            campaign.alert_count += 1
        if campaign.attack_family is None and member.attack_family is not None:
            campaign.attack_family = member.attack_family
    if now > ensure_utc(campaign.last_seen_at):
        campaign.last_seen_at = now
    if now < ensure_utc(campaign.first_seen_at):
        campaign.first_seen_at = now
    db.flush()


def _alert_payload(alert: Alert, *, username: str, event: LoginEvent) -> dict:
    return {
        "id": alert.id, "login_event_id": alert.login_event_id, "user_id": alert.user_id, "username": username,
        "severity": alert.severity, "risk_score": alert.risk_score, "message": alert.message, "resolved": False,
        "status": alert.status, "rule_id": alert.rule_id, "attack_family": alert.attack_family,
        "attack_family_confidence": alert.attack_family_confidence, "explanation": alert.explanation,
        "campaign_id": alert.campaign_id, "occurrence_count": alert.occurrence_count, "priority_score": alert.priority_score,
        "latitude": event.latitude, "longitude": event.longitude,
        "created_at": (alert.created_at or event.created_at).isoformat(),
        "last_seen_at": alert.last_seen_at.isoformat() if alert.last_seen_at else None,
    }


def _run_detection_pipeline_sync(*, username: str, user_id: int | None, success: bool, ip: str, user_agent: str | None, timestamp: datetime) -> PipelineResult:
    db = SessionLocal()
    started = time.perf_counter()
    try:
        user = db.get(User, user_id) if user_id else None
        event = _record_attempt(db, username=username, user_id=user_id, success=success, ip=ip, user_agent=user_agent, timestamp=timestamp)

        incident_alert = None
        with _isolated(db, "chấm điểm và cảnh báo", user_id=user_id, ip=ip) as scoring, perf.timer("hybrid"):
            with perf.timer("login_context"):
                context = build_login_context(db, event, username=username)
            with perf.timer("rule_engine"):
                evaluation = build_rule_engine(db, before=event.created_at, context=context).evaluate(context.attempt)
            with perf.timer("rba_features"):
                features = context.rba_features()
            models = _score_models(db, event=event, user=user, context=context, features=features)
            risk = _combine(db, event=event, user_id=user_id, evaluation=evaluation, models=models, features=features)
            if risk.action != "allow":
                incident_alert, incident, escalated = _raise_incident(
                    db, event=event, user=user, ip=ip, risk=risk, evaluation=evaluation, models=models, context=context
                )
                if risk.action in ("step_up", "lock") and (escalated or _needs_execution(db, event=event, risk=risk, username=username, ip=ip)):
                    _respond(db, event=event, alert=incident_alert, risk=risk, username=username, ip=ip)

        scoring_failed = not scoring.committed
        if scoring_failed:
            incident_alert = None
            # Không dùng hành động dở dang của khối đã huỷ.
            event.hybrid_risk_score = event.hybrid_action = event.risk_evidence = None
            if success:
                # Đúng mật khẩu mà không có điểm thì không cho vào thẳng.
                with _isolated(db, "ghi vết lỗi chấm điểm", user_id=user_id, ip=ip):
                    db.add(AuditLog(
                        actor="system", action="scoring_failed", target_type="login_event", target_id=event.id,
                        detail={"reason": "khối chấm điểm lỗi, lần thử không có điểm", "ip": ip, "policy": get_settings().scoring_failure_action},
                    ))
        if incident_alert is not None:
            with _isolated(db, "tương quan chiến dịch", user_id=user_id, ip=ip):
                _correlate_campaign(db, event=event, alert=incident_alert)

        # Bị khoá hoặc phải OTP thì chưa vào; lần phải OTP chỉ hoàn tất ở verify_otp.
        event.authenticated = bool(success) and not scoring_failed and event.hybrid_action not in ("step_up", "lock")
        db.flush()

        # Chỉ cập nhật hồ sơ khi thật sự vào được để máy của kẻ đoán trúng mật khẩu không thành thiết bị quen.
        if user is not None and event.authenticated:
            with _isolated(db, "hồ sơ tài khoản", user_id=user_id):
                record_successful_login(db, user, event)

        db.commit()
        perf.record("pipeline", (time.perf_counter() - started) * 1000)
        payloads = [] if incident_alert is None else [_alert_payload(incident_alert, username=username, event=event)]
        return PipelineResult(
            alert_payloads=payloads, login_event_id=event.id, hybrid_action=event.hybrid_action, hybrid_risk_score=event.hybrid_risk_score,
            scoring_failed=scoring_failed,
        )
    finally:
        db.close()


async def run_detection_pipeline(*, username: str, user_id: int | None, success: bool, ip: str, user_agent: str | None, timestamp: datetime) -> PipelineResult:
    result = await asyncio.to_thread(
        _run_detection_pipeline_sync, username=username, user_id=user_id, success=success, ip=ip, user_agent=user_agent, timestamp=timestamp,
    )
    for payload in result.alert_payloads:
        await ws_manager.broadcast_json({"type": "alert", "data": payload})
    return result
