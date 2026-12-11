"""Theo dõi trôi đặc trưng bằng PSI: so 50 đặc trưng RBA giữa dữ liệu train và login_events thật."""

from __future__ import annotations

import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Sequence

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from ml.rba.build_features import MODEL_TABLE_PARQUET
from ml.rba.features import FEATURE_NAMES

DEFAULT_BINS = 10
MIN_CURRENT_ROWS = 30  # dưới mức này PSI bị đánh dấu low_confidence
EPSILON = 1e-4  # sàn tỉ lệ, tránh log(0) khi một khoảng rỗng
STABLE, MODERATE, SIGNIFICANT = 0.1, 0.25, float("inf")


def population_stability_index(reference: np.ndarray, current: np.ndarray, bins: int = DEFAULT_BINS) -> float:
    """PSI của một đặc trưng. NaN bị loại khỏi cả hai phía trước khi chia khoảng vì thiếu dữ liệu không phải trôi."""
    reference = reference[~np.isnan(reference)]
    current = current[~np.isnan(current)]
    if len(reference) == 0 or len(current) == 0:
        return float("nan")

    quantiles = np.linspace(0, 1, bins + 1)
    edges = np.unique(np.quantile(reference, quantiles))
    if len(edges) < 3:  # đặc trưng gần như hằng số: không chia được khoảng có nghĩa
        return 0.0 if np.array_equal(np.unique(reference), np.unique(current)) else float("nan")
    edges[0], edges[-1] = -np.inf, np.inf  # khoảng ngoài cùng hứng giá trị vượt phạm vi tham chiếu

    ref_counts, _ = np.histogram(reference, bins=edges)
    cur_counts, _ = np.histogram(current, bins=edges)
    ref_share = np.maximum(ref_counts / ref_counts.sum(), EPSILON)
    cur_share = np.maximum(cur_counts / cur_counts.sum(), EPSILON)
    return float(np.sum((cur_share - ref_share) * np.log(cur_share / ref_share)))


def verdict(psi: float) -> str:
    if np.isnan(psi):
        return "không đủ dữ liệu"
    if psi < STABLE:
        return "ổn định"
    if psi < MODERATE:
        return "trôi vừa"
    return "trôi đáng kể"


@dataclass
class FeatureDrift:
    feature: str
    psi: float
    verdict: str
    n_reference: int
    n_current: int
    low_confidence: bool


def psi_report(reference: pd.DataFrame, current: pd.DataFrame, feature_names: Sequence[str] = FEATURE_NAMES, bins: int = DEFAULT_BINS) -> list[FeatureDrift]:
    """PSI từng đặc trưng, sắp giảm dần."""
    low_confidence = len(current) < MIN_CURRENT_ROWS
    rows = []
    for name in feature_names:
        ref_col, cur_col = reference[name].to_numpy(dtype=float), current[name].to_numpy(dtype=float)
        psi = population_stability_index(ref_col, cur_col, bins)
        rows.append(FeatureDrift(name, psi, verdict(psi), int(np.isfinite(ref_col).sum()), int(np.isfinite(cur_col).sum()), low_confidence))
    return sorted(rows, key=lambda r: float("inf") if np.isnan(r.psi) else -r.psi)  # NaN luôn xuống cuối


def reference_frame() -> pd.DataFrame:
    """Đặc trưng của phân vùng `train` RBA, phân phối mà `hybrid_cp2` được huấn luyện."""
    columns = ["partition", "in_warmup", *FEATURE_NAMES]
    df = pq.read_table(MODEL_TABLE_PARQUET, columns=columns).to_pandas()
    return df[(df["partition"] == "train") & ~df["in_warmup"]]


@dataclass
class Window:
    """Một cửa sổ log thật: đặc trưng từng lần thử và khoảng thời gian."""

    frame: pd.DataFrame
    start: datetime | None
    end: datetime | None


def _features_of(db, events) -> pd.DataFrame:
    from app.detection.rba_live_features import GlobalCountsCache, compute_rba_features, event_record_for

    cache = GlobalCountsCache(ttl_seconds=3600.0)  # chỉ đếm lượt trước mốc cắt
    rows = [f for f in (compute_rba_features(db, event_record_for(e), cache=cache) for e in events) if f is not None]
    return pd.DataFrame(rows, columns=list(FEATURE_NAMES)) if rows else pd.DataFrame(columns=list(FEATURE_NAMES))


def system_windows(db, limit: int) -> tuple[Window, Window]:
    """Cửa sổ đầu và cửa sổ gần nhất của log thật, mỗi cửa sổ tối đa `limit` lần thử.
    Chưa đủ 2×`limit` thì chia đôi theo thời gian.
    """
    from sqlalchemy import select

    from app.models import LoginEvent

    ids = list(db.execute(select(LoginEvent.id).where(LoginEvent.is_synthetic.is_(False)).order_by(LoginEvent.created_at.asc(), LoginEvent.id.asc())).scalars())
    if len(ids) >= 2 * limit:
        first, last = ids[:limit], ids[-limit:]
    else:
        half = len(ids) // 2
        first, last = ids[:half], ids[half:]

    def window(chosen: list[int]) -> Window:
        if not chosen:
            return Window(pd.DataFrame(columns=list(FEATURE_NAMES)), None, None)
        events = list(db.execute(select(LoginEvent).where(LoginEvent.id.in_(chosen)).order_by(LoginEvent.created_at.asc(), LoginEvent.id.asc())).scalars())
        return Window(_features_of(db, events), events[0].created_at, events[-1].created_at)

    return window(first), window(last)


def current_frame(days: int | None = None, db=None, limit: int | None = None) -> pd.DataFrame:
    """Đặc trưng RBA tính từ `login_events` thật bằng chính hàm của luồng realtime.

    `days`: chỉ lấy log trong chừng đó ngày gần nhất. `limit`: lấy N dòng gần nhất vì mỗi dòng tốn vài round-trip DB.
    """
    from sqlalchemy import select

    from app.models import LoginEvent

    owns_session = db is None
    if owns_session:
        from app.database import SessionLocal

        db = SessionLocal()
    try:
        stmt = select(LoginEvent).where(LoginEvent.is_synthetic.is_(False))
        if days is not None:
            stmt = stmt.where(LoginEvent.created_at >= datetime.now(timezone.utc) - timedelta(days=days))
        # Lấy N dòng gần nhất rồi đảo lại thứ tự tăng dần.
        stmt = stmt.order_by(LoginEvent.created_at.desc() if limit is not None else LoginEvent.created_at.asc())
        if limit is not None:
            stmt = stmt.limit(limit)
        events = list(db.execute(stmt).scalars())
        if limit is not None:
            events.reverse()
        return _features_of(db, events)
    finally:
        if owns_session:
            db.close()


def render(rows: list[FeatureDrift]) -> str:
    lines = [f"{'Đặc trưng':28} {'PSI':>8}  {'n hiện tại':>10}  Kết luận", "-" * 72]
    for r in rows:
        flag = " (mẫu hiện tại quá ít, không đáng tin)" if r.low_confidence else ""
        psi_text = "—" if np.isnan(r.psi) else f"{r.psi:.3f}"
        lines.append(f"{r.feature:28} {psi_text:>8}  {r.n_current:>10,}  {r.verdict}{flag}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="python -m ml.rba.drift", description=__doc__)
    parser.add_argument("--days", type=int, default=None, help="chỉ lấy log thật trong chừng này ngày gần nhất (mặc định: toàn bộ)")
    parser.add_argument("--bins", type=int, default=DEFAULT_BINS)
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError, OSError):
        pass

    ref, cur = reference_frame(), current_frame(args.days)
    print(f"Tham chiếu (train RBA): {len(ref):,} dòng. Hiện tại (login_events thật, is_synthetic=False{f', {args.days} ngày gần nhất' if args.days else ''}): {len(cur):,} dòng.")
    if len(cur) < MIN_CURRENT_ROWS:
        print(f"⚠️ Dưới {MIN_CURRENT_ROWS} dòng — PSI dưới đây CHỈ MANG TÍNH MINH HOẠ, chưa đủ để kết luận có trôi hay không.\n")
    print(render(psi_report(ref, cur, bins=args.bins)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
