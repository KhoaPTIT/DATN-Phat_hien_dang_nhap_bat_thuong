"""Ô lọc "Loại tấn công" ở dashboard liệt kê sẵn tên loại do mô hình học máy gợi ý (frontend/src/services/risk.js). Bộ lọc
so khớp chính xác, nên danh sách đó phải trùng từng chữ với tên backend ghi vào alerts.attack_family."""

import re
from pathlib import Path

from app.detection.alert_intelligence import GEO_FAMILY
from ml.rba.explain import COMPONENT_LABELS

RISK_JS = Path(__file__).resolve().parents[2] / "frontend" / "src" / "services" / "risk.js"


def test_ml_family_filter_options_match_backend_names():
    block = re.search(r"ML_FAMILIES = \[(.*?)\];", RISK_JS.read_text(encoding="utf-8"), re.S)
    assert block, "không thấy ML_FAMILIES trong risk.js"
    options = set(re.findall(r'"([^"]+)"', block.group(1)))
    expected = set(COMPONENT_LABELS.values()) | {GEO_FAMILY, "đăng nhập bất thường (mô hình học máy)"}
    assert options == expected
