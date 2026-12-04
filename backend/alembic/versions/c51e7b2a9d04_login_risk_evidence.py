"""audit v2: login_events.risk_evidence (luật đã khớp và đóng góp điểm của từng lần thử)

Cột mới, cho NULL, không đổi dữ liệu có sẵn (BUG-06 trong FINAL_CODE_AUDIT_V2). Trước đây bằng chứng chỉ nằm trong
`alerts.explanation`, nên lần thử dưới ngưỡng cảnh báo không còn dấu vết luật nào đã khớp. Dòng cũ giữ NULL.

Revision ID: c51e7b2a9d04
Revises: a3f9c2d41b7e
Create Date: 2026-12-03 16:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'c51e7b2a9d04'
down_revision: Union[str, None] = 'a3f9c2d41b7e'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('login_events', sa.Column('risk_evidence', sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column('login_events', 'risk_evidence')
