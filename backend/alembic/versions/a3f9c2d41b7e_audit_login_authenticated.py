"""audit: login_events.authenticated (đăng nhập đã thật sự vào được)

Cột mới, cho NULL, không xoá hay đổi dữ liệu có sẵn ngoài việc đánh dấu (BUG-02 trong FINAL_CODE_AUDIT):
  - lần thử mật khẩu đúng đã bị khoá, hoặc phải xác thực thêm mà chưa nhập đúng OTP -> authenticated = false;
  - lần thử phải xác thực thêm và đã nhập đúng OTP -> authenticated = true;
  - mọi dòng khác giữ NULL (coi như bằng `success`, xem app/models.py `completed_login`).

Revision ID: a3f9c2d41b7e
Revises: 7d2c1e5a9b30
Create Date: 2026-12-03 10:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a3f9c2d41b7e'
down_revision: Union[str, None] = '7d2c1e5a9b30'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('login_events', sa.Column('authenticated', sa.Boolean(), nullable=True))
    op.execute(
        """
        UPDATE login_events SET authenticated = true
        WHERE success = true AND hybrid_action = 'step_up'
          AND EXISTS (SELECT 1 FROM otp_challenges c WHERE c.login_event_id = login_events.id AND c.verified_at IS NOT NULL)
        """
    )
    op.execute(
        """
        UPDATE login_events SET authenticated = false
        WHERE success = true AND hybrid_action IN ('step_up', 'lock') AND authenticated IS NULL
        """
    )


def downgrade() -> None:
    op.drop_column('login_events', 'authenticated')
