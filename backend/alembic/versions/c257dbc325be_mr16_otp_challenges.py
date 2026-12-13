"""mr16_otp_challenges

Revision ID: c257dbc325be
Revises: 889725c2f003
Create Date: 2026-09-27 19:59:37.097893

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'c257dbc325be'
down_revision: Union[str, None] = '889725c2f003'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('otp_challenges',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('login_event_id', sa.Integer(), nullable=False),
    sa.Column('user_id', sa.Integer(), nullable=False),
    sa.Column('code_hash', sa.String(length=255), nullable=False),
    sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('verified_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('attempts', sa.Integer(), server_default='0', nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['login_event_id'], ['login_events.id'], ),
    sa.ForeignKeyConstraint(['user_id'], ['users.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_otp_challenges_login_event_id'), 'otp_challenges', ['login_event_id'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_otp_challenges_login_event_id'), table_name='otp_challenges')
    op.drop_table('otp_challenges')
