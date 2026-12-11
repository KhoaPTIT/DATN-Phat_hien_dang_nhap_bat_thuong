"""Chia train/val/test/late cho bộ RBA theo thời gian và theo nhóm IP tấn công.

Chi tiết các mốc và lý do: docs/rba-data-card.md.
"""

from __future__ import annotations

import hashlib

import pandas as pd

TRAIN_END = pd.Timestamp("2020-08-01")
VAL_END = pd.Timestamp("2020-09-01")
TEST_END = pd.Timestamp("2020-12-01")

# 14 ngày đầu chưa đủ đếm toàn cục để độ hiếm/LLR có nghĩa nên không dùng làm dòng huấn luyện/đánh giá
WARMUP_END = pd.Timestamp("2020-02-17")

IP_GROUP_TRAIN_PERCENT = 70
IP_GROUP_VAL_PERCENT = 15  # phần còn lại (15%) là nhóm test

IP_GROUP_SHARE = {
    "train": IP_GROUP_TRAIN_PERCENT / 100,
    "val": IP_GROUP_VAL_PERCENT / 100,
    "test": 1 - (IP_GROUP_TRAIN_PERCENT + IP_GROUP_VAL_PERCENT) / 100,
}

PARTITIONS = ("train", "val", "test", "late")
EXCLUDED = "excluded"
ATO = "ato"

_IP_GROUP_OF_SPLIT = {"train": "train", "val": "val", "test": "test", "late": "test"}


def assign_time_split(
    ts: pd.Series,
    train_end: pd.Timestamp = TRAIN_END,
    val_end: pd.Timestamp = VAL_END,
    test_end: pd.Timestamp = TEST_END,
) -> pd.Series:
    if not train_end < val_end < test_end:
        raise ValueError("cần train_end < val_end < test_end")
    result = pd.Series("late", index=ts.index, dtype="object")
    result[ts < test_end] = "test"
    result[ts < val_end] = "val"
    result[ts < train_end] = "train"
    return result


def ip_group_of(ip: str) -> str:
    bucket = int(hashlib.md5(ip.encode("utf-8")).hexdigest()[:8], 16) % 100
    if bucket < IP_GROUP_TRAIN_PERCENT:
        return "train"
    if bucket < IP_GROUP_TRAIN_PERCENT + IP_GROUP_VAL_PERCENT:
        return "val"
    return "test"


def build_partition(df: pd.DataFrame) -> pd.Series:
    """Cần các cột split_time, is_attack_ip, ip_group, is_ato."""
    partition = df["split_time"].astype("object").copy()
    expected_group = df["split_time"].map(_IP_GROUP_OF_SPLIT)
    attack_group_mismatch = df["is_attack_ip"] & (df["ip_group"] != expected_group)
    partition[attack_group_mismatch] = EXCLUDED
    partition[df["is_ato"]] = ATO
    return partition


def row_weights(df: pd.DataFrame) -> pd.Series:
    """Trọng số 1/(tỉ lệ nhóm IP) cho dòng tấn công để phục hồi tỉ lệ tấn công tự nhiên; dòng khác trọng số 1.

    Cần các cột is_attack_ip, ip_group, partition.
    """
    share = df["ip_group"].map(IP_GROUP_SHARE)
    return (1.0 / share).where(df["is_attack_ip"] & df["partition"].isin(PARTITIONS), 1.0)
