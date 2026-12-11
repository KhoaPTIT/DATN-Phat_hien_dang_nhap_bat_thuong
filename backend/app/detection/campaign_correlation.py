"""Gom các `Alert` dùng chung IP/ASN nhắm vào nhiều tài khoản thành chiến dịch.

Hai sự kiện được nối nếu cùng IP hoặc ASN và cách nhau không quá `window`; chiến dịch là thành phần liên thông
(Union-Find), nên bắt được chuỗi bắc cầu A-B cùng IP, B-C cùng ASN.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta


# Cửa sổ cho luồng thật; khi kiểm chứng trên RBA quét 1-90 ngày.
LIVE_CAMPAIGN_WINDOW = timedelta(hours=24)


@dataclass(frozen=True)
class CorrelationNode:
    """Một sự kiện cần tương quan; `id` là khoá duy nhất bất kỳ (Alert.id hoặc row_id của RBA)."""

    id: int
    ts: float  # epoch giây
    ip: str | None
    asn: int | None


def _shares_infra(a: CorrelationNode, b: CorrelationNode) -> bool:
    return (a.ip is not None and a.ip == b.ip) or (a.asn is not None and a.asn == b.asn)


class _UnionFind:
    def __init__(self, ids: list[int]) -> None:
        self._parent = {i: i for i in ids}

    def find(self, x: int) -> int:
        while self._parent[x] != x:
            self._parent[x] = self._parent[self._parent[x]]  # path halving
            x = self._parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self._parent[ra] = rb


def correlate(nodes: list[CorrelationNode], *, window: timedelta) -> dict[int, int]:
    """`{node.id: mã thành phần liên thông}`.

    Sắp theo thời gian và chỉ so với node trong cửa sổ trượt, không so mọi cặp.
    """
    if not nodes:
        return {}
    ordered = sorted(nodes, key=lambda n: n.ts)
    uf = _UnionFind([n.id for n in ordered])
    window_s = window.total_seconds()

    active: list[CorrelationNode] = []  # cửa sổ trượt, luôn có ts >= current.ts - window_s
    for node in ordered:
        active = [n for n in active if node.ts - n.ts <= window_s]
        for other in active:
            if _shares_infra(node, other):
                uf.union(node.id, other.id)
        active.append(node)

    return {n.id: uf.find(n.id) for n in ordered}


@dataclass
class CorrelationCluster:
    """Một thành phần liên thông (khác bảng ORM `app.models.Campaign`)."""

    component_id: int
    node_ids: list[int]

    @property
    def size(self) -> int:
        return len(self.node_ids)


def group_by_component(components: dict[int, int]) -> list[CorrelationCluster]:
    """Gộp kết quả `correlate()` thành danh sách cụm, kể cả cụm một node."""
    groups: dict[int, list[int]] = defaultdict(list)
    for node_id, component_id in components.items():
        groups[component_id].append(node_id)
    return [CorrelationCluster(cid, sorted(ids)) for cid, ids in groups.items()]
