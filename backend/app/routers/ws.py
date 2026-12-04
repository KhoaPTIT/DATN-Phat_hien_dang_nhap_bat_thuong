"""WebSocket /ws/alerts: đẩy cảnh báo real-time cho dashboard quản trị.

Xác thực bằng JWT admin lúc bắt tay; không có token hoặc token không hợp lệ thì đóng kết nối ngay. Token đi trong
`Sec-WebSocket-Protocol: bearer, <jwt>` (trình duyệt: `new WebSocket(url, ["bearer", token])`), không đặt trong query string vì
uvicorn ghi đường dẫn kèm query vào access log. Kết nối bị đóng khi JWT hết hạn.
"""

import asyncio
import time

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status

from app.security import decode_admin_access_token
from app.ws_manager import ws_manager

router = APIRouter()

SUBPROTOCOL = "bearer"


def _bearer_token(websocket: WebSocket) -> str | None:
    offered = websocket.scope.get("subprotocols") or []
    if len(offered) == 2 and offered[0] == SUBPROTOCOL:
        return offered[1]
    return None


@router.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket):
    token = _bearer_token(websocket)
    claims = decode_admin_access_token(token) if token is not None else None
    if claims is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await ws_manager.connect(websocket, subprotocol=SUBPROTOCOL)
    try:
        while True:
            # Client không cần gửi gì lên, chỉ dùng receive() để phát hiện
            # khi nào client ngắt kết nối (đóng tab, mất mạng...). Chờ không quá thời điểm token hết hạn.
            remaining = float(claims["exp"]) - time.time()
            if remaining <= 0:
                raise TimeoutError
            await asyncio.wait_for(websocket.receive_text(), timeout=remaining)
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except TimeoutError:
        ws_manager.disconnect(websocket)
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="token expired")
