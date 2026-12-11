"""WebSocket /ws/alerts đẩy cảnh báo real-time cho dashboard quản trị.

JWT gửi trong `Sec-WebSocket-Protocol` thay vì query string để không lọt vào access log; kết nối đóng khi JWT hết hạn.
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
            # receive() chỉ để phát hiện client ngắt kết nối; chờ không quá lúc token hết hạn.
            remaining = float(claims["exp"]) - time.time()
            if remaining <= 0:
                raise TimeoutError
            await asyncio.wait_for(websocket.receive_text(), timeout=remaining)
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except TimeoutError:
        ws_manager.disconnect(websocket)
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="token expired")
