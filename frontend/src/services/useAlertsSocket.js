import { useEffect, useRef, useState } from "react";

import { getAdminToken } from "./auth";

const WS_BASE_URL = import.meta.env.VITE_WS_BASE_URL || "ws://localhost:8000";
const RECONNECT_DELAY_MS = 3000;

// Kết nối WebSocket /ws/alerts, tự kết nối lại khi mất mạng.
// Token gửi qua subprotocol "bearer" thay vì đặt trong URL (URL bị ghi vào access log).
export function useAlertsSocket(onAlert) {
  const [connected, setConnected] = useState(false);
  const onAlertRef = useRef(onAlert);
  // Cập nhật ref sau mỗi lần render (không ghi ref ngay trong lúc render).
  useEffect(() => {
    onAlertRef.current = onAlert;
  });

  useEffect(() => {
    let stopped = false;
    let socket = null;
    let reconnectTimer = null;

    function connect() {
      const token = getAdminToken();
      if (!token) return;

      socket = new WebSocket(`${WS_BASE_URL}/ws/alerts`, ["bearer", token]);

      socket.onopen = () => setConnected(true);

      socket.onclose = () => {
        setConnected(false);
        if (!stopped) {
          reconnectTimer = setTimeout(connect, RECONNECT_DELAY_MS);
        }
      };

      socket.onerror = () => {
        socket?.close();
      };

      socket.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data);
          if (payload.type === "alert") {
            onAlertRef.current?.(payload.data);
          }
        } catch {
          // bỏ qua message không phải JSON hợp lệ
        }
      };
    }

    connect();

    return () => {
      stopped = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      socket?.close();
    };
  }, []);

  return connected;
}
