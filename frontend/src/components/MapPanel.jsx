import L from "leaflet";
import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { CircleMarker, MapContainer, Marker, Polyline, Popup, TileLayer, Tooltip, useMap, useMapEvents } from "react-leaflet";
import { Link } from "react-router-dom";

import { apiClient } from "../services/api";
import {
  actionResponse,
  clusterPoints,
  countryName,
  formatDuration,
  formatNumber,
  formatTime,
  levelInfo,
  levelRanges,
  placeLabel,
  RISK_LEVELS,
  UNKNOWN_LEVEL,
} from "../services/loginMap";
import { actionLabel } from "../services/risk";
import "./MapPanel.css";

const POLL_MS = 5000; // WebSocket chỉ đẩy cảnh báo; lần đăng nhập bình thường đến qua polling
const FRESH_MS = 12000; // điểm mới xuất hiện được nhấn mạnh trong khoảng này
const LEAF_ZOOM = 11; // từ mức zoom này nhóm điểm không tách được nữa thì mở danh sách thay vì phóng to
const POPUP_LIST_MAX = 30;
const DEFAULT_CENTER = [16.0, 106.0];
const DEFAULT_ZOOM = 5;

const DEFAULT_FILTERS = { risk_level: "", success: "", hours: "24", search: "", is_synthetic: "" };
const TIME_OPTIONS = [
  { value: "1", label: "1 giờ gần nhất" },
  { value: "24", label: "24 giờ gần nhất" },
  { value: "168", label: "7 ngày gần nhất" },
  { value: "0", label: "Tất cả (tối đa 500 lượt mới nhất)" },
];

function buildParams(filters) {
  const params = { hours: Number(filters.hours), limit: 500 };
  if (filters.risk_level) params.risk_level = filters.risk_level;
  if (filters.success !== "") params.success = filters.success === "true";
  if (filters.is_synthetic !== "") params.is_synthetic = filters.is_synthetic === "true";
  if (filters.search.trim()) params.search = filters.search.trim();
  return params;
}

// ------------------------------------------------------------------------------------------------- dữ liệu

// Tải dữ liệu bản đồ theo bộ lọc, lặp lại mỗi POLL_MS. Không gửi request mới khi request trước chưa xong, huỷ request khi
// đổi bộ lọc hoặc component bị huỷ, không cập nhật state sau khi huỷ. `refreshRef.current()` để tải ngay (cảnh báo mới).
function useLoginMapData(filters, refreshRef) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const hasData = useRef(false);

  useEffect(() => {
    let disposed = false;
    let controller = null;
    const params = buildParams(filters);

    async function tick() {
      if (controller || disposed) return; // request trước còn chạy: bỏ lượt này
      if (document.hidden && hasData.current) return; // tab ẩn: tạm dừng, tải lại khi quay về
      controller = new AbortController();
      try {
        const res = await apiClient.get("/login-events/map", { params, signal: controller.signal });
        if (!disposed) {
          hasData.current = true;
          setData(res.data);
          setError(null);
        }
      } catch (err) {
        if (!disposed && err?.code !== "ERR_CANCELED") {
          setError(err?.response ? `API trả lỗi ${err.response.status}` : "Không kết nối được API");
        }
      } finally {
        controller = null;
        if (!disposed) setLoading(false);
      }
    }

    setLoading(true);
    tick();
    const timer = setInterval(tick, POLL_MS);
    const onVisible = () => !document.hidden && tick();
    document.addEventListener("visibilitychange", onVisible);
    refreshRef.current = tick;

    return () => {
      disposed = true;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisible);
      controller?.abort();
      if (refreshRef.current === tick) refreshRef.current = null;
    };
  }, [filters, refreshRef]);

  return { data, loading, error };
}

// Ghi nhớ id đã thấy để đánh dấu điểm MỚI xuất hiện sau lần tải đầu (mỗi lần tải lại không tạo marker trùng: marker có
// khoá theo ô lưới, điểm theo id).
function useFreshIds(points) {
  const seen = useRef(null);
  const [fresh, setFresh] = useState(() => new Set());

  useEffect(() => {
    if (!points) return undefined;
    if (seen.current === null) {
      seen.current = new Set(points.map((p) => p.id));
      return undefined;
    }
    const arrived = points.filter((p) => !seen.current.has(p.id)).map((p) => p.id);
    points.forEach((p) => seen.current.add(p.id));
    if (arrived.length === 0) return undefined;
    setFresh((prev) => new Set([...prev, ...arrived]));
    const timer = setTimeout(() => {
      setFresh((prev) => {
        const next = new Set(prev);
        arrived.forEach((id) => next.delete(id));
        return next;
      });
    }, FRESH_MS);
    return () => clearTimeout(timer);
  }, [points]);

  return fresh;
}

// ------------------------------------------------------------------------------------------------- marker

const iconCache = new Map();

function clusterIcon(level, count, fresh) {
  const key = `${level}|${count}|${fresh}`;
  let icon = iconCache.get(key);
  if (icon) return icon;
  const base = { danger: 22, suspicious: 18, normal: 14 }[level] ?? 13;
  const size = count > 1 ? Math.max(24, base + Math.min(18, Math.log2(count) * 4)) : base;
  const classes = ["login-marker", `login-marker--${level ?? "unknown"}`];
  if (fresh) classes.push("login-marker--fresh");
  icon = L.divIcon({
    className: "login-marker-wrap",
    html: `<div class="${classes.join(" ")}" style="width:${size}px;height:${size}px">${count > 1 ? count : ""}</div>`,
    iconSize: [size, size],
    iconAnchor: [size / 2, size / 2],
    popupAnchor: [0, -size / 2],
  });
  iconCache.set(key, icon);
  return icon;
}

function NoData() {
  return <span className="map-popup__missing">Không có dữ liệu</span>;
}

function Row({ label, children }) {
  const empty = children === null || children === undefined || children === "";
  return (
    <div className="map-popup__row">
      <dt>{label}</dt>
      <dd>{empty ? <NoData /> : children}</dd>
    </div>
  );
}

function RiskBadge({ level, score }) {
  const info = levelInfo(level);
  return (
    <span className="map-popup__badge" style={{ background: info.color }}>
      {score ?? "?"} · {info.label}
    </span>
  );
}

function behaviorsOf(point) {
  if (point.behaviors.length > 0) {
    return (
      <ul className="map-popup__behaviors">
        {point.behaviors.map((label) => (
          <li key={label}>{label}</li>
        ))}
      </ul>
    );
  }
  if (point.action === "allow") return "Không phát hiện (hệ thống cho qua)";
  return null;
}

function EventDetails({ point }) {
  return (
    <dl className="map-popup__grid">
      <Row label="Username">
        {point.user_id ? <Link to={`/dashboard/users/${point.user_id}`}>{point.username}</Link> : point.username}
      </Row>
      <Row label="Địa chỉ IP">
        <code>{point.ip_address}</code>
      </Row>
      <Row label="Quốc gia">{countryName(point.country)}</Row>
      <Row label="Thành phố">{point.city}</Row>
      <Row label="Thời gian">{formatTime(point.created_at)}</Row>
      <Row label="Trạng thái">
        {point.success ? <span className="map-popup__ok">Thành công</span> : <span className="map-popup__fail">Thất bại</span>}
      </Row>
      <Row label="Điểm rủi ro">{point.risk_score !== null ? `${point.risk_score}/100` : null}</Row>
      <Row label="Mức độ">{point.risk_level ? levelInfo(point.risk_level).label : null}</Row>
      <Row label="Hành động">{point.action ? `${actionLabel(point.action)} (${actionResponse(point.action)})` : null}</Row>
      <Row label="Hành vi bất thường">{behaviorsOf(point)}</Row>
      {point.alert_id && (
        <Row label="Sự cố">
          <span>Cảnh báo #{point.alert_id}</span>
        </Row>
      )}
    </dl>
  );
}

function EventCard({ point, compact }) {
  return (
    <article className={`map-popup__event${compact ? " map-popup__event--compact" : ""}`}>
      <header className="map-popup__head">
        <RiskBadge level={point.risk_level} score={point.risk_score} />
        {point.is_synthetic && <span className="map-popup__tag">Dữ liệu giả lập</span>}
      </header>
      <EventDetails point={point} />
    </article>
  );
}

function ClusterMarker({ cluster, zoom, fresh }) {
  const map = useMap();
  const count = cluster.points.length;
  const leaf = cluster.distinctLocations === 1 || zoom >= LEAF_ZOOM;
  const icon = clusterIcon(cluster.level, count, fresh);
  const zIndexOffset = levelInfo(cluster.level).rank * 1000 + (fresh ? 500 : 0); // marker nguy hiểm luôn nằm trên

  const handlers = useMemo(
    () =>
      leaf
        ? {}
        : {
            click: () => {
              const bounds = L.latLngBounds(cluster.points.map((p) => [p.latitude, p.longitude]));
              map.fitBounds(bounds, { padding: [50, 50], maxZoom: Math.min(LEAF_ZOOM, zoom + 4) });
            },
          },
    [leaf, cluster, map, zoom],
  );

  return (
    <Marker position={cluster.position} icon={icon} zIndexOffset={zIndexOffset} eventHandlers={handlers}>
      {!leaf && <Tooltip direction="top">{count} lượt đăng nhập — nhấn để phóng to</Tooltip>}
      {leaf && (
        <Popup maxWidth={320} minWidth={250} maxHeight={320} className="map-popup">
          {count === 1 ? (
            <EventCard point={cluster.points[0]} />
          ) : (
            <div>
              <p className="map-popup__title">
                {count} lượt đăng nhập tại {placeLabel(cluster.points[0]) ?? "vị trí này"}
              </p>
              {cluster.points.slice(0, POPUP_LIST_MAX).map((p) => (
                <EventCard key={p.id} point={p} compact />
              ))}
              {count > POPUP_LIST_MAX && (
                <p className="map-popup__more">… và {count - POPUP_LIST_MAX} lượt khác (xem trong bảng Log đăng nhập)</p>
              )}
            </div>
          )}
        </Popup>
      )}
    </Marker>
  );
}

// Gom nhóm theo lưới điểm ảnh ở mức zoom hiện tại (nhiều lượt cùng vị trí GeoIP -> một marker có số đếm).
function ClusterLayer({ points, freshIds }) {
  const map = useMap();
  const [zoom, setZoom] = useState(() => map.getZoom());
  useMapEvents({ zoomend: () => setZoom(map.getZoom()) });

  const clusters = useMemo(() => clusterPoints(points, (latlng, z) => map.project(latlng, z), zoom), [points, map, zoom]);

  return clusters.map((cluster) => (
    <ClusterMarker key={cluster.key} cluster={cluster} zoom={zoom} fresh={cluster.points.some((p) => freshIds.has(p.id))} />
  ));
}

// ------------------------------------------------------------------------------------------------- impossible travel

function endPlace(end) {
  return placeLabel(end) ?? `${end.latitude.toFixed(2)}, ${end.longitude.toFixed(2)}`;
}

function TravelDetails({ travel }) {
  const { origin, destination } = travel;
  return (
    <div className="map-popup__event">
      <p className="map-popup__title map-popup__title--travel">✈ Di chuyển bất khả thi</p>
      <dl className="map-popup__grid">
        <Row label="Username">
          {travel.user_id ? <Link to={`/dashboard/users/${travel.user_id}`}>{travel.username}</Link> : travel.username}
        </Row>
        <Row label="IP trước">
          <code>{origin.ip_address}</code>
        </Row>
        <Row label="IP sau">
          <code>{destination.ip_address}</code>
        </Row>
        <Row label="Vị trí trước">
          {endPlace(origin)} · {formatTime(origin.created_at)}
        </Row>
        <Row label="Vị trí sau">
          {endPlace(destination)} · {formatTime(destination.created_at)}
        </Row>
        <Row label="Khoảng cách">{travel.distance_km !== null ? `${formatNumber(travel.distance_km)} km` : null}</Row>
        <Row label="Thời gian giữa 2 lần">{formatDuration(travel.elapsed_minutes)}</Row>
        <Row label="Vận tốc ước tính">{travel.speed_kmh !== null ? `${formatNumber(travel.speed_kmh)} km/h` : null}</Row>
        <Row label="Điểm rủi ro">
          {travel.risk_score !== null ? `${travel.risk_score}/100 (sự cố: ${travel.incident_risk_score}/100)` : null}
        </Row>
        <Row label="Phát hiện lúc">{formatTime(travel.detected_at)}</Row>
        <Row label="Sự cố">
          <span>Cảnh báo #{travel.alert_id}</span>
        </Row>
      </dl>
      {travel.is_synthetic && <span className="map-popup__tag">Dữ liệu giả lập</span>}
    </div>
  );
}

function TravelLayer({ travels }) {
  return travels.map((travel) => {
    const from = [travel.origin.latitude, travel.origin.longitude];
    const to = [travel.destination.latitude, travel.destination.longitude];
    const color = travel.risk_level === "danger" ? RISK_LEVELS.danger.color : "#ea580c"; // đỏ khi nguy hiểm, cam còn lại
    const popup = (
      <Popup maxWidth={340} minWidth={260} className="map-popup">
        <TravelDetails travel={travel} />
      </Popup>
    );
    return (
      <Fragment key={travel.alert_id}>
        <Polyline positions={[from, to]} pathOptions={{ color, weight: 3, dashArray: "8 6", opacity: 0.9 }} />
        {/* đường trong suốt dày hơn để dễ nhấn trúng */}
        <Polyline positions={[from, to]} pathOptions={{ color, weight: 16, opacity: 0.01 }}>
          <Tooltip sticky>Di chuyển bất khả thi — {travel.username} (nhấn để xem chi tiết)</Tooltip>
          {popup}
        </Polyline>
        <CircleMarker center={from} radius={8} pathOptions={{ color, weight: 3, fillColor: "#fff", fillOpacity: 1 }}>
          <Tooltip>Điểm xuất phát — {travel.origin.ip_address}</Tooltip>
          {popup}
        </CircleMarker>
        <CircleMarker center={to} radius={9} pathOptions={{ color: "#fff", weight: 2, fillColor: color, fillOpacity: 1 }}>
          <Tooltip>Điểm đến — {travel.destination.ip_address}</Tooltip>
          {popup}
        </CircleMarker>
      </Fragment>
    );
  });
}

// ------------------------------------------------------------------------------------------------- khung nhìn

// Chỉ tự căn khung khi `token` đổi (lần đầu có dữ liệu, hoặc người dùng bấm "Vừa khung") — các lần cập nhật định kỳ
// không kéo bản đồ về chỗ cũ.
function FitToData({ token, points, travels }) {
  const map = useMap();
  const latest = useRef({ points, travels });
  useEffect(() => {
    latest.current = { points, travels };
  }, [points, travels]);

  useEffect(() => {
    if (!token) return;
    const coords = [
      ...latest.current.points.map((p) => [p.latitude, p.longitude]),
      ...latest.current.travels.flatMap((t) => [
        [t.origin.latitude, t.origin.longitude],
        [t.destination.latitude, t.destination.longitude],
      ]),
    ];
    if (coords.length === 0) return;
    map.fitBounds(L.latLngBounds(coords), { padding: [40, 40], maxZoom: 7 });
  }, [token, map]);

  return null;
}

function Legend({ bands }) {
  const ranges = levelRanges(bands);
  return (
    <div className="map-legend" aria-label="Chú giải">
      {Object.entries(RISK_LEVELS).map(([key, info]) => (
        <div key={key} className="map-legend__item">
          <span className={`map-legend__dot map-legend__dot--${key}`} style={{ background: info.color }} />
          {info.label}
          {ranges[key] && <span className="map-legend__range">{ranges[key]}</span>}
        </div>
      ))}
      <div className="map-legend__item">
        <span className="map-legend__dot" style={{ background: UNKNOWN_LEVEL.color }} />
        {UNKNOWN_LEVEL.label}
      </div>
      <div className="map-legend__item">
        <span className="map-legend__line" />
        Di chuyển bất khả thi
      </div>
      <div className="map-legend__item map-legend__note">Số trên chấm = số lượt cùng khu vực</div>
    </div>
  );
}

// ------------------------------------------------------------------------------------------------- panel

// Bản đồ giám sát đăng nhập: mọi lần thử có vị trí GeoIP hợp lệ (tô màu theo mức rủi ro), gom nhóm khi trùng vị trí, đường
// di chuyển bất khả thi dựng từ hai lần thử thật. Cập nhật mỗi 5 giây và ngay khi có cảnh báo mới qua WebSocket.
export default function MapPanel({ latestAlert }) {
  const [filters, setFilters] = useState(DEFAULT_FILTERS);
  const [searchInput, setSearchInput] = useState("");
  const refreshRef = useRef(null);
  const { data, loading, error } = useLoginMapData(filters, refreshRef);
  const freshIds = useFreshIds(data?.points);
  const [fitToken, setFitToken] = useState(0);
  const fittedOnce = useRef(false);
  const [tileFailed, setTileFailed] = useState(false);
  const tileState = useRef({ loaded: 0, errors: 0 });

  useEffect(() => {
    const timer = setTimeout(() => {
      setFilters((prev) => (prev.search === searchInput ? prev : { ...prev, search: searchInput }));
    }, 400);
    return () => clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    if (latestAlert) refreshRef.current?.();
  }, [latestAlert]);

  const points = useMemo(() => data?.points ?? [], [data]);
  const travels = useMemo(() => data?.travels ?? [], [data]);

  useEffect(() => {
    if (!fittedOnce.current && (points.length > 0 || travels.length > 0)) {
      fittedOnce.current = true;
      setFitToken((t) => t + 1);
    }
  }, [points, travels]);

  const tileHandlers = useMemo(
    () => ({
      tileload: () => {
        tileState.current.loaded += 1;
        if (tileState.current.loaded === 1) setTileFailed(false);
      },
      tileerror: () => {
        tileState.current.errors += 1;
        if (tileState.current.loaded === 0 && tileState.current.errors >= 3) setTileFailed(true);
      },
    }),
    [],
  );

  function updateFilter(key, value) {
    setFilters((prev) => ({ ...prev, [key]: value }));
  }

  const hasFilters = searchInput !== "" || Object.entries(filters).some(([k, v]) => v !== DEFAULT_FILTERS[k]);
  const isEmpty = data && points.length === 0 && travels.length === 0;

  return (
    <section className="dashboard-panel dashboard-panel--map" aria-label="Bản đồ giám sát đăng nhập">
      <h2>Bản đồ giám sát đăng nhập</h2>

      <div className="map-filters">
        <select value={filters.risk_level} onChange={(e) => updateFilter("risk_level", e.target.value)} aria-label="Mức rủi ro">
          <option value="">Mức rủi ro: tất cả</option>
          {Object.entries(RISK_LEVELS).map(([key, info]) => (
            <option key={key} value={key}>
              {info.label}
            </option>
          ))}
        </select>
        <select value={filters.success} onChange={(e) => updateFilter("success", e.target.value)} aria-label="Kết quả đăng nhập">
          <option value="">Kết quả: tất cả</option>
          <option value="true">Thành công</option>
          <option value="false">Thất bại</option>
        </select>
        <select value={filters.hours} onChange={(e) => updateFilter("hours", e.target.value)} aria-label="Khoảng thời gian">
          {TIME_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
        <select value={filters.is_synthetic} onChange={(e) => updateFilter("is_synthetic", e.target.value)} aria-label="Nguồn dữ liệu">
          <option value="">Dữ liệu: tất cả</option>
          <option value="false">Chỉ dữ liệu thật</option>
          <option value="true">Chỉ dữ liệu giả lập</option>
        </select>
        <input
          type="search"
          placeholder="Tìm username hoặc IP..."
          value={searchInput}
          onChange={(e) => setSearchInput(e.target.value)}
          aria-label="Tìm username hoặc IP"
        />
        {hasFilters && (
          <button
            type="button"
            className="map-filters__clear"
            onClick={() => {
              setFilters(DEFAULT_FILTERS);
              setSearchInput("");
            }}
          >
            Xoá lọc
          </button>
        )}
      </div>

      <div className="map-status" aria-live="polite">
        {loading && <span className="spinner" />}
        {data ? (
          <span>
            <strong>{points.length}</strong> lượt trên bản đồ · <strong>{travels.length}</strong> đường di chuyển bất khả thi
            {data.without_location > 0 && <> · {data.without_location} lượt không có vị trí (chỉ hiện trong Log)</>}
            {data.truncated && <> · chỉ hiện {data.limit} lượt mới nhất</>}
            <span className="map-status__time"> · cập nhật {new Date(data.generated_at).toLocaleTimeString("vi-VN")}</span>
          </span>
        ) : (
          !error && <span>Đang tải dữ liệu bản đồ...</span>
        )}
        <button
          type="button"
          className="map-status__fit"
          onClick={() => setFitToken((t) => t + 1)}
          disabled={!data || isEmpty}
          title="Căn khung nhìn vừa mọi điểm đang hiển thị"
        >
          ⤢ Vừa khung
        </button>
      </div>

      <div className="dashboard-panel__body map-panel__body">
        <MapContainer center={DEFAULT_CENTER} zoom={DEFAULT_ZOOM} worldCopyJump style={{ height: "100%", width: "100%" }}>
          <TileLayer
            attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>'
            url="https://tile.openstreetmap.org/{z}/{x}/{y}.png"
            eventHandlers={tileHandlers}
          />
          <ClusterLayer points={points} freshIds={freshIds} />
          <TravelLayer travels={travels} />
          <FitToData token={fitToken} points={points} travels={travels} />
        </MapContainer>

        <Legend bands={data?.action_bands} />

        {!data && loading && !error && (
          <div className="map-overlay">
            <span className="spinner" />
            Đang tải dữ liệu bản đồ...
          </div>
        )}
        {error && !data && <div className="map-overlay map-overlay--error">Không tải được dữ liệu bản đồ ({error}). Đang thử lại...</div>}
        {error && data && <div className="map-banner map-banner--error">⚠ {error} — đang hiển thị dữ liệu của lần cập nhật trước, tự thử lại.</div>}
        {tileFailed && <div className="map-banner map-banner--warn">⚠ Không tải được bản đồ nền OpenStreetMap (kiểm tra kết nối Internet). Các điểm vẫn hiển thị.</div>}
        {isEmpty && !error && (
          <div className="map-overlay map-overlay--empty">
            {hasFilters
              ? "Không có lượt đăng nhập có vị trí nào khớp bộ lọc."
              : "Chưa có lượt đăng nhập nào có vị trí GeoIP hợp lệ trong khoảng thời gian này."}
          </div>
        )}
      </div>
      <p className="map-footnote">Vị trí ước tính từ địa chỉ IP (MaxMind GeoLite2), không phải vị trí GPS của người dùng.</p>
    </section>
  );
}
