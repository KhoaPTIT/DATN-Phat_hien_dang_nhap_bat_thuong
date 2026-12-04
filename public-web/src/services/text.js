// Văn bản do backend sinh (lý do cảnh báo, mô tả luật, thông báo lỗi) có thể chứa gạch dài/gạch trung bình,
// kể cả cảnh báo cũ đã lưu trong CSDL. Chỉ đổi khi hiển thị, không sửa dữ liệu.
export function plainDashes(text) {
  return typeof text === "string" ? text.replace(/[\u2013\u2014]/g, "-") : text;
}
