// Văn bản backend sinh có thể chứa gạch dài nên chỉ đổi khi hiển thị, không sửa dữ liệu.
export function plainDashes(text) {
  return typeof text === "string" ? text.replace(/[\u2013\u2014]/g, "-") : text;
}
