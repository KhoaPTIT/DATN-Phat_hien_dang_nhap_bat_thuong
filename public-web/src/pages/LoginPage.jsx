import { useState } from "react";

import { apiClient } from "../services/api";
import { plainDashes } from "../services/text";
import "./AuthForm.css";

// Đăng nhập của web app mẫu (bản công khai): POST /login, rồi POST /login/verify-otp khi backend yêu cầu xác thực thêm.
// Web app mẫu không có phiên phía máy chủ; "Đăng xuất" đưa giao diện về form đăng nhập.
export default function LoginPage() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [signedIn, setSignedIn] = useState(null); // tên tài khoản sau khi đăng nhập thành công

  const [challenge, setChallenge] = useState(null); // { id, demoCode, message }
  const [otpCode, setOtpCode] = useState("");
  const [otpError, setOtpError] = useState(null);
  const [otpLoading, setOtpLoading] = useState(false);

  function resetToCredentials() {
    setChallenge(null);
    setOtpCode("");
    setOtpError(null);
  }

  function signOut() {
    setSignedIn(null);
    setPassword("");
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const response = await apiClient.post("/login", { username, password });
      if (response.data.step_up_required) {
        // Mã OTP demo chỉ có với tài khoản thử nghiệm được proxy công khai cho phép (GATEWAY_DEMO_OTP_USERS); tài khoản khác chỉ nhận thông báo.
        setChallenge({ id: response.data.challenge_id, demoCode: response.data.demo_otp_code, message: plainDashes(response.data.message) });
      } else if (response.data.success) {
        setSignedIn(username);
      } else {
        setError(plainDashes(response.data.message) || "Đăng nhập thất bại.");
      }
    } catch (err) {
      if (err.response) {
        // Gồm cả trường hợp bị khoá (HTTP 423).
        setError(err.response.status === 401 ? "Sai tên đăng nhập hoặc mật khẩu." : plainDashes(err.response.data?.message) || "Đăng nhập thất bại.");
      } else {
        setError("Không kết nối được tới máy chủ. Vui lòng thử lại sau.");
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleVerifyOtp(event) {
    event.preventDefault();
    setOtpLoading(true);
    setOtpError(null);

    try {
      const response = await apiClient.post("/login/verify-otp", { challenge_id: challenge.id, code: otpCode });
      if (response.data.success) {
        setChallenge(null);
        setSignedIn(username);
      } else {
        setOtpError(plainDashes(response.data.message) || "Mã xác thực không đúng hoặc đã hết hạn.");
        setOtpCode("");
      }
    } catch (err) {
      setOtpError(plainDashes(err.response?.data?.message) || "Không kết nối được tới máy chủ.");
    } finally {
      setOtpLoading(false);
    }
  }

  return (
    <main className="auth-page">
      <div className="auth-card">
        <h1>{signedIn ? "Tài khoản" : "Đăng nhập"}</h1>

        {signedIn ? (
          <div className="auth-signed-in">
            <p className="auth-success">Đăng nhập thành công.</p>
            <p>
              Tài khoản: <strong>{signedIn}</strong>
            </p>
            <button type="button" className="auth-secondary auth-logout" onClick={signOut}>
              Đăng xuất
            </button>
          </div>
        ) : challenge ? (
          <form onSubmit={handleVerifyOtp}>
            {challenge.demoCode ? (
              <p className="auth-otp-banner">
                Cần xác thực thêm. Mã OTP demo (tài khoản thử nghiệm): <strong>{challenge.demoCode}</strong>
              </p>
            ) : (
              <p className="auth-otp-banner">{challenge.message || "Cần xác thực thêm, mã đã gửi tới kênh đã đăng ký."}</p>
            )}
            <div className="auth-field">
              <label htmlFor="otp">Mã xác thực (6 số)</label>
              <input
                id="otp"
                name="otp"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={12}
                value={otpCode}
                onChange={(event) => setOtpCode(event.target.value)}
                autoFocus
                required
              />
            </div>

            {otpError && (
              <p className="auth-error" role="alert">
                {otpError}
              </p>
            )}

            <button type="submit" disabled={otpLoading}>
              {otpLoading ? "Đang xác thực..." : "Xác thực"}
            </button>
            <button type="button" className="auth-secondary" onClick={resetToCredentials}>
              Huỷ, đăng nhập lại
            </button>
          </form>
        ) : (
          <form onSubmit={handleSubmit}>
            <div className="auth-field">
              <label htmlFor="username">Tên đăng nhập</label>
              <input
                id="username"
                name="username"
                autoComplete="username"
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                required
              />
            </div>
            <div className="auth-field">
              <label htmlFor="password">Mật khẩu</label>
              <input
                id="password"
                name="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                required
              />
            </div>

            {error && (
              <p className="auth-error" role="alert">
                {error}
              </p>
            )}

            <button type="submit" disabled={loading}>
              {loading ? "Đang đăng nhập..." : "Đăng nhập"}
            </button>
          </form>
        )}
      </div>
    </main>
  );
}
