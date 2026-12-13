import { useEffect, useState } from "react";

import { apiClient } from "../services/api";
import { clearUserSession, fetchSessionUser, loadUserSession, revokeUserSession, saveUserSession } from "../services/userSession";
import "./AuthForm.css";

export default function LoginPage() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);
  const [signedIn, setSignedIn] = useState(null);
  const [checkingSession, setCheckingSession] = useState(() => loadUserSession() !== null);
  const [signingOut, setSigningOut] = useState(false);

  const [challenge, setChallenge] = useState(null);
  const [otpCode, setOtpCode] = useState("");
  const [otpError, setOtpError] = useState(null);
  const [otpLoading, setOtpLoading] = useState(false);
  const [resendIn, setResendIn] = useState(0);
  const [resendLoading, setResendLoading] = useState(false);

  useEffect(() => {
    if (resendIn <= 0) return undefined;
    const timer = setTimeout(() => setResendIn((value) => value - 1), 1000);
    return () => clearTimeout(timer);
  }, [resendIn]);

  useEffect(() => {
    let cancelled = false;

    // Phiên lưu trong tab chỉ được dùng khi máy chủ xác nhận còn hiệu lực.
    async function restoreSession() {
      const stored = loadUserSession();
      if (!stored) {
        setSignedIn(null);
        setCheckingSession(false);
        return;
      }
      try {
        const name = await fetchSessionUser(stored.token);
        if (cancelled) return;
        setSignedIn(name);
        if (!name) clearUserSession();
      } catch (err) {
        if (cancelled) return;
        setSignedIn(null);
        if (err.response?.status === 401) clearUserSession();
      } finally {
        if (!cancelled) setCheckingSession(false);
      }
    }

    function handlePageShow(event) {
      if (event.persisted) restoreSession();
    }

    restoreSession();
    window.addEventListener("pageshow", handlePageShow);
    return () => {
      cancelled = true;
      window.removeEventListener("pageshow", handlePageShow);
    };
  }, []);

  function applyChallenge(data) {
    setChallenge({
      id: data.challenge_id,
      token: data.challenge_token,
      demoCode: data.demo_otp_code,
      message: data.message,
      failed: Boolean(data.otp_delivery_failed),
    });
    setResendIn(data.resend_after_seconds || 0);
  }

  function resetToCredentials() {
    setChallenge(null);
    setOtpCode("");
    setOtpError(null);
    setResendIn(0);
  }

  function startSession(data) {
    if (data.session_token) saveUserSession({ token: data.session_token, username });
    setPassword("");
    setNotice(null);
    setSignedIn(username);
  }

  async function signOut() {
    const stored = loadUserSession();
    setSigningOut(true);
    let revoked = true;
    if (stored) {
      try {
        await revokeUserSession(stored.token);
      } catch {
        revoked = false;
      }
    }
    clearUserSession();
    resetToCredentials();
    setSignedIn(null);
    setPassword("");
    setError(null);
    setNotice(revoked ? "Đã đăng xuất." : "Đã đăng xuất trên trình duyệt này. Không liên hệ được máy chủ, phiên cũ sẽ tự hết hạn.");
    setSigningOut(false);
  }

  async function handleSubmit(event) {
    event.preventDefault();
    setLoading(true);
    setError(null);
    setNotice(null);

    try {
      const response = await apiClient.post("/login", { username, password });
      if (response.data.step_up_required) {
        applyChallenge(response.data);
      } else if (response.data.success) {
        startSession(response.data);
      } else {
        setError(response.data.message || "Đăng nhập thất bại.");
      }
    } catch (err) {
      if (err.response) {
        setError(err.response.data?.message || "Đăng nhập thất bại.");
      } else {
        setError("Không kết nối được tới máy chủ, vui lòng thử lại.");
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
      const response = await apiClient.post("/login/verify-otp", { challenge_id: challenge.id, challenge_token: challenge.token, code: otpCode });
      if (response.data.success) {
        resetToCredentials();
        startSession(response.data);
      } else {
        setOtpError(response.data.message || "Mã xác thực không đúng hoặc đã hết hạn.");
        setOtpCode("");
      }
    } catch (err) {
      setOtpError(err.response?.data?.message || "Không kết nối được tới máy chủ.");
    } finally {
      setOtpLoading(false);
    }
  }

  async function handleResend() {
    setResendLoading(true);
    setOtpError(null);

    try {
      const response = await apiClient.post("/login/resend-otp", { challenge_id: challenge.id, challenge_token: challenge.token });
      if (response.data.step_up_required) {
        applyChallenge(response.data);
        setOtpCode("");
      } else {
        setOtpError(response.data.message || "Phiên xác thực không còn hiệu lực. Vui lòng đăng nhập lại.");
      }
    } catch (err) {
      if (err.response?.data?.resend_after_seconds) setResendIn(err.response.data.resend_after_seconds);
      setOtpError(err.response?.data?.message || "Không kết nối được tới máy chủ.");
    } finally {
      setResendLoading(false);
    }
  }

  return (
    <main className="auth-page">
      <div className="auth-card">
        <h1>{signedIn ? "Tài khoản" : "Đăng nhập"}</h1>

        {checkingSession ? (
          <p className="auth-session-check">Đang kiểm tra phiên đăng nhập...</p>
        ) : signedIn ? (
          <div className="auth-signed-in">
            <p className="auth-success">Đăng nhập thành công.</p>
            <p>
              Tài khoản: <strong>{signedIn}</strong>
            </p>
            <button type="button" className="auth-logout" onClick={signOut} disabled={signingOut}>
              {signingOut ? "Đang đăng xuất..." : "Đăng xuất"}
            </button>
          </div>
        ) : challenge ? (
          <form onSubmit={handleVerifyOtp}>
            {challenge.failed ? (
              <p className="auth-error" role="alert">
                {challenge.message}
              </p>
            ) : challenge.demoCode ? (
              <p className="auth-otp-banner">
                Cần xác thực thêm. Mã OTP demo: <strong>{challenge.demoCode}</strong>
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
            <button type="button" className="auth-secondary" onClick={handleResend} disabled={resendLoading || resendIn > 0}>
              {resendLoading ? "Đang gửi lại mã..." : resendIn > 0 ? `Gửi lại mã (${resendIn} giây)` : "Gửi lại mã"}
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
            {notice && (
              <p className="auth-notice" role="status">
                {notice}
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
