import { useEffect, useRef, useState } from "react";

import { apiClient } from "../services/api";
import { plainDashes } from "../services/text";
import { clearUserSession, fetchSessionUser, loadUserSession, revokeUserSession, saveUserSession } from "../services/userSession";
import "./AuthForm.css";

// verify-otp và resend-otp cần challenge_id kèm challenge_token của phiên vừa qua mật khẩu.

const DEFAULT_RESEND_SECONDS = 60;
const CONNECTION_ERROR = "Không kết nối được tới máy chủ. Vui lòng thử lại sau.";

function serverMessage(data) {
  return typeof data?.message === "string" && data.message ? plainDashes(data.message) : null;
}

function waitSeconds(data) {
  const value = Number(data?.resend_after_seconds);
  return Number.isFinite(value) && value > 0 ? Math.ceil(value) : DEFAULT_RESEND_SECONDS;
}

// Không bao giờ hiện mã OTP, kể cả khi backend chạy chế độ mô phỏng.
function deliveryNotice(data) {
  if (data.otp_delivery_failed) {
    return { text: serverMessage(data) || "Không gửi được mã xác thực. Vui lòng gửi lại mã sau ít phút.", failed: true };
  }
  if (data.otp_sent_to) {
    return { text: `Mã xác thực đã được gửi đến email ${data.otp_sent_to}.`, failed: false };
  }
  const message = serverMessage(data);
  if (!message || data.demo_otp_code) {
    return { text: "Cần xác thực thêm. Mã xác thực đã được gửi tới email đã đăng ký.", failed: false };
  }
  return { text: message, failed: false };
}

function errorMessage(err, fallback) {
  if (!err.response) return CONNECTION_ERROR;
  if (err.response.status >= 500) return serverMessage(err.response.data) || CONNECTION_ERROR;
  return serverMessage(err.response.data) || fallback;
}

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
  const [resendLoading, setResendLoading] = useState(false);

  const [resendUntil, setResendUntil] = useState(0);
  const [loginUntil, setLoginUntil] = useState(0);
  const [now, setNow] = useState(() => Date.now());

  // Chặn hai request OTP chạy cùng lúc và bỏ kết quả của phiên đã huỷ.
  const otpBusy = useRef(false);
  const flowId = useRef(0);

  useEffect(() => {
    if (Math.max(resendUntil, loginUntil) <= now) return undefined;
    const timer = setTimeout(() => setNow(Date.now()), 500);
    return () => clearTimeout(timer);
  }, [resendUntil, loginUntil, now]);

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

  const resendIn = Math.max(0, Math.ceil((resendUntil - now) / 1000));
  const loginIn = Math.max(0, Math.ceil((loginUntil - now) / 1000));

  function startCountdown(setUntil, seconds) {
    const current = Date.now();
    setNow(current);
    setUntil(current + seconds * 1000);
  }

  function applyChallenge(data) {
    const notice = deliveryNotice(data);
    setChallenge({ id: data.challenge_id, token: data.challenge_token, notice: notice.text, failed: notice.failed });
    startCountdown(setResendUntil, waitSeconds(data));
  }

  function resetToCredentials() {
    flowId.current += 1;
    otpBusy.current = false;
    setChallenge(null);
    setOtpCode("");
    setOtpError(null);
    setOtpLoading(false);
    setResendLoading(false);
    setResendUntil(0);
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
    if (loading || loginIn > 0) return;
    setLoading(true);
    setError(null);
    setNotice(null);
    const flow = ++flowId.current;

    try {
      const response = await apiClient.post("/login", { username, password });
      if (flow !== flowId.current) return;
      if (response.data.step_up_required && response.data.challenge_id && response.data.challenge_token) {
        setOtpCode("");
        setOtpError(null);
        applyChallenge(response.data);
      } else if (response.data.success) {
        startSession(response.data);
      } else {
        setError(serverMessage(response.data) || "Đăng nhập thất bại.");
      }
    } catch (err) {
      if (flow !== flowId.current) return;
      if (err.response?.status === 401) {
        setError("Sai tên đăng nhập hoặc mật khẩu.");
      } else if (err.response?.status === 429) {
        startCountdown(setLoginUntil, waitSeconds(err.response.data));
        setError(serverMessage(err.response.data) || "Đã gửi quá nhiều mã xác thực. Vui lòng thử lại sau.");
      } else {
        setError(errorMessage(err, "Đăng nhập thất bại."));
      }
    } finally {
      setLoading(false);
    }
  }

  async function handleVerifyOtp(event) {
    event.preventDefault();
    if (!challenge || otpBusy.current) return;
    otpBusy.current = true;
    setOtpLoading(true);
    setOtpError(null);
    const flow = flowId.current;

    try {
      const response = await apiClient.post("/login/verify-otp", {
        challenge_id: challenge.id,
        challenge_token: challenge.token,
        code: otpCode.trim(),
      });
      if (flow !== flowId.current) return;
      if (response.data.success) {
        resetToCredentials();
        startSession(response.data);
      } else {
        setOtpError(serverMessage(response.data) || "Mã xác thực không đúng hoặc đã hết hạn.");
        setOtpCode("");
      }
    } catch (err) {
      if (flow !== flowId.current) return;
      setOtpError(errorMessage(err, "Mã xác thực không đúng hoặc đã hết hạn."));
    } finally {
      if (flow === flowId.current) {
        otpBusy.current = false;
        setOtpLoading(false);
      }
    }
  }

  async function handleResend() {
    if (!challenge || otpBusy.current || resendIn > 0) return;
    otpBusy.current = true;
    setResendLoading(true);
    setOtpError(null);
    const flow = flowId.current;

    try {
      const response = await apiClient.post("/login/resend-otp", {
        challenge_id: challenge.id,
        challenge_token: challenge.token,
      });
      if (flow !== flowId.current) return;
      if (response.data.step_up_required && response.data.challenge_id && response.data.challenge_token) {
        applyChallenge(response.data);
        setOtpCode("");
      } else {
        setOtpError(serverMessage(response.data) || "Phiên xác thực không còn hiệu lực. Vui lòng đăng nhập lại.");
      }
    } catch (err) {
      if (flow !== flowId.current) return;
      const data = err.response?.data;
      if (err.response?.status === 429) {
        startCountdown(setResendUntil, waitSeconds(data));
        if (data?.challenge_id && data?.challenge_token) {
          setChallenge((current) => current && { ...current, id: data.challenge_id, token: data.challenge_token });
        }
        setOtpError(serverMessage(data) || "Vui lòng chờ trước khi yêu cầu mã mới.");
      } else {
        setOtpError(errorMessage(err, "Không gửi lại được mã xác thực."));
      }
    } finally {
      if (flow === flowId.current) {
        otpBusy.current = false;
        setResendLoading(false);
      }
    }
  }

  const otpPending = otpLoading || resendLoading;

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
                {challenge.notice}
              </p>
            ) : (
              <p className="auth-otp-banner">{challenge.notice}</p>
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

            <button type="submit" disabled={otpPending}>
              {otpLoading ? "Đang xác thực..." : "Xác thực"}
            </button>
            <button type="button" className="auth-secondary" onClick={handleResend} disabled={otpPending || resendIn > 0}>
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

            <button type="submit" disabled={loading || loginIn > 0}>
              {loading ? "Đang đăng nhập..." : loginIn > 0 ? `Đăng nhập (${loginIn} giây)` : "Đăng nhập"}
            </button>
          </form>
        )}
      </div>
    </main>
  );
}
