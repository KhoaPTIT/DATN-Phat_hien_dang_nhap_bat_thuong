import { useEffect, useRef, useState } from "react";

import { apiClient } from "../services/api";
import { plainDashes } from "../services/text";
import "./AuthForm.css";

// Form đăng nhập của web app mẫu. Web app mẫu không có trang nào phía sau, nên kết quả hiện ngay trên form.
// POST /login: step_up_required=true nghĩa là mật khẩu đúng nhưng phải nhập thêm mã OTP gửi qua email.
// POST /login/verify-otp và /login/resend-otp đều cần challenge_id kèm challenge_token của phiên vừa qua mật khẩu.
// HTTP 423: tài khoản hoặc IP đang bị khoá. HTTP 429: gửi mã quá nhanh/quá nhiều, chờ theo resend_after_seconds.

const DEFAULT_RESEND_SECONDS = 60;
const CONNECTION_ERROR = "Không kết nối được tới máy chủ. Vui lòng thử lại sau.";

function serverMessage(data) {
  return typeof data?.message === "string" && data.message ? plainDashes(data.message) : null;
}

function waitSeconds(data) {
  const value = Number(data?.resend_after_seconds);
  return Number.isFinite(value) && value > 0 ? Math.ceil(value) : DEFAULT_RESEND_SECONDS;
}

// Thông báo về việc gửi mã. Không bao giờ hiện mã OTP, kể cả khi backend chạy chế độ gửi mô phỏng.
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
  const [success, setSuccess] = useState(false);

  // Bước nhập OTP (chỉ dùng khi step_up_required=true).
  const [challenge, setChallenge] = useState(null); // { id, token, notice, failed }
  const [otpCode, setOtpCode] = useState("");
  const [otpError, setOtpError] = useState(null);
  const [otpLoading, setOtpLoading] = useState(false);
  const [resendLoading, setResendLoading] = useState(false);

  // Thời điểm (ms) được gửi lại mã / được đăng nhập lại sau HTTP 429, và đồng hồ để đếm ngược.
  const [resendUntil, setResendUntil] = useState(0);
  const [loginUntil, setLoginUntil] = useState(0);
  const [now, setNow] = useState(() => Date.now());

  // Chặn hai request OTP chạy cùng lúc (xác thực và gửi lại), và bỏ kết quả của phiên đã huỷ.
  const otpBusy = useRef(false);
  const flowId = useRef(0);

  useEffect(() => {
    if (Math.max(resendUntil, loginUntil) <= now) return undefined;
    const timer = setTimeout(() => setNow(Date.now()), 500);
    return () => clearTimeout(timer);
  }, [resendUntil, loginUntil, now]);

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

  async function handleSubmit(event) {
    event.preventDefault();
    if (loading || loginIn > 0) return;
    setLoading(true);
    setError(null);
    setSuccess(false);
    const flow = ++flowId.current;

    try {
      const response = await apiClient.post("/login", { username, password });
      if (flow !== flowId.current) return;
      if (response.data.step_up_required && response.data.challenge_id && response.data.challenge_token) {
        setOtpCode("");
        setOtpError(null);
        applyChallenge(response.data);
      } else if (response.data.success) {
        setSuccess(true);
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
        // Gồm cả trường hợp bị khoá (HTTP 423).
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
        setSuccess(true);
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
        <h1>Đăng nhập</h1>

        {challenge ? (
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
            {success && <p className="auth-success">Đăng nhập thành công.</p>}

            <button type="submit" disabled={loading || loginIn > 0}>
              {loading ? "Đang đăng nhập..." : loginIn > 0 ? `Đăng nhập (${loginIn} giây)` : "Đăng nhập"}
            </button>
          </form>
        )}
      </div>
    </main>
  );
}
