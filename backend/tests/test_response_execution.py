"""Quyết định khoá tài khoản/IP, sinh và xác thực mã OTP."""

from app.detection.response_execution import OTP_CODE_LENGTH, generate_otp_code, hash_otp_code, lock_kind_and_value, otp_code_matches


def test_lock_targets_the_account_when_it_exists():
    assert lock_kind_and_value(user_id=1, username="alice", ip="1.2.3.4") == ("username", "alice")


def test_lock_targets_the_ip_when_the_account_does_not_exist():
    assert lock_kind_and_value(user_id=None, username="ghost", ip="1.2.3.4") == ("ip", "1.2.3.4")


def test_a_wrong_password_locks_the_source_ip_not_the_victim_account():
    """Sai mật khẩu thì khoá IP nguồn, không khoá tài khoản nạn nhân; trừ dò phân tán và đoán OTP."""
    assert lock_kind_and_value(user_id=1, username="alice", ip="1.2.3.4", password_ok=False) == ("ip", "1.2.3.4")
    assert lock_kind_and_value(user_id=1, username="alice", ip="1.2.3.4", password_ok=False, evidence={"scripted_client", "ml"}) == ("ip", "1.2.3.4")
    assert lock_kind_and_value(user_id=1, username="alice", ip="1.2.3.4", password_ok=False, evidence={"distributed_bruteforce"}) == ("username", "alice")
    assert lock_kind_and_value(user_id=1, username="alice", ip="1.2.3.4", password_ok=False, evidence={"otp_guessing"}) == ("username", "alice")
    assert lock_kind_and_value(user_id=1, username="alice", ip="1.2.3.4", password_ok=True) == ("username", "alice")


def test_generated_otp_code_has_the_right_length_and_is_numeric():
    code = generate_otp_code()
    assert len(code) == OTP_CODE_LENGTH and code.isdigit()


def test_generated_codes_are_not_all_identical():
    codes = {generate_otp_code() for _ in range(20)}
    assert len(codes) > 1  # 20 mã ngẫu nhiên 6 số gần như không thể trùng hết


def test_hash_and_verify_round_trip():
    code = "042857"
    hashed = hash_otp_code(code, 7)
    assert code not in hashed  # không lưu bản rõ
    assert hashed.startswith("hmac-sha256$")
    assert otp_code_matches(code, hashed, 7) is True
    assert otp_code_matches("000000", hashed, 7) is False
    assert otp_code_matches(code, hashed, 8) is False  # mã băm gắn với challenge, không dùng được cho challenge khác
