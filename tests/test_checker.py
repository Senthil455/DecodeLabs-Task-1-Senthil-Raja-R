import pytest
from password_strength.checker import PasswordChecker, PasswordResult, Strength


class TestPasswordChecker:
    def setup_method(self):
        self.checker = PasswordChecker()

    def _check(self, password: str) -> PasswordResult:
        return self.checker.check(password)

    # --- Type / edge cases ---

    def test_empty_string(self):
        result = self._check("")
        assert result.score == 0
        assert result.strength == Strength.WEAK
        assert result.entropy == 0.0

    def test_non_string_raises(self):
        with pytest.raises(TypeError):
            self.checker.check(123)

    def test_whitespace_only(self):
        result = self._check("   ")
        assert result.score == 1
        assert result.strength == Strength.WEAK

    # --- Scoring rules ---

    def test_length_rule(self):
        assert self.checker._check_length("12345678") is True
        assert self.checker._check_length("1234567") is False

    def test_uppercase_rule(self):
        assert self.checker._check_uppercase("Hello") is True
        assert self.checker._check_uppercase("hello") is False

    def test_lowercase_rule(self):
        assert self.checker._check_lowercase("hello") is True
        assert self.checker._check_lowercase("HELLO") is False

    def test_digit_rule(self):
        assert self.checker._check_digit("abc123") is True
        assert self.checker._check_digit("abcdef") is False

    def test_symbol_rule(self):
        assert self.checker._check_symbol("hello!") is True
        assert self.checker._check_symbol("hello") is False

    def test_unicode_is_symbol(self):
        assert self.checker._check_symbol("pässwörd✓") is True

    # --- Strength classification ---

    def test_weak_score(self):
        cases = ["", "a", "Ab", "ABC1"]
        for pwd in cases:
            result = self._check(pwd)
            assert result.strength == Strength.WEAK, f"{pwd!r} should be WEAK"

    def test_medium_score(self):
        cases = [
            "Abcdef12",
            "abc12345",
            "ABCD1234",
        ]
        for pwd in cases:
            result = self._check(pwd)
            assert result.strength == Strength.MEDIUM, f"{pwd!r} should be MEDIUM"

    def test_strong_score(self):
        cases = [
            "Abcd123!",
            "P@ssw0rdX",
            "Str0ng!Pw",
        ]
        for pwd in cases:
            result = self._check(pwd)
            assert result.strength == Strength.STRONG, f"{pwd!r} should be STRONG"

    # --- Entropy ---

    def test_entropy_is_zero_for_empty(self):
        assert self._check("").entropy == 0.0

    def test_entropy_increases_with_complexity(self):
        weak = self._check("aaaaaaa").entropy
        strong = self._check("Abcd!23").entropy
        assert strong > weak

    def test_unicode_entropy_higher_than_ascii(self):
        ascii_symbol = self._check("Abcd!23").entropy
        unicode_symbol = self._check("Abc✓123").entropy
        assert unicode_symbol > ascii_symbol

    def test_unicode_entropy_pool_size(self):
        result = self._check("✓")
        lower_pool = 32
        expected_lower = len("✓") * __import__("math").log2(lower_pool)
        assert result.entropy > expected_lower
        assert result.entropy >= 10.0

    # --- Feedback ---

    def test_no_feedback_for_strong(self):
        result = self._check("Abcd123!")
        assert result.feedback == []

    def test_feedback_for_weak(self):
        result = self._check("hello")
        assert len(result.feedback) >= 2

    def test_feedback_suggests_length_when_short(self):
        result = self._check("Ab1!")
        assert any("short" in f.lower() for f in result.feedback)

    # --- Dataclass invariants ---

    def test_score_bounds(self):
        for pwd in ["", "a", "Abcd123$", "aB1$xYz7!qW"]:
            r = self._check(pwd)
            assert 0 <= r.score <= r.max_score

    def test_entropy_non_negative(self):
        result = self._check("anything")
        assert result.entropy >= 0.0

    # --- Example from the prompt ---

    def test_hello123_yields_medium(self):
        result = self._check("Hello123")
        assert result.strength == Strength.MEDIUM
        assert result.score == 4
