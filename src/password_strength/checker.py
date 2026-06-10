import math
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import List


class Strength(Enum):
    WEAK = "Weak"
    MEDIUM = "Medium"
    STRONG = "Strong"


@dataclass
class PasswordResult:
    score: int
    max_score: int
    strength: Strength
    entropy: float
    feedback: List[str] = field(default_factory=list)


class PasswordChecker:
    MIN_LENGTH = 8

    def __init__(self):
        self._rules = [
            ("length", self._check_length),
            ("uppercase", self._check_uppercase),
            ("lowercase", self._check_lowercase),
            ("digit", self._check_digit),
            ("symbol", self._check_symbol),
        ]

    def check(self, password: str) -> PasswordResult:
        if not isinstance(password, str):
            raise TypeError("Password must be a string")

        score = sum(1 for _, check in self._rules if check(password))
        entropy = self._calculate_entropy(password)
        strength = self._classify(score)

        feedback = []
        if strength != Strength.STRONG:
            feedback = self._suggest_improvements(password)

        return PasswordResult(
            score=score,
            max_score=len(self._rules),
            strength=strength,
            entropy=entropy,
            feedback=feedback,
        )

    def _check_length(self, password: str) -> bool:
        return len(password) >= self.MIN_LENGTH

    def _check_uppercase(self, password: str) -> bool:
        return bool(re.search(r"[A-Z]", password))

    def _check_lowercase(self, password: str) -> bool:
        return bool(re.search(r"[a-z]", password))

    def _check_digit(self, password: str) -> bool:
        return bool(re.search(r"\d", password))

    def _check_symbol(self, password: str) -> bool:
        special = re.compile(r"[^a-zA-Z0-9]")
        return bool(special.search(password))

    UNICODE_POOL = 150000

    def _calculate_entropy(self, password: str) -> float:
        pool = 0
        if re.search(r"[a-z]", password):
            pool += 26
        if re.search(r"[A-Z]", password):
            pool += 26
        if re.search(r"\d", password):
            pool += 10

        if re.search(r"[^a-zA-Z0-9]", password):
            if re.search(r"[^\x00-\x7F]", password):
                pool += self.UNICODE_POOL
            else:
                pool += 32

        if pool == 0:
            return 0.0
        return round(len(password) * math.log2(pool), 2)

    def _classify(self, score: int) -> Strength:
        if score <= 2:
            return Strength.WEAK
        if score <= 4:
            return Strength.MEDIUM
        return Strength.STRONG

    def _suggest_improvements(self, password: str) -> List[str]:
        suggestions = []
        if not self._check_length(password):
            suggestions.append(
                f"Password is too short ({len(password)} chars). "
                f"Minimum is {self.MIN_LENGTH}."
            )
        if not self._check_uppercase(password):
            suggestions.append("Include at least one uppercase letter (A-Z).")
        if not self._check_lowercase(password):
            suggestions.append("Include at least one lowercase letter (a-z).")
        if not self._check_digit(password):
            suggestions.append("Include at least one digit (0-9).")
        if not self._check_symbol(password):
            suggestions.append("Include at least one special character (!@#$%^&* or Unicode).")
        return suggestions
