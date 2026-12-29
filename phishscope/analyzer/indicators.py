"""Modelo común de hallazgos y puntuación de riesgo."""

from __future__ import annotations

from dataclasses import dataclass

# Umbrales de la puntuación global (0-100).
_LEVELS = ((75, "Crítico"), (50, "Alto"), (25, "Medio"), (0, "Bajo"))


def score_to_level(score: int) -> str:
    """Convierte una puntuación 0-100 en un nivel cualitativo de riesgo."""
    for threshold, name in _LEVELS:
        if score >= threshold:
            return name
    return "Bajo"


@dataclass
class Finding:
    """Un indicador individual detectado durante el análisis."""

    code: str
    title: str
    detail: str = ""
    points: int = 0
    category: str = "general"

    @property
    def severity(self) -> str:
        """Severidad cualitativa derivada de los puntos del hallazgo."""
        if self.points >= 20:
            return "alta"
        if self.points >= 10:
            return "media"
        if self.points > 0:
            return "baja"
        return "info"


def total_score(findings) -> int:
    """Suma los puntos de los hallazgos, con un máximo de 100."""
    return min(100, sum(f.points for f in findings if f.points > 0))
