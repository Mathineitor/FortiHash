"""
Liveness detection multi-canal.

5 detectores independientes:
  1. Blink (EAR)            — fotos no parpadean
  2. Head pose variation    — fotos no giran
  3. Texture (LBP)          — papel tiene patrones planos
  4. Moiré / screen pattern — pantallas dejan patrón en FFT
  5. Depth / parallax       — videos planos no tienen paralaje

Score agregado ∈ [0, 1]. Pasa si ≥ 0.6 y no hay señal crítica.
"""
from __future__ import annotations

import json
import logging
import math
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque

import cv2
import numpy as np

logger = logging.getLogger("FortiHashAudit")

# Umbral de aprobación y evidencia temporal mínima (Fase 1 — Paso 2).
LIVENESS_PASS_SCORE = 0.6
REQUIRED_CONSECUTIVE_VARIATION_FRAMES = 2
# Micro-movimiento por frame (distancia euclidiana entre poses consecutivas,
# en grados): por debajo de esto el frame se considera "quieto".
MICRO_MOVEMENT_DEG_PER_FRAME = 0.5


# ================================================================
# 1) Blink (Eye Aspect Ratio aproximado)
# ================================================================
def eye_aspect_ratio(landmarks: np.ndarray) -> float:
    if landmarks.shape != (5, 2):
        return 0.3
    left_eye, right_eye, nose, mouth_l, mouth_r = landmarks
    face_w = abs(right_eye[0] - left_eye[0]) + 1e-6
    eye_y = (left_eye[1] + right_eye[1]) / 2
    mouth_y = (mouth_l[1] + mouth_r[1]) / 2
    return float(abs(mouth_y - eye_y) / face_w)


@dataclass
class BlinkDetector:
    threshold: float = 0.18
    min_interval_s: float = 0.2
    _last_blink: float = 0.0
    _was_closed: bool = False
    blink_count: int = 0

    def update(self, landmarks: np.ndarray, ts: float | None = None) -> bool:
        ts = ts or time.time()
        ear = eye_aspect_ratio(landmarks)
        closed = ear < self.threshold
        if closed:
            self._was_closed = True
        elif self._was_closed and (ts - self._last_blink) > self.min_interval_s:
            self.blink_count += 1
            self._last_blink = ts
            self._was_closed = False
            return True
        return False


# ================================================================
# 2) Head pose variation
# ================================================================
@dataclass
class HeadMovementDetector:
    poses: Deque[tuple[float, float, float]] = field(default_factory=deque)
    maxlen: int = 30

    def update(self, pose: tuple[float, float, float]) -> None:
        self.poses.append(pose)
        while len(self.poses) > self.maxlen:
            self.poses.popleft()

    def total_movement(self) -> float:
        if len(self.poses) < 2:
            return 0.0
        total = 0.0
        for a, b in zip(list(self.poses), list(self.poses)[1:]):
            total += math.sqrt(sum((bi - ai) ** 2 for ai, bi in zip(a, b)))
        return total


# ================================================================
# 3) Texture (LBP)
# ================================================================
def lbp_histogram(image_gray: np.ndarray) -> np.ndarray:
    h, w = image_gray.shape
    lbp = np.zeros_like(image_gray, dtype=np.uint8)
    for i in range(1, h - 1):
        for j in range(1, w - 1):
            center = image_gray[i, j]
            code = 0
            neighbors = [
                image_gray[i - 1, j - 1], image_gray[i - 1, j],
                image_gray[i - 1, j + 1], image_gray[i, j + 1],
                image_gray[i + 1, j + 1], image_gray[i + 1, j],
                image_gray[i + 1, j - 1], image_gray[i, j - 1],
            ]
            for k, n in enumerate(neighbors):
                if n >= center:
                    code |= (1 << k)
            lbp[i, j] = code
    hist, _ = np.histogram(lbp.ravel(), bins=256, range=(0, 256))
    hist = hist.astype(np.float32)
    hist /= (hist.sum() + 1e-9)
    return hist


def texture_realism_score(image_gray: np.ndarray) -> float:
    if image_gray.size == 0:
        return 0.0
    hist = lbp_histogram(image_gray)
    nz = hist[hist > 0]
    entropy = -float((nz * np.log2(nz + 1e-12)).sum())
    entropy_norm = entropy / 8.0
    variance = float(image_gray.var()) / (255.0 ** 2)
    return float(0.6 * entropy_norm + 0.4 * min(1.0, variance * 50))


# ================================================================
# 4) Moiré / screen pattern
# ================================================================
def moire_score(image_gray: np.ndarray) -> float:
    if image_gray.size == 0 or min(image_gray.shape) < 32:
        return 0.0
    img = cv2.resize(image_gray, (128, 128))
    f = np.fft.fft2(img.astype(np.float32))
    fshift = np.fft.fftshift(f)
    magnitude = 20 * np.log(np.abs(fshift) + 1e-9)
    cy, cx = 64, 64
    mask = np.ones_like(magnitude, dtype=bool)
    mask[cy - 5:cy + 5, cx - 5:cx + 5] = False
    # Aumentamos a 4*std para que solo los patrones periódicos fuertes (pantallas)
    # destaquen sobre el ruido de fondo de una webcam normal.
    peaks = (magnitude[mask] > magnitude.mean() + 4 * magnitude.std()).sum()
    return float(min(1.0, peaks / 50.0))


# ================================================================
# 5) Depth / parallax
# ================================================================
def depth_variance_score(prev: np.ndarray, curr: np.ndarray) -> float:
    if prev is None or curr is None or prev.shape != curr.shape:
        return 0.0
    diff = curr.astype(np.float32) - prev.astype(np.float32)
    var = float(diff.var())
    return float(min(1.0, var / 5000.0))


# ================================================================
# Aggregator
# ================================================================
@dataclass
class LivenessResult:
    passed: bool
    score: float
    reasons: list
    details: dict


class LivenessDetector:
    MIN_BLINKS = 1
    MIN_HEAD_MOVEMENT_DEG = 5.0
    MIN_TEXTURE_SCORE = 0.50
    MIN_DEPTH_VARIANCE = 0.0010

    def __init__(self) -> None:
        self._blinks = BlinkDetector()
        self._head = HeadMovementDetector()
        self._texture: list[float] = []
        self._moire: list[float] = []
        self._depth: list[float] = []
        self._prev_aligned: np.ndarray | None = None
        self._frame_count = 0
        # Consecutive frames with natural variation (blink OR micro-movement)
        self._consecutive_variation_frames: int = 0
        # Track last pose delta for micro-movement detection
        self._last_pose: tuple[float, float, float] | None = None

    def process_frame(
        self,
        image_bgr: np.ndarray,
        landmarks: np.ndarray,
        pose: tuple[float, float, float],
    ) -> None:
        self._frame_count += 1
        blink_returned = self._blinks.update(landmarks)
        self._head.update(pose)
        gray = cv2.cvtColor(image_bgr, cv2.COLOR_BGR2GRAY)
        self._texture.append(texture_realism_score(gray))
        self._moire.append(moire_score(gray))
        h, w = gray.shape
        cx, cy = w // 2, h // 2
        size = min(w, h) // 2
        face = gray[max(0, cy - size // 2):cy + size // 2,
                    max(0, cx - size // 2):cx + size // 2]
        # Detect micro-movement: if we have a prior pose, compute euclidean delta
        micro_movement_this_frame = False
        if self._last_pose is not None:
            delta = math.sqrt(
                sum((pi - li) ** 2 for pi, li in zip(pose, self._last_pose))
            )
            if delta >= MICRO_MOVEMENT_DEG_PER_FRAME:
                micro_movement_this_frame = True
        self._last_pose = pose

        # Track consecutive variation: a frame is "ok" if blink OR micro-movement detected
        has_variation = blink_returned or micro_movement_this_frame
        if has_variation:
            self._consecutive_variation_frames += 1
        else:
            # Reset streak if no variation in this frame
            self._consecutive_variation_frames = 0

        if self._prev_aligned is not None and face.shape == self._prev_aligned.shape:
            self._depth.append(depth_variance_score(self._prev_aligned, face))
        self._prev_aligned = face.copy()

    def finalize(self) -> LivenessResult:
        reasons: list[str] = []
        details: dict = {}
        blinks = self._blinks.blink_count
        details["blinks"] = blinks
        if blinks < self.MIN_BLINKS:
            reasons.append(f"insufficient_blinks:{blinks}<{self.MIN_BLINKS}")

        movement = self._head.total_movement()
        details["head_movement_deg"] = round(movement, 2)
        if movement < self.MIN_HEAD_MOVEMENT_DEG:
            reasons.append(f"insufficient_head_movement:{movement:.1f}°")

        tex = float(np.mean(self._texture)) if self._texture else 0.0
        details["texture_score"] = round(tex, 3)
        if tex < self.MIN_TEXTURE_SCORE:
            reasons.append(f"low_texture_score:{tex:.2f}")

        moire = float(np.mean(self._moire)) if self._moire else 0.0
        details["moire_score"] = round(moire, 3)
        # Umbral elevado (0.7) considerando que moire_score ahora usa 4*std
        # y divisiones por 50, para evitar falsos positivos con webcams normales.
        if moire > 0.7:
            reasons.append(f"screen_pattern_detected:{moire:.2f}")

        depth = float(np.mean(self._depth)) if self._depth else 0.0
        details["depth_variance"] = round(depth, 5)
        if depth < self.MIN_DEPTH_VARIANCE and self._frame_count > 5:
            reasons.append(f"flat_image_no_parallax:{depth:.5f}")

        # Liveness score computation (weights unchanged)
        score = 0.0
        score += 0.30 * min(1.0, blinks / max(1, self.MIN_BLINKS))
        score += 0.25 * min(1.0, movement / max(1.0, self.MIN_HEAD_MOVEMENT_DEG))
        score += 0.20 * tex
        score += 0.15 * (1.0 - moire)
        score += 0.10 * min(1.0, depth / max(1e-6, self.MIN_DEPTH_VARIANCE))
        score = round(score, 4)
        details["aggregate"] = score

        # Critical reasons that override the score check
        critical = [r for r in reasons if "screen_pattern" in r or "flat_image" in r]

        # Real pass condition: score >= threshold, no critical, and sufficient variation frames
        streak_sufficient = self._consecutive_variation_frames >= REQUIRED_CONSECUTIVE_VARIATION_FRAMES
        passed = (score >= LIVENESS_PASS_SCORE) and (not critical) and streak_sufficient

        if not passed:
            # Add reason if streak insufficient
            if not streak_sufficient:
                reasons.append(
                    f"insufficient_consecutive_variation_frames:"
                    f"{self._consecutive_variation_frames}<{REQUIRED_CONSECUTIVE_VARIATION_FRAMES}"
                )
            # Emit CRITICAL severity security event on liveness failure
            logger.log(
                logging.CRITICAL,
                json.dumps(
                    {
                        "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "event": {
                            "category": "liveness",
                            "action": "evaluate",
                            "outcome": "fail",
                            "severity": "HIGH",
                            "score": score,
                            "reasons": reasons,
                            "consecutive_variation_frames": self._consecutive_variation_frames,
                        },
                        "source": {"ip": "unknown"},
                    }
                ),
            )

        details["consecutive_variation_frames"] = self._consecutive_variation_frames
        return LivenessResult(
            passed=passed, score=score, reasons=reasons, details=details
        )