"""
Motor biométrico: InsightFace (RetinaFace + ArcFace) con lazy import.

Por qué lazy import:
  - Tu FortiHash actual NO requiere InsightFace. No debe romperse.
  - Solo se carga cuando se llama a get_instance().
  - Si InsightFace no está instalado → falla con mensaje claro.
"""
from __future__ import annotations

import math
import threading
from dataclasses import dataclass

import numpy as np

EMBEDDING_DIM = 512
COSINE_THRESHOLD = 0.62


@dataclass
class FaceDetection:
    bbox: tuple
    confidence: float
    landmarks: np.ndarray
    aligned_face: np.ndarray
    pose_angles: tuple[float, float, float]


@dataclass
class BiometricMatch:
    matched: bool
    best_score: float
    matched_embedding_id: str | None
    threshold: float


class BiometricEngine:
    """Wrapper sobre InsightFace. CPU-only, offline."""

    _instance = None
    _lock = threading.Lock()

    def __init__(self) -> None:
        try:
            from insightface.app import FaceAnalysis
        except ImportError as e:
            raise RuntimeError(
                "insightface no está instalado. Ejecuta: pip install insightface onnxruntime"
            ) from e
        self._app = FaceAnalysis(
            name="buffalo_l",
            providers=["CPUExecutionProvider"],
            allowed_modules=["detection", "recognition"],
        )
        self._app.prepare(ctx_id=0, det_size=(640, 640))

    @classmethod
    def get_instance(cls) -> "BiometricEngine":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def detect(self, image_bgr: np.ndarray) -> list[FaceDetection]:
        if image_bgr is None or image_bgr.size == 0:
            return []
        faces = self._app.get(image_bgr)
        result = []
        for f in faces:
            landmarks = np.array(f.kps, dtype=np.float32)
            aligned = self._align(image_bgr, landmarks) if hasattr(f, "kps") else \
                      np.zeros((112, 112, 3), dtype=np.uint8)
            pose = self._estimate_pose(landmarks)
            result.append(FaceDetection(
                bbox=tuple(float(x) for x in f.bbox),
                confidence=float(f.det_score),
                landmarks=landmarks,
                aligned_face=aligned,
                pose_angles=pose,
            ))
        return result

    def get_embedding(self, image_bgr: np.ndarray) -> np.ndarray | None:
        faces = self._app.get(image_bgr)
        if not faces:
            return None
        target = max(faces, key=lambda f: f.det_score)
        emb = target.normed_embedding
        if emb is None:
            return None
        arr = np.asarray(emb, dtype=np.float32)
        if arr.shape != (EMBEDDING_DIM,):
            return None
        return arr

    def cosine_similarity(self, a: np.ndarray, b: np.ndarray) -> float:
        return float(np.dot(a, b) / ((np.linalg.norm(a) * np.linalg.norm(b)) + 1e-9))

    def match(
        self,
        query: np.ndarray,
        candidates: list[tuple[str, np.ndarray]],
        threshold: float = COSINE_THRESHOLD,
    ) -> BiometricMatch:
        best_id, best_score = None, -1.0
        for cid, emb in candidates:
            s = self.cosine_similarity(query, emb)
            if s > best_score:
                best_score, best_id = s, cid
        return BiometricMatch(
            matched=best_score >= threshold,
            best_score=best_score,
            matched_embedding_id=best_id if best_score >= threshold else None,
            threshold=threshold,
        )

    def _align(self, image_bgr: np.ndarray, landmarks: np.ndarray) -> np.ndarray:
        import cv2
        dst = np.array([
            [38.2946, 51.6963], [73.5318, 51.5014],
            [56.0252, 71.7366], [41.5493, 92.3655], [70.7299, 92.2041],
        ], dtype=np.float32)
        try:
            M, _ = cv2.estimateAffinePartial2D(landmarks.astype(np.float32), dst)
            if M is None:
                return cv2.resize(image_bgr, (112, 112))
            return cv2.warpAffine(image_bgr, M, (112, 112))
        except Exception:
            return cv2.resize(image_bgr, (112, 112))

    def _estimate_pose(self, landmarks: np.ndarray) -> tuple[float, float, float]:
        if landmarks.shape != (5, 2):
            return (0.0, 0.0, 0.0)
        left_eye, right_eye, nose, mouth_l, mouth_r = landmarks
        eye_center_x = (left_eye[0] + right_eye[0]) / 2
        yaw = math.degrees(math.atan2(nose[0] - eye_center_x, 50.0))
        roll = math.degrees(math.atan2(
            right_eye[1] - left_eye[1], right_eye[0] - left_eye[0]))
        pitch = math.degrees(math.atan2(
            (mouth_l[1] + mouth_r[1]) / 2 - nose[1], 30.0))
        return (pitch, yaw, roll)