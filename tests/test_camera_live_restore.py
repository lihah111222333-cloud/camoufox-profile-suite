#!/usr/bin/env python3
"""Unit and real-model gate tests for camera/live/restore.py (CodeFormer 512x512 integration)."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import unittest

import cv2
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from camera.live.eval_quality import compute_face_gradient_p95
from camera.live.interp import (
    CANVAS_SIZE,
    InterpConfig,
    ROIFlowInterpolator,
    blend_swapped_face_512,
)
from camera.live.models import ArcFaceEncoder, INSwapper, SCRFDDetector, estimate_norm
from camera.live.restore import (
    CODEFORMER_SIZE,
    CodeFormerRestorer,
    ContextKeyframeWorker,
    FFHQ_DST_512,
    _compose_affine,
    estimate_ffhq_norm,
    file_sha256,
)


class RestoreUnitsTest(unittest.TestCase):
    def test_ffhq_similarity_and_affine_composition_roundtrip(self) -> None:
        kps = np.array(
            [[590.0, 320.0], [690.0, 320.0], [640.0, 370.0], [600.0, 430.0], [680.0, 430.0]],
            dtype=np.float32,
        )
        M_ffhq = estimate_ffhq_norm(kps)
        IM_ffhq = cv2.invertAffineTransform(M_ffhq)
        M_512 = estimate_norm(kps, CANVAS_SIZE)
        IM_512 = cv2.invertAffineTransform(M_512)

        M_arc_to_ffhq = _compose_affine(M_ffhq, IM_512)
        M_ffhq_to_arc = _compose_affine(M_512, IM_ffhq)
        identity = _compose_affine(M_ffhq_to_arc, M_arc_to_ffhq)
        np.testing.assert_allclose(
            identity, np.array([[1.0, 0.0, 0.0], [0.0, 1.0, 0.0]], dtype=np.float32), atol=1e-4
        )

        kps_h = np.hstack([kps, np.ones((5, 1), dtype=np.float32)])
        mapped = kps_h @ M_ffhq.T
        self.assertLess(float(np.mean(np.linalg.norm(mapped - FFHQ_DST_512, axis=1))), 15.0)

    def test_file_sha256_matches_known_bytes(self) -> None:
        tmp = Path("/tmp/test_restore_sha256.bin")
        tmp.write_bytes(b"codeformer-test")
        try:
            digest = file_sha256(tmp)
            self.assertEqual(len(digest), 64)
            self.assertEqual(digest, file_sha256(str(tmp)))
        finally:
            tmp.unlink(missing_ok=True)

    def test_context_keyframe_worker_invokes_restorer_with_frame_context(self) -> None:
        seen_calls: list[dict[str, object]] = []

        class _StubRestorer:
            fidelity_w = 0.85

            def restore_swapped_face(
                self,
                swapped_128: np.ndarray,
                *,
                frame_bgr=None,
                kps=None,
                M_512=None,
                w=None,
                alpha=None,
            ) -> tuple[np.ndarray, float]:
                seen_calls.append(
                    {
                        "sw_shape": swapped_128.shape,
                        "has_frame": frame_bgr is not None,
                        "has_kps": kps is not None,
                        "has_M": M_512 is not None,
                    }
                )
                return cv2.resize(swapped_128, (CANVAS_SIZE, CANVAS_SIZE), interpolation=cv2.INTER_CUBIC), 2.5

        interp = ROIFlowInterpolator(InterpConfig(base_stride=3))
        worker = ContextKeyframeWorker(
            interp,
            lambda al128: (al128.copy(), 1.0),
            restorer=_StubRestorer(),  # type: ignore[arg-type]
        )
        try:
            frame = np.full((720, 1280, 3), 120, dtype=np.uint8)
            kps = np.array(
                [[590.0, 320.0], [690.0, 320.0], [640.0, 370.0], [600.0, 430.0], [680.0, 430.0]],
                dtype=np.float32,
            )
            M_512 = estimate_norm(kps, CANVAS_SIZE)
            snap, timings = worker.run_sync(frame, kps, M_512, 1, 1000)
            self.assertEqual(snap.face_512.shape, (CANVAS_SIZE, CANVAS_SIZE, 3))
            self.assertEqual(len(seen_calls), 1)
            self.assertEqual(
                seen_calls[0],
                {"sw_shape": (128, 128, 3), "has_frame": True, "has_kps": True, "has_M": True},
            )
            self.assertAlmostEqual(timings["restore"], 2.5, places=3)
            self.assertTrue(snap.meta.get("restored"))
            self.assertAlmostEqual(float(snap.meta.get("restore_w", 0.0)), 0.85, places=3)
        finally:
            worker.close()
            interp.close()


@unittest.skipUnless(
    os.path.isfile(os.path.expanduser("~/faceswap/models/codeformer_fp16.onnx"))
    and os.path.getsize(os.path.expanduser("~/faceswap/models/codeformer_fp16.onnx")) > 100_000_000
    and os.path.isfile("/Users/mima0000/Downloads/face.jpg")
    and os.path.isfile(str(REPO_ROOT / "camera/browser_camera/out/browser_capture_final.jpg")),
    "Complete CodeFormer ONNX and local M5 Pro test assets required",
)
class RestoreRealModelGateTest(unittest.TestCase):
    def test_codeformer_hits_gradient_and_identity_gates(self) -> None:
        models = Path(os.path.expanduser("~/faceswap/models"))
        cache = os.path.expanduser("~/faceswap/coreml_cache")
        det = SCRFDDetector(str(models / "det_10g.onnx"), provider="cpu", input_size=(640, 640))
        arc = ArcFaceEncoder(str(models / "w600k_r50.onnx"), provider="cpu")
        swp = INSwapper(str(models / "inswapper_128_fp16.onnx"), provider="coreml_gpu", cache_dir=cache)
        restorer = CodeFormerRestorer(
            str(models / "codeformer_fp16.onnx"),
            fidelity_w=0.85,
            align_mode="ffhq",
            detail_sigma=2.5,
            detail_gain=1.50,
            provider="coreml",
            cache_dir=cache,
        )
        self.assertTrue(restorer.has_w_input)

        src_img = cv2.imread("/Users/mima0000/Downloads/face.jpg")
        src_face = det.detect_largest(src_img)
        self.assertIsNotNone(src_face)
        src_emb = arc.embed(src_img, src_face.kps)
        latent = swp.prepare_latent(src_emb)

        orig = cv2.imread(str(REPO_ROOT / "camera/browser_camera/out/browser_capture_final.jpg"))
        orig_face = det.detect_largest(orig)
        self.assertIsNotNone(orig_face)
        M_512 = estimate_norm(orig_face.kps, CANVAS_SIZE)
        M_128 = M_512 * (128.0 / float(CANVAS_SIZE))
        al128 = cv2.warpAffine(orig, M_128, (128, 128), borderValue=0.0)
        sw128 = swp.swap_aligned(al128, latent)

        bic_512 = cv2.resize(sw128, (CODEFORMER_SIZE, CODEFORMER_SIZE), interpolation=cv2.INTER_CUBIC)
        base_comp = blend_swapped_face_512(orig, bic_512, M_512, hf_weight=0.20, hf_sigma=2.0, in_place=False)
        base_face = det.detect_largest(base_comp)
        self.assertIsNotNone(base_face)
        base_cos = float(np.dot(arc.embed(base_comp, base_face.kps), src_emb))
        base_grad = compute_face_gradient_p95(base_comp)

        rest_512, ms = restorer.restore_swapped_face(
            sw128, frame_bgr=orig, kps=orig_face.kps, M_512=M_512
        )
        self.assertEqual(rest_512.shape, (CODEFORMER_SIZE, CODEFORMER_SIZE, 3))
        self.assertEqual(restorer.fallback_count, 0)
        self.assertGreater(ms, 0.0)

        rest_comp = blend_swapped_face_512(orig, rest_512, M_512, hf_weight=0.20, hf_sigma=2.0, in_place=False)
        rest_face = det.detect_largest(rest_comp)
        self.assertIsNotNone(rest_face)
        rest_cos = float(np.dot(arc.embed(rest_comp, rest_face.kps), src_emb))
        rest_grad = compute_face_gradient_p95(rest_comp)

        self.assertGreaterEqual(rest_grad, 150.0, f"Expected gradP95>=150, got {rest_grad:.2f} (base={base_grad:.2f})")
        self.assertGreaterEqual(
            rest_cos,
            base_cos - 0.03,
            f"Identity dropped >0.03: {rest_cos:.4f} vs {base_cos:.4f}",
        )


if __name__ == "__main__":
    unittest.main()
