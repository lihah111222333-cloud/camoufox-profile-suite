#!/usr/bin/env python3
"""Unit and real-model gate tests for camera/live/features.py (including halo_ring_delta gate)."""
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

from camera.live.features import (
    ALL_FEATURES,
    FeatureRestorer,
    FaceParser,
    Landmark106Detector,
    PARSE_BG,
    PARSE_HAIR,
    PARSE_L_BROW,
    PARSE_R_BROW,
    PARSE_SKIN,
    _defringe_source_bgr,
    _inward_mask_alpha,
    _inward_silhouette_alpha,
    check_feature_gates,
    compute_hair_pollution_metrics,
    compute_halo_ring_delta,
    evaluate_feature_metrics,
    extract_source_profile,
    parse_feature_flags,
)
from camera.live.models import ArcFaceEncoder, DetectedFace, INSwapper, SCRFDDetector


class FeatureUnitsTest(unittest.TestCase):
    def test_parse_feature_flags(self) -> None:
        self.assertEqual(parse_feature_flags(None), set(ALL_FEATURES))
        self.assertEqual(parse_feature_flags("all"), set(ALL_FEATURES))
        self.assertEqual(parse_feature_flags("none"), set())
        self.assertEqual(parse_feature_flags("beard,brow,skin"), {"beard", "brow", "skin"})
        with self.assertRaises(ValueError):
            parse_feature_flags("beard,invalid_part")

    def test_inward_silhouette_alpha_is_zero_outside_and_bounded_edge(self) -> None:
        sil = np.zeros((128, 128), dtype=bool)
        sil[30:98, 30:98] = True
        alpha = _inward_silhouette_alpha(sil, edge_px=5.0)
        # Strictly 0.0 everywhere outside portrait silhouette
        self.assertEqual(float(alpha[~sil].max()), 0.0)
        # Transition width strictly <= 6px inward: deep interior (>=6px inside) must be 1.0
        self.assertEqual(float(alpha[37:91, 37:91].min()), 1.0)
        # Even if caller passes edge_px=20, helper clamps transition width <= 6px
        alpha_clamped = _inward_silhouette_alpha(sil, edge_px=20.0)
        self.assertEqual(float(alpha_clamped[~sil].max()), 0.0)
        self.assertEqual(float(alpha_clamped[37:91, 37:91].min()), 1.0)

    def test_inward_mask_alpha_has_zero_outward_bleed_and_bounded_width(self) -> None:
        sil = np.zeros((128, 128), dtype=bool)
        sil[20:108, 20:108] = True
        mask = np.zeros((128, 128), dtype=np.float32)
        mask[30:98, 30:98] = 1.0
        alpha = _inward_mask_alpha(mask, sil, edge_px=4.0)
        # Strictly zero everywhere outside mask & silhouette (no outward Gaussian bleed)
        self.assertEqual(float(alpha[mask <= 0.35].max()), 0.0)
        self.assertEqual(float(alpha[~sil].max()), 0.0)
        # Reaches 1.0 within <= 4px inward
        self.assertEqual(float(alpha[35:93, 35:93].min()), 1.0)
        # Hard cap at 6px even if caller requests 18px
        alpha_capped = _inward_mask_alpha(mask, sil, edge_px=18.0)
        self.assertEqual(float(alpha_capped[mask <= 0.35].max()), 0.0)
        self.assertEqual(float(alpha_capped[37:91, 37:91].min()), 1.0)

    def test_defringe_preserves_foreground_and_removes_white_bg_bleed(self) -> None:
        img = np.full((64, 64, 3), 240, dtype=np.uint8)  # white studio bg
        pm = np.full((64, 64), PARSE_BG, dtype=np.uint8)
        img[16:48, 16:48] = (20, 25, 30)  # dark hair foreground
        pm[16:48, 16:48] = PARSE_HAIR
        # Inject bright 2px studio white fringe inside outer rim of PARSE_HAIR
        img[16:18, 16:48] = (235, 235, 235)
        img[46:48, 16:48] = (235, 235, 235)
        img[16:48, 16:18] = (235, 235, 235)
        img[16:48, 46:48] = (235, 235, 235)
        defringed = _defringe_source_bgr(img, pm, erode_px=3)
        # True interior core (>3px inside) must stay bit-identical
        np.testing.assert_array_equal(defringed[20:44, 20:44], img[20:44, 20:44])
        # Contaminated 2px outer hair rim must be cleaned back to dark hair color, not 235 white
        self.assertLess(float(defringed[16, 32].mean()), 60.0)
        # Immediate 2px border outside hair must be dark foreground color, not bright 240 white
        self.assertLess(float(defringed[14, 32].mean()), 60.0)

    def test_check_feature_gates_enforces_halo_and_identity(self) -> None:
        clean_band = {
            "luma_mean_pct": 0.0,
            "luma_max_pct": 0.0,
            "lab_l_mean_pct": 0.0,
            "lab_l_max_pct": 0.0,
            "passed": True,
        }
        clean_hair_poll = {
            "hair_core_delta_e": 0.2,
            "hair_core_chroma_shift": 0.3,
            "hair_overwrite_ratio": 0.08,
            "hairline_seam_p95": 2.5,
            "hairline_edge_ratio": 2.1,
            "hairline_max_hough_ratio": 0.0,
            "passed": True,
        }
        good_metrics = {
            "halo_ring_delta": {
                **clean_band,
                "near_2_10": dict(clean_band),
                "mid_10_30": dict(clean_band),
            },
            "hair_pollution": dict(clean_hair_poll),
            "features": {
                "beard": {"present_in_source": True, "iou": 0.77, "delta_e": 3.0},
            },
            "boundary_continuity": {
                "hairline": {"jump_pct": 5.0},
                "jawline": {"jump_pct": 8.0},
            },
        }
        res_ok = check_feature_gates(good_metrics, identity_cos=0.91)
        self.assertTrue(res_ok["passed"])

        # Missing hair_pollution must fail hard gate
        missing_hair = {k: v for k, v in good_metrics.items() if k != "hair_pollution"}
        res_missing_hair = check_feature_gates(missing_hair, identity_cos=0.91)
        self.assertFalse(res_missing_hair["passed"])
        self.assertFalse(res_missing_hair["gates"]["hair_pollution"])

        # Each individual hair-pollution threshold breach must fail hard gate
        for field, bad_val in (
            ("hair_core_delta_e", 3.5),
            ("hair_core_chroma_shift", 2.1),
            ("hair_overwrite_ratio", 0.28),
            ("hairline_seam_p95", 18.0),
            ("hairline_edge_ratio", 4.2),
            ("hairline_max_hough_ratio", 0.36),
        ):
            bad_hp = dict(good_metrics)
            bad_hp["hair_pollution"] = {**clean_hair_poll, field: bad_val, "passed": False}
            res_bad = check_feature_gates(bad_hp, identity_cos=0.91)
            self.assertFalse(res_bad["passed"], f"Expected failure for {field}={bad_val}")
            self.assertFalse(res_bad["gates"][field])
            self.assertFalse(res_bad["gates"]["hair_pollution"])

        # Missing halo_ring_delta must fail hard gate
        missing_halo = {k: v for k, v in good_metrics.items() if k != "halo_ring_delta"}
        res_missing = check_feature_gates(missing_halo, identity_cos=0.91)
        self.assertFalse(res_missing["passed"])
        self.assertFalse(res_missing["gates"]["halo_ring_delta"])

        # Near-ring-only failure must fail hard gate
        bad_near = dict(good_metrics)
        bad_near["halo_ring_delta"] = {
            **clean_band,
            "near_2_10": {
                "luma_mean_pct": 2.4,
                "luma_max_pct": 9.5,
                "lab_l_mean_pct": 2.1,
                "lab_l_max_pct": 8.8,
                "passed": False,
            },
            "mid_10_30": dict(clean_band),
            "passed": False,
        }
        res_bad_near = check_feature_gates(bad_near, identity_cos=0.91)
        self.assertFalse(res_bad_near["passed"])
        self.assertFalse(res_bad_near["gates"]["halo_ring_near_2_10"])
        self.assertFalse(res_bad_near["gates"]["halo_ring_delta"])

        # Mid-ring-only failure must fail hard gate
        bad_mid = dict(good_metrics)
        bad_mid["halo_ring_delta"] = {
            **clean_band,
            "near_2_10": dict(clean_band),
            "mid_10_30": {
                "luma_mean_pct": 2.5,
                "luma_max_pct": 18.0,
                "lab_l_mean_pct": 2.3,
                "lab_l_max_pct": 16.0,
                "passed": False,
            },
            "passed": False,
        }
        res_bad_mid = check_feature_gates(bad_mid, identity_cos=0.91)
        self.assertFalse(res_bad_mid["passed"])
        self.assertFalse(res_bad_mid["gates"]["halo_ring_mid_10_30"])
        self.assertFalse(res_bad_mid["gates"]["halo_ring_delta"])

    def test_synthetic_halo_caught_by_halo_ring_delta(self) -> None:
        # Synthetic face parse stub returning hair circle in canonical center
        class _FakeParser:
            def parse(self, canon_bgr: np.ndarray) -> np.ndarray:
                pm = np.zeros((512, 512), dtype=np.uint8)
                cv2.circle(pm, (256, 200), 70, PARSE_HAIR, -1)
                cv2.circle(pm, (256, 300), 65, PARSE_SKIN, -1)
                return pm

        H, W = 720, 1280
        orig = np.full((H, W, 3), 50, dtype=np.uint8)
        kps = np.array(
            [[590, 380], [710, 380], [650, 440], [600, 510], [700, 510]],
            dtype=np.float32,
        )
        face = DetectedFace(bbox=np.array([500, 240, 800, 620], dtype=np.float32), score=0.99, kps=kps)
        parser = _FakeParser()

        # Identical image -> 0.0% delta on both near_2_10 and mid_10_30, passes
        clean = compute_halo_ring_delta(orig, orig.copy(), face, parser)  # type: ignore[arg-type]
        self.assertTrue(clean["passed"])
        self.assertIn("near_2_10", clean)
        self.assertIn("mid_10_30", clean)
        self.assertTrue(clean["near_2_10"]["passed"])
        self.assertTrue(clean["mid_10_30"]["passed"])
        self.assertEqual(clean["near_2_10"]["luma_mean_pct"], 0.0)
        self.assertEqual(clean["mid_10_30"]["luma_mean_pct"], 0.0)
        self.assertEqual(clean["lab_l_max_pct"], 0.0)

        # Brighten outer wall band around head -> must FAIL both near_2_10 and mid_10_30!
        haloed = orig.copy()
        haloed[100:350, 420:880] = 160
        bad = compute_halo_ring_delta(orig, haloed, face, parser)  # type: ignore[arg-type]
        self.assertFalse(bad["passed"])
        self.assertFalse(bad["near_2_10"]["passed"])
        self.assertFalse(bad["mid_10_30"]["passed"])
        self.assertGreater(bad["near_2_10"]["luma_max_pct"], 20.0)
        self.assertGreater(bad["mid_10_30"]["luma_max_pct"], 20.0)
        self.assertGreater(bad["lab_l_max_pct"], 20.0)

    def test_synthetic_blue_hair_hat_fails_hair_pollution_gates(self) -> None:
        """Regression test: synthetic dark-blue hair cap + straight forehead brim must fail all hair gates."""
        class _FakeHairParser:
            def parse(self, canon_bgr: np.ndarray) -> np.ndarray:
                pm = np.zeros((512, 512), dtype=np.uint8)
                # Hair crown above forehead + face skin + brows in canonical head space
                cv2.ellipse(pm, (256, 175), (105, 85), 0, 0, 360, PARSE_HAIR, -1)
                cv2.ellipse(pm, (256, 305), (95, 110), 0, 0, 360, PARSE_SKIN, -1)
                pm[255:266, 195:240] = PARSE_L_BROW
                pm[255:266, 272:317] = PARSE_R_BROW
                return pm

        H, W = 720, 1280
        rng = np.random.default_rng(7)
        orig = np.full((H, W, 3), 185, dtype=np.uint8)
        kps = np.array(
            [[590, 380], [710, 380], [650, 440], [600, 510], [700, 510]],
            dtype=np.float32,
        )
        face = DetectedFace(bbox=np.array([500, 200, 800, 620], dtype=np.float32), score=0.99, kps=kps)
        parser = _FakeHairParser()

        # Paint natural warm dark-brown hair & skin with realistic soft hairline transition, then warp into full frame
        from camera.live.features import estimate_head_transform

        M = estimate_head_transform(kps, 512)
        IM = cv2.invertAffineTransform(M)
        pm = parser.parse(np.zeros((512, 512, 3), dtype=np.uint8))
        canon = np.full((512, 512, 3), 185, dtype=np.float32)
        skin_base = np.full((512, 512, 3), (120, 145, 175), dtype=np.float32)
        hair_base = np.full((512, 512, 3), (32, 36, 44), dtype=np.float32)
        skin_w = (pm == PARSE_SKIN).astype(np.float32)
        hair_w = cv2.GaussianBlur((pm == PARSE_HAIR).astype(np.float32), (0, 0), 4.5)
        canon = canon * (1.0 - skin_w[:, :, None]) + skin_base * skin_w[:, :, None]
        canon = canon * (1.0 - hair_w[:, :, None]) + hair_base * hair_w[:, :, None]
        canon[(pm == PARSE_L_BROW) | (pm == PARSE_R_BROW)] = (30, 34, 40)
        noise = rng.integers(-6, 7, size=(512, 512, 3), dtype=np.int16)
        canon = np.clip(canon + noise, 0, 255).astype(np.uint8)
        orig = cv2.warpAffine(canon, IM, (W, H), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE)

        # 1. Clean identical frame must PASS all 6 hair-pollution gates
        clean = compute_hair_pollution_metrics(
            orig, orig.copy(), face, parser, applied_hair_mask_canon=np.zeros((512, 512), dtype=np.float32)  # type: ignore[arg-type]
        )
        self.assertTrue(clean["passed"], f"Clean frame should pass hair_pollution: {clean}")
        self.assertEqual(clean["hair_core_delta_e"], 0.0)
        self.assertEqual(clean["hair_core_chroma_shift"], 0.0)
        self.assertEqual(clean["hair_overwrite_ratio"], 0.0)
        self.assertEqual(clean["hairline_seam_p95"], 0.0)
        self.assertLess(clean["hairline_max_hough_ratio"], 0.30)

        # 2. Paint dark-blue hair helmet + hard horizontal brim across forehead -> must FAIL hard gates
        blue_hat_canon = canon.copy()
        hat_region = (pm == PARSE_HAIR) | ((pm == PARSE_SKIN) & (np.arange(512)[:, None] < 222))
        blue_hat_canon[hat_region] = (115, 38, 16)  # saturated dark-blue hat in BGR
        blue_hat_frame = cv2.warpAffine(
            blue_hat_canon, IM, (W, H), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE
        )
        applied_hat_mask = hat_region.astype(np.float32)

        bad_with_mask = compute_hair_pollution_metrics(
            orig, blue_hat_frame, face, parser, applied_hair_mask_canon=applied_hat_mask  # type: ignore[arg-type]
        )
        self.assertFalse(bad_with_mask["passed"])
        self.assertGreaterEqual(bad_with_mask["hair_core_delta_e"], 3.0)
        self.assertGreaterEqual(bad_with_mask["hair_core_chroma_shift"], 1.5)
        self.assertGreaterEqual(bad_with_mask["hair_overwrite_ratio"], 0.20)
        self.assertGreaterEqual(bad_with_mask["hairline_edge_ratio"], 3.0)
        self.assertGreaterEqual(bad_with_mask["hairline_max_hough_ratio"], 0.30)

        # Also verify image-only fallback (no mask passed) still catches and fails the blue hat
        bad_no_mask = compute_hair_pollution_metrics(orig, blue_hat_frame, face, parser)  # type: ignore[arg-type]
        self.assertFalse(bad_no_mask["passed"])
        self.assertGreaterEqual(bad_no_mask["hair_overwrite_ratio"], 0.20)

        # Verify check_feature_gates rejects the blue-hat metrics
        gate_res = check_feature_gates(
            {"hair_pollution": bad_with_mask},
            require_halo_gate=False,
        )
        self.assertFalse(gate_res["passed"])
        self.assertFalse(gate_res["gates"]["hair_pollution"])
        self.assertFalse(gate_res["gates"]["hair_core_delta_e"])
        self.assertFalse(gate_res["gates"]["hair_core_chroma_shift"])
        self.assertFalse(gate_res["gates"]["hair_overwrite_ratio"])
        self.assertFalse(gate_res["gates"]["hairline_edge_ratio"])
        self.assertFalse(gate_res["gates"]["hairline_max_hough_ratio"])


@unittest.skipUnless(
    os.path.isfile("/Users/mima0000/Downloads/face.jpg")
    and os.path.isfile(os.path.expanduser("~/faceswap/recordings/user-real-01/idle/frame_0000.jpg"))
    and os.path.isfile(os.path.expanduser("~/faceswap/models/bisenet_resnet18_static.onnx")),
    "Local M5 Pro models/recordings required",
)
class FeatureRealModelGateTest(unittest.TestCase):
    def test_face_jpg_zero_halo_and_non_regression_gates(self) -> None:
        models = Path(os.path.expanduser("~/faceswap/models"))
        cache = os.path.expanduser("~/faceswap/coreml_cache")
        det = SCRFDDetector(str(models / "det_10g.onnx"), provider="cpu", input_size=(640, 640))
        arc = ArcFaceEncoder(str(models / "w600k_r50.onnx"), provider="cpu")
        swp = INSwapper(str(models / "inswapper_128_fp16.onnx"), provider="coreml_gpu", cache_dir=cache)
        parser = FaceParser(str(models / "bisenet_resnet18_static.onnx"), provider="coreml_nn", cache_dir=cache)
        lmk = Landmark106Detector(str(models / "2d106det.onnx"), provider="cpu")

        src_img = cv2.imread("/Users/mima0000/Downloads/face.jpg")
        src_face = det.detect_largest(src_img)
        self.assertIsNotNone(src_face)
        src_emb = arc.embed(src_img, src_face.kps)
        latent = swp.prepare_latent(src_emb)
        profile = extract_source_profile(src_img, src_face, parser, lmk)

        orig = cv2.imread(os.path.expanduser("~/faceswap/recordings/user-real-01/idle/frame_0000.jpg"))
        orig_face = det.detect_largest(orig)
        self.assertIsNotNone(orig_face)

        restorer = FeatureRestorer(parser, lmk, profile, features="all", feather_px=5)
        res, _timings, dbg = restorer.restore_with_swap(orig, orig_face, swp, latent, return_debug=True)

        res_face = det.detect_largest(res)
        self.assertIsNotNone(res_face)
        cos = float(np.dot(arc.embed(res, res_face.kps), src_emb))
        metrics = evaluate_feature_metrics(
            res,
            res_face,
            profile,
            parser,
            lmk,
            orig_bgr=orig,
            orig_face=orig_face,
            applied_hair_mask_canon=dbg.get("applied_masks", {}).get("hair"),
        )
        gate_res = check_feature_gates(metrics, identity_cos=cos)

        self.assertTrue(gate_res["passed"], f"Feature gates failed: cos={cos:.4f}, gates={gate_res}, metrics={metrics}")
        self.assertGreaterEqual(cos, 0.90)
        self.assertGreaterEqual(metrics["features"]["beard"]["iou"], 0.75)
        self.assertEqual(metrics["features"]["hair"]["delta_e_reference"], "orig")
        self.assertLess(metrics["boundary_continuity"]["hairline"]["jump_pct"], 20.0)
        self.assertLess(metrics["boundary_continuity"]["jawline"]["jump_pct"], 20.0)
        hp = metrics["hair_pollution"]
        self.assertTrue(hp["passed"], f"hair_pollution failed: {hp}")
        self.assertLess(hp["hair_core_delta_e"], 3.0)
        self.assertLess(hp["hair_core_chroma_shift"], 1.5)
        self.assertLess(hp["hair_overwrite_ratio"], 0.20)
        self.assertLess(hp["hairline_seam_p95"], 15.0)
        self.assertLess(hp["hairline_edge_ratio"], 3.0)
        self.assertLess(hp["hairline_max_hough_ratio"], 0.30)
        for band_key in ("near_2_10", "mid_10_30"):
            band = metrics["halo_ring_delta"][band_key]
            self.assertTrue(band["passed"], f"{band_key} failed: {band}")
            self.assertLess(band["luma_mean_pct"], 2.0)
            self.assertLess(band["luma_max_pct"], 5.0)
            self.assertLess(band["lab_l_mean_pct"], 2.0)
            self.assertLess(band["lab_l_max_pct"], 5.0)


if __name__ == "__main__":
    unittest.main()
