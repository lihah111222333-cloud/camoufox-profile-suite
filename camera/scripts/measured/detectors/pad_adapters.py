# -*- coding: utf-8 -*-
"""PAD (Presentation Attack Detection) detector adapters."""
from __future__ import annotations

from collections import OrderedDict
import importlib.util
from pathlib import Path
from typing import Any, Optional

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torchvision.models import densenet121

from .base import BaseDetector, DetectorSpec, WeightSpec
from .face_preproc import crop_minifasnet_patch, crop_square_face_pil, get_face_box
from .registry import register_detector


IMAGENET_MEAN = np.array([0.485, 0.456, 0.406], dtype=np.float32)
IMAGENET_STD = np.array([0.229, 0.224, 0.225], dtype=np.float32)


def _load_minifasnet_arch_module(weights_root: Path) -> Any:
    arch_candidates = [
        weights_root.parent / "src" / "minifasnet_arch.py",
        Path(__file__).resolve().parent.parent / "minifasnet_arch.py",
    ]
    for p in arch_candidates:
        if p.is_file():
            spec = importlib.util.spec_from_file_location("minifasnet_arch", str(p))
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                return mod
    raise FileNotFoundError(f"MiniFASNet architecture source not found in {arch_candidates}")


def _load_minifasnet_model(
    weights_root: Path,
    cls_name: str,
    rel_weight: str,
    device: torch.device,
    shared: dict[str, Any],
) -> nn.Module:
    cache_key = f"minifasnet::{cls_name}::{device}"
    if cache_key in shared:
        return shared[cache_key]
    weight_path = weights_root / rel_weight
    if not weight_path.is_file():
        raise FileNotFoundError(f"MiniFASNet weight missing: {weight_path}")
    mod = _load_minifasnet_arch_module(weights_root)
    cls = getattr(mod, cls_name)
    model = cls(conv6_kernel=(5, 5)).to(device)
    state = torch.load(str(weight_path), map_location=device, weights_only=True)
    clean_sd = OrderedDict((k[7:] if k.startswith("module.") else k, v) for k, v in state.items())
    model.load_state_dict(clean_sd, strict=True)
    model.eval()
    shared[cache_key] = model
    return model


@torch.no_grad()
def _infer_minifasnet(model: nn.Module, bgr: np.ndarray, box: list[float], scale: float, device: torch.device) -> tuple[float, list[float]]:
    patch = crop_minifasnet_patch(bgr, box, scale=scale, out_w=80, out_h=80)
    # Official Silent-Face-Anti-Spoofing functional.to_tensor preserves BGR float32 [0..255]
    t = torch.from_numpy(patch.transpose((2, 0, 1))).float().unsqueeze(0).to(device)
    probs = F.softmax(model(t), dim=1)[0].detach().cpu().numpy()
    # Class index 1 = Real Face
    return float(probs[1]), [float(x) for x in probs]


@register_detector
class MiniFASNetV2Detector(BaseDetector):
    spec = DetectorSpec(
        name="minifasnet_v2",
        category="pad",
        description="Silent-Face-Anti-Spoofing MiniFASNetV2 (scale=2.7, 80x80)",
        score_name="p_real",
        higher_is_real=True,
        weights=(
            WeightSpec(
                key="minifasnet_v2",
                rel_path="minifasnet_v2/2.7_80x80_MiniFASNetV2.pth",
                source_url="https://raw.githubusercontent.com/minivision-ai/Silent-Face-Anti-Spoofing/master/resources/anti_spoof_models/2.7_80x80_MiniFASNetV2.pth",
            ),
        ),
    )

    def load(self) -> None:
        self._dev = torch.device(self.device)
        self._model = _load_minifasnet_model(
            self.weights_root, "MiniFASNetV2", self.spec.weights[0].rel_path, self._dev, self.shared
        )

    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        box = get_face_box(img, context, self.shared)
        p_real, probs = _infer_minifasnet(self._model, img, box, scale=2.7, device=self._dev)
        return {
            "score": p_real,
            "label": "bona_fide" if p_real >= 0.5 else "anomalous",
            "meta": {"p_real": p_real, "probs_3cls": probs, "scale": 2.7},
        }


@register_detector
class MiniFASNetV1SEDetector(BaseDetector):
    spec = DetectorSpec(
        name="minifasnet_v1se",
        category="pad",
        description="Silent-Face-Anti-Spoofing MiniFASNetV1SE (scale=4.0, 80x80)",
        score_name="p_real",
        higher_is_real=True,
        weights=(
            WeightSpec(
                key="minifasnet_v1se",
                rel_path="minifasnet_v1se/4_0_0_80x80_MiniFASNetV1SE.pth",
                source_url="https://raw.githubusercontent.com/minivision-ai/Silent-Face-Anti-Spoofing/master/resources/anti_spoof_models/4_0_0_80x80_MiniFASNetV1SE.pth",
            ),
        ),
    )

    def load(self) -> None:
        self._dev = torch.device(self.device)
        self._model = _load_minifasnet_model(
            self.weights_root, "MiniFASNetV1SE", self.spec.weights[0].rel_path, self._dev, self.shared
        )

    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        box = get_face_box(img, context, self.shared)
        p_real, probs = _infer_minifasnet(self._model, img, box, scale=4.0, device=self._dev)
        return {
            "score": p_real,
            "label": "bona_fide" if p_real >= 0.5 else "anomalous",
            "meta": {"p_real": p_real, "probs_3cls": probs, "scale": 4.0},
        }


@register_detector
class PADEnsembleDetector(BaseDetector):
    spec = DetectorSpec(
        name="pad_ensemble",
        category="pad",
        description="Silent-Face-Anti-Spoofing Official Fusion (0.5 * MiniFASNetV2 + 0.5 * MiniFASNetV1SE)",
        score_name="p_real",
        higher_is_real=True,
        weights=(
            MiniFASNetV2Detector.spec.weights[0],
            MiniFASNetV1SEDetector.spec.weights[0],
        ),
    )

    def load(self) -> None:
        self._dev = torch.device(self.device)
        self._m_v2 = _load_minifasnet_model(
            self.weights_root, "MiniFASNetV2", self.spec.weights[0].rel_path, self._dev, self.shared
        )
        self._m_v1se = _load_minifasnet_model(
            self.weights_root, "MiniFASNetV1SE", self.spec.weights[1].rel_path, self._dev, self.shared
        )

    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        box = get_face_box(img, context, self.shared)
        p_v2, _ = _infer_minifasnet(self._m_v2, img, box, scale=2.7, device=self._dev)
        p_v1se, _ = _infer_minifasnet(self._m_v1se, img, box, scale=4.0, device=self._dev)
        p_ens = 0.5 * (p_v2 + p_v1se)
        return {
            "score": p_ens,
            "label": "bona_fide" if p_ens >= 0.5 else "anomalous",
            "meta": {
                "p_real": p_ens,
                "v2_p_real": p_v2,
                "v1se_p_real": p_v1se,
                "v2_v1se_abs_diff": abs(p_v2 - p_v1se),
            },
        }


class _DeepPixBiSNet(nn.Module):
    """DenseNet-121 backbone + binary_branch matching KhanhGiauTen/DeepPixBis checkpoint."""

    def __init__(self) -> None:
        super().__init__()
        self.features = densenet121(weights=None).features
        self.binary_branch = nn.Sequential(
            nn.AdaptiveAvgPool2d((1, 1)),
            nn.Flatten(),
            nn.Linear(1024, 128),
            nn.ReLU(inplace=True),
            nn.Linear(128, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        feat = F.relu(self.features(x), inplace=True)
        return self.binary_branch(feat)


@register_detector
class DeepPixBiSDetector(BaseDetector):
    spec = DetectorSpec(
        name="deeppixbis",
        category="pad",
        description="DeepPixBiS DenseNet-121 PAD baseline (KhanhGiauTen/DeepPixBis)",
        score_name="p_real",
        higher_is_real=True,
        weights=(
            WeightSpec(
                key="deeppixbis",
                rel_path="deeppixbis/DeepPixBis.pt",
                source_url="https://hf-mirror.com/KhanhGiauTen/DeepPixBis/resolve/main/DeepPixBis.pt",
            ),
        ),
    )

    def load(self) -> None:
        self._dev = torch.device(self.device)
        weight_path = self.weights_root / self.spec.weights[0].rel_path
        if not weight_path.is_file():
            raise FileNotFoundError(f"DeepPixBiS weight missing: {weight_path}")
        ckpt = torch.load(str(weight_path), map_location=self._dev, weights_only=False)
        sd = ckpt["model_state_dict"] if isinstance(ckpt, dict) and "model_state_dict" in ckpt else ckpt
        self._model = _DeepPixBiSNet().to(self._dev)
        self._model.load_state_dict(sd, strict=True)
        self._model.eval()

    @torch.no_grad()
    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        box = get_face_box(img, context, self.shared)
        pil_im = crop_square_face_pil(img, box, scale=1.3, out_size=224)
        arr = np.asarray(pil_im, dtype=np.float32) / 255.0
        arr = (arr - IMAGENET_MEAN) / IMAGENET_STD
        t = torch.from_numpy(arr.transpose(2, 0, 1)).unsqueeze(0).to(self._dev)
        logit = float(self._model(t).squeeze().item())
        p_real = float(1.0 / (1.0 + np.exp(-logit)))
        return {
            "score": p_real,
            "label": "bona_fide" if p_real >= 0.5 else "anomalous",
            "meta": {"p_real": p_real, "logit": logit, "crop_scale": 1.3},
        }
