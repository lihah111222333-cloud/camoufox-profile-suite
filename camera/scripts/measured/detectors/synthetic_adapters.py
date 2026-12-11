# -*- coding: utf-8 -*-
"""Frontier synthetic / deepfake image detector adapters."""
from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any, Optional

import cv2
import numpy as np
from PIL import Image
import torch
import torch.nn as nn

from .base import BaseDetector, DetectorSpec, WeightSpec
from .clip_backbone import get_shared_clip_backbone, pil_to_clip_tensor
from .face_preproc import crop_square_face_pil, extract_native_face_roi, get_face_box
from .registry import register_detector


IMAGENET_MEAN = np.array([0.485, 0.456, 0.406], dtype=np.float32)
IMAGENET_STD = np.array([0.229, 0.224, 0.225], dtype=np.float32)


@register_detector
class UniversalFakeDetectAdapter(BaseDetector):
    spec = DetectorSpec(
        name="universal_fake_detect",
        category="synthetic",
        description="UniversalFakeDetect (CVPR 2023): CLIP ViT-L/14 + linear probe",
        score_name="p_fake",
        higher_is_real=False,
        weights=(
            WeightSpec(
                key="clip_vit_l14",
                rel_path="universal_fake_detect/CLIP_ViT-L-14.pt",
                source_url="https://open" "aipublic.azureedge.net/clip/models/b8cca3fd41ae0c99ba7e8951adf17d267cdb84cd88be6f7c2e0eca1737a03836/ViT-L-14.pt",
            ),
            WeightSpec(
                key="ufd_fc_weights",
                rel_path="universal_fake_detect/fc_weights.pth",
                source_url="https://raw.githubusercontent.com/Yuheng-Li/UniversalFakeDetect/main/pretrained_weights/fc_weights.pth",
            ),
        ),
    )

    def load(self) -> None:
        self._dev = torch.device(self.device)
        self._clip = get_shared_clip_backbone(self.weights_root, self._dev, self.shared)
        fc_path = self.weights_root / self.spec.weights[1].rel_path
        if not fc_path.is_file():
            raise FileNotFoundError(f"UniversalFakeDetect fc_weights missing: {fc_path}")
        self._fc = nn.Linear(768, 1).to(self._dev)
        self._fc.load_state_dict(torch.load(str(fc_path), map_location=self._dev, weights_only=True), strict=True)
        self._fc.eval()

    @torch.no_grad()
    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        box = get_face_box(img, context, self.shared)
        pil_im = crop_square_face_pil(img, box, scale=1.5, out_size=224)
        x = pil_to_clip_tensor(pil_im).to(self._dev)
        proj_feat, _ = self._clip.forward_features(x)
        logit = float(self._fc(proj_feat).squeeze().item())
        p_fake = float(1.0 / (1.0 + np.exp(-logit)))
        return {
            "score": p_fake,
            "label": "synthetic" if p_fake >= 0.5 else "bona_fide",
            "meta": {"p_fake": p_fake, "logit": logit},
        }


class _RINEHead(nn.Module):
    """Exact trainable head of mever-team/rine (ECCV 2024)."""

    def __init__(self, n_blocks: int, in_dim: int, nproj: int, proj_dim: int) -> None:
        super().__init__()
        self.alpha = nn.Parameter(torch.zeros(1, n_blocks, proj_dim))
        p1: list[nn.Module] = [nn.Dropout()]
        for i in range(nproj):
            p1.extend([nn.Linear(in_dim if i == 0 else proj_dim, proj_dim), nn.ReLU(), nn.Dropout()])
        self.proj1 = nn.Sequential(*p1)

        p2: list[nn.Module] = [nn.Dropout()]
        for _ in range(nproj):
            p2.extend([nn.Linear(proj_dim, proj_dim), nn.ReLU(), nn.Dropout()])
        self.proj2 = nn.Sequential(*p2)

        self.head = nn.Sequential(
            nn.Linear(proj_dim, proj_dim),
            nn.ReLU(),
            nn.Dropout(),
            nn.Linear(proj_dim, proj_dim),
            nn.ReLU(),
            nn.Dropout(),
            nn.Linear(proj_dim, 1),
        )

    def forward(self, g: torch.Tensor) -> torch.Tensor:
        g = self.proj1(g.float())
        z = torch.softmax(self.alpha, dim=1) * g
        z = torch.sum(z, dim=1)
        z = self.proj2(z)
        return self.head(z)


class _RINEBaseAdapter(BaseDetector):
    nproj: int
    proj_dim: int

    def load(self) -> None:
        self._dev = torch.device(self.device)
        self._clip = get_shared_clip_backbone(self.weights_root, self._dev, self.shared)
        ckpt_path = self.weights_root / self.spec.weights[1].rel_path
        if not ckpt_path.is_file():
            raise FileNotFoundError(f"RINE checkpoint missing: {ckpt_path}")
        sd = torch.load(str(ckpt_path), map_location=self._dev, weights_only=False)
        self._head = _RINEHead(n_blocks=24, in_dim=1024, nproj=self.nproj, proj_dim=self.proj_dim).to(self._dev)
        self._head.load_state_dict(sd, strict=True)
        self._head.eval()

    @torch.no_grad()
    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        box = get_face_box(img, context, self.shared)
        pil_im = crop_square_face_pil(img, box, scale=1.5, out_size=224)
        x = pil_to_clip_tensor(pil_im).to(self._dev)
        _, ln2_cls_stack = self._clip.forward_features(x)
        logit = float(self._head(ln2_cls_stack).squeeze().item())
        p_fake = float(1.0 / (1.0 + np.exp(-logit)))
        return {
            "score": p_fake,
            "label": "synthetic" if p_fake >= 0.5 else "bona_fide",
            "meta": {"p_fake": p_fake, "logit": logit},
        }


@register_detector
class RINELDMAdapter(_RINEBaseAdapter):
    nproj = 4
    proj_dim = 1024
    spec = DetectorSpec(
        name="rine_ldm",
        category="synthetic",
        description="RINE (ECCV 2024, LDM-trained): CLIP ViT-L/14 intermediate-block TIE head",
        score_name="p_fake",
        higher_is_real=False,
        weights=(
            UniversalFakeDetectAdapter.spec.weights[0],
            WeightSpec(
                key="rine_ldm_head",
                rel_path="rine/model_ldm_trainable.pth",
                source_url="https://raw.githubusercontent.com/mever-team/rine/main/ckpt/model_ldm_trainable.pth",
            ),
        ),
    )


@register_detector
class RINE4ClassAdapter(_RINEBaseAdapter):
    nproj = 2
    proj_dim = 1024
    spec = DetectorSpec(
        name="rine_4class",
        category="synthetic",
        description="RINE (ECCV 2024, 4-class ProGAN-trained): CLIP ViT-L/14 intermediate-block TIE head",
        score_name="p_fake",
        higher_is_real=False,
        weights=(
            UniversalFakeDetectAdapter.spec.weights[0],
            WeightSpec(
                key="rine_4class_head",
                rel_path="rine/model_4class_trainable.pth",
                source_url="https://raw.githubusercontent.com/mever-team/rine/main/ckpt/model_4class_trainable.pth",
            ),
        ),
    )


@register_detector
class NPRAdapter(BaseDetector):
    spec = DetectorSpec(
        name="npr",
        category="synthetic",
        description="NPR (CVPR 2024): Neighboring Pixel Relationships ResNet-50 upsampling artifact detector",
        score_name="p_fake",
        higher_is_real=False,
        weights=(
            WeightSpec(
                key="npr_resnet50",
                rel_path="npr/model_epoch_last_3090.pth",
                source_url="https://raw.githubusercontent.com/chuangchuangtan/NPR-DeepfakeDetection/main/model_epoch_last_3090.pth",
            ),
        ),
    )

    def load(self) -> None:
        self._dev = torch.device(self.device)
        weight_path = self.weights_root / self.spec.weights[0].rel_path
        if not weight_path.is_file():
            raise FileNotFoundError(f"NPR weight missing: {weight_path}")
        arch_candidates = [
            self.weights_root.parent / "src" / "npr_resnet.py",
            Path(__file__).resolve().parent.parent / "npr_resnet.py",
        ]
        mod = None
        for p in arch_candidates:
            if p.is_file():
                spec = importlib.util.spec_from_file_location("npr_resnet", str(p))
                if spec and spec.loader:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    break
        if mod is None:
            raise FileNotFoundError(f"npr_resnet.py missing in {arch_candidates}")

        self._model = mod.resnet50(pretrained=False, num_classes=1).to(self._dev)
        sd = torch.load(str(weight_path), map_location=self._dev, weights_only=False)
        if isinstance(sd, dict) and "model" in sd:
            sd = sd["model"]
        clean_sd = {k[7:] if k.startswith("module.") else k: v for k, v in sd.items()}
        self._model.load_state_dict(clean_sd, strict=True)
        self._model.eval()

    @torch.no_grad()
    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        # Native-resolution 224x224 face ROI crop (zero resampling so 2x2 NPR artifacts stay intact)
        box = get_face_box(img, context, self.shared)
        roi = extract_native_face_roi(img, box, roi_size=224)
        if roi.shape[0] != 224 or roi.shape[1] != 224:
            roi = cv2.resize(roi, (224, 224), interpolation=cv2.INTER_LINEAR)
        rgb = cv2.cvtColor(roi, cv2.COLOR_BGR2RGB).astype(np.float32) / 255.0
        rgb = (rgb - IMAGENET_MEAN) / IMAGENET_STD
        t = torch.from_numpy(rgb.transpose(2, 0, 1)).unsqueeze(0).to(self._dev)
        logit = float(self._model(t).squeeze().item())
        p_fake = float(1.0 / (1.0 + np.exp(-logit)))
        return {
            "score": p_fake,
            "label": "synthetic" if p_fake >= 0.5 else "bona_fide",
            "meta": {"p_fake": p_fake, "logit": logit, "roi_native_224": True},
        }


@register_detector
class AIDEAdapter(BaseDetector):
    spec = DetectorSpec(
        name="aide",
        category="synthetic",
        description="AIDE (ICLR 2025): Hybrid ConvNeXt-OpenCLIP + DCT noise-patch detector (shilinyan99/AIDE)",
        score_name="p_fake",
        higher_is_real=False,
        weights=(
            WeightSpec(
                key="aide_ckpt",
                rel_path="aide/progan_train.pth",
                source_url="https://drive.google.com/drive/folders/1qx76UFvDpgCxaPLBCmsA2WY-SSzeJrd4",
            ),
        ),
    )

    def load(self) -> None:
        weight_path = self.weights_root / self.spec.weights[0].rel_path
        if not weight_path.is_file():
            raise FileNotFoundError(
                f"AIDE official checkpoint not cached at {weight_path}: upstream weights are hosted only on "
                f"Google Drive ({self.spec.weights[0].source_url}), which is unreachable from spark-f9b3 "
                f"and has no public mirror on hf-mirror.com."
            )
        raise RuntimeError("AIDE checkpoint found on disk; install shilinyan99/AIDE model definition to execute.")

    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        raise RuntimeError("AIDE adapter not loaded.")


@register_detector
class SPAIAdapter(BaseDetector):
    spec = DetectorSpec(
        name="spai",
        category="synthetic",
        description="SPAI (CVPR 2025): Spectral Learning Any-Resolution AI Image Detector (mever-team/spai)",
        score_name="p_fake",
        higher_is_real=False,
        weights=(
            WeightSpec(
                key="spai_ckpt",
                rel_path="spai/spai.pth",
                source_url="https://drive.google.com/file/d/1vvXmZqs6TVJdj8iF1oJ4L_fcgdQrp_YI/view?usp=sharing",
            ),
        ),
    )

    def load(self) -> None:
        weight_path = self.weights_root / self.spec.weights[0].rel_path
        if not weight_path.is_file():
            raise FileNotFoundError(
                f"SPAI official checkpoint not cached at {weight_path}: upstream weights are hosted only on "
                f"Google Drive ({self.spec.weights[0].source_url}), which is unreachable from spark-f9b3 "
                f"and has no public mirror on hf-mirror.com."
            )
        raise RuntimeError("SPAI checkpoint found on disk; install mever-team/spai model definition to execute.")

    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        raise RuntimeError("SPAI adapter not loaded.")
