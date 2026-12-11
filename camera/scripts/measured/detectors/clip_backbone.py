# -*- coding: utf-8 -*-
"""Pure-PyTorch CLIP ViT-L/14 vision encoder loaded from local TorchScript archive.

Serves both UniversalFakeDetect (final 768-dim visual projection) and RINE
(24 intermediate transformer resblock ln_2 CLS tokens, shape [B, 24, 1024])
from a single shared CLIP_ViT-L-14.pt weight file in GPU/CPU memory.
"""
from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image
import torch
import torch.nn as nn


CLIP_MEAN = np.array([0.48145466, 0.4578275, 0.40821073], dtype=np.float32)
CLIP_STD = np.array([0.26862954, 0.26130258, 0.27577711], dtype=np.float32)


def pil_to_clip_tensor(pil_im: Image.Image) -> torch.Tensor:
    if pil_im.size != (224, 224):
        pil_im = pil_im.resize((224, 224), Image.Resampling.BICUBIC)
    arr = np.asarray(pil_im.convert("RGB"), dtype=np.float32) / 255.0
    arr = (arr - CLIP_MEAN) / CLIP_STD
    return torch.from_numpy(arr.transpose(2, 0, 1)).unsqueeze(0)


class QuickGELU(nn.Module):
    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return x * torch.sigmoid(1.702 * x)


class ResidualAttentionBlock(nn.Module):
    def __init__(self, d_model: int, n_head: int) -> None:
        super().__init__()
        self.attn = nn.MultiheadAttention(d_model, n_head)
        self.ln_1 = nn.LayerNorm(d_model)
        self.mlp = nn.Sequential(
            OrderedDict(
                [
                    ("c_fc", nn.Linear(d_model, d_model * 4)),
                    ("gelu", QuickGELU()),
                    ("c_proj", nn.Linear(d_model * 4, d_model)),
                ]
            )
        )
        self.ln_2 = nn.LayerNorm(d_model)

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        ln1_x = self.ln_1(x)
        attn_out = self.attn(ln1_x, ln1_x, ln1_x, need_weights=False)[0]
        x = x + attn_out
        ln2_out = self.ln_2(x)
        x = x + self.mlp(ln2_out)
        # Return updated hidden state + ln_2 output (exact hook target of RINE)
        return x, ln2_out


class CLIPVisionViTL14(nn.Module):
    """Exact OpenAI CLIP ViT-L/14 vision tower with intermediate ln_2 tap."""

    def __init__(self) -> None:
        super().__init__()
        width = 1024
        layers = 24
        heads = 16
        patch_size = 14
        grid = 224 // patch_size
        self.conv1 = nn.Conv2d(3, width, kernel_size=patch_size, stride=patch_size, bias=False)
        self.class_embedding = nn.Parameter(torch.zeros(width))
        self.positional_embedding = nn.Parameter(torch.zeros(grid * grid + 1, width))
        self.ln_pre = nn.LayerNorm(width)
        self.transformer = nn.Module()
        self.transformer.resblocks = nn.ModuleList([ResidualAttentionBlock(width, heads) for _ in range(layers)])
        self.ln_post = nn.LayerNorm(width)
        self.proj = nn.Parameter(torch.zeros(width, 768))

    @classmethod
    def from_torchscript(cls, clip_pt_path: Path, device: torch.device) -> "CLIPVisionViTL14":
        if not clip_pt_path.is_file():
            raise FileNotFoundError(f"CLIP ViT-L/14 weight missing: {clip_pt_path}")
        ts_model = torch.jit.load(str(clip_pt_path), map_location="cpu")
        ts_sd = ts_model.state_dict()
        vis_sd = OrderedDict()
        for k, v in ts_sd.items():
            if k.startswith("visual."):
                vis_sd[k[len("visual.") :]] = v.float()
        del ts_model, ts_sd

        model = cls()
        model.load_state_dict(vis_sd, strict=True)
        model.to(device).eval()
        return model

    @torch.no_grad()
    def forward_features(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        """Return (projected_768 [B, 768], ln2_cls_stack [B, 24, 1024])."""
        x = self.conv1(x)  # [B, 1024, 16, 16]
        x = x.reshape(x.shape[0], x.shape[1], -1).permute(0, 2, 1)  # [B, 256, 1024]
        cls_tok = self.class_embedding.to(x.dtype) + torch.zeros(
            x.shape[0], 1, x.shape[-1], dtype=x.dtype, device=x.device
        )
        x = torch.cat([cls_tok, x], dim=1)  # [B, 257, 1024]
        x = x + self.positional_embedding.to(x.dtype)
        x = self.ln_pre(x)

        x = x.permute(1, 0, 2)  # [257, B, 1024] (LND)
        ln2_cls_list = []
        for blk in self.transformer.resblocks:
            x, ln2_out = blk(x)
            ln2_cls_list.append(ln2_out[0])  # [B, 1024] CLS token
        x = x.permute(1, 0, 2)  # [B, 257, 1024]

        pooled = self.ln_post(x[:, 0, :])
        projected = pooled @ self.proj  # [B, 768] (unnormalized, matching clip.encode_image)
        ln2_cls_stack = torch.stack(ln2_cls_list, dim=1)  # [B, 24, 1024]
        return projected, ln2_cls_stack


def get_shared_clip_backbone(weights_root: Path, device: torch.device, shared: dict[str, Any]) -> CLIPVisionViTL14:
    key = f"clip_vit_l14::{device}"
    if key not in shared:
        clip_pt = weights_root / "universal_fake_detect" / "CLIP_ViT-L-14.pt"
        shared[key] = CLIPVisionViTL14.from_torchscript(clip_pt, device)
    return shared[key]
