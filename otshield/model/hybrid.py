"""Hybrid CNN + Transformer (and ablation variants) for Modbus/TCP window classification."""

from __future__ import annotations

import torch
import torch.nn as nn
import torch.nn.functional as F


class CNNPacketEncoder(nn.Module):
    """Encode 64 raw ADU bytes (bytes 0-1 zeroed) into a 128-d packet vector."""

    def __init__(self) -> None:
        super().__init__()
        self.byte_emb = nn.Embedding(256, 16)
        self.conv1 = nn.Conv1d(16, 64, kernel_size=3, padding=1)
        self.pool = nn.MaxPool1d(kernel_size=2)
        self.conv2 = nn.Conv1d(64, 128, kernel_size=3, padding=1)
        self.proj = nn.Linear(256, 128)

    def forward(self, x_bytes: torch.Tensor) -> torch.Tensor:
        # x_bytes: (B, T, 64) long
        b, t, l = x_bytes.shape
        x = self.byte_emb(x_bytes.view(b * t, l))  # (B*T, 64, 16)
        x = x.transpose(1, 2)                       # (B*T, 16, 64)
        x = F.gelu(self.conv1(x))
        x = self.pool(x)                            # (B*T, 64, 32)
        x = F.gelu(self.conv2(x))                   # (B*T, 128, 32)
        max_pool = x.max(dim=-1).values             # (B*T, 128)
        mean_pool = x.mean(dim=-1)                  # (B*T, 128)
        out = self.proj(torch.cat([max_pool, mean_pool], dim=-1))
        return out.view(b, t, 128)


class PreLNEncoderBlock(nn.Module):
    """Pre-LN Transformer block exposing attention weights on demand."""

    def __init__(self, d_model: int = 128, n_heads: int = 4, ff_dim: int = 256, dropout: float = 0.1) -> None:
        super().__init__()
        self.norm1 = nn.LayerNorm(d_model)
        self.attn = nn.MultiheadAttention(d_model, n_heads, dropout=dropout, batch_first=True)
        self.drop1 = nn.Dropout(dropout)
        self.norm2 = nn.LayerNorm(d_model)
        self.ff = nn.Sequential(
            nn.Linear(d_model, ff_dim),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(ff_dim, d_model),
            nn.Dropout(dropout),
        )

    def forward(self, x: torch.Tensor, need_weights: bool = False) -> tuple[torch.Tensor, torch.Tensor | None]:
        h = self.norm1(x)
        attn_out, attn_weights = self.attn(
            h, h, h, need_weights=need_weights, average_attn_weights=True
        )
        x = x + self.drop1(attn_out)
        x = x + self.ff(self.norm2(x))
        return x, attn_weights


class OTShieldModel(nn.Module):
    """Supports variants: 'hybrid', 'cnn_only', and 'transformer_only'."""

    def __init__(
        self,
        *,
        variant: str = "hybrid",
        fc_vocab_size: int = 64,
        num_features: int = 8,
        window_size: int = 32,
        d_model: int = 128,
        n_heads: int = 4,
        n_layers: int = 3,
        ff_dim: int = 256,
        dropout: float = 0.1,
        num_classes: int = 4,
    ) -> None:
        super().__init__()
        if variant not in ("hybrid", "cnn_only", "transformer_only"):
            raise ValueError(f"Unknown variant: {variant}")
        self.variant = variant

        self.cnn = CNNPacketEncoder() if variant in ("hybrid", "cnn_only") else None
        self.num_proj = nn.Linear(num_features, 32)
        self.fc_emb = nn.Embedding(fc_vocab_size, 16)

        token_in_dim = (128 if self.cnn is not None else 0) + 32 + 16
        self.token_proj = nn.Linear(token_in_dim, d_model)

        if variant in ("hybrid", "transformer_only"):
            self.cls_token = nn.Parameter(torch.zeros(1, 1, d_model))
            self.pos_emb = nn.Parameter(torch.zeros(1, window_size + 1, d_model))
            self.layers = nn.ModuleList(
                [PreLNEncoderBlock(d_model, n_heads, ff_dim, dropout) for _ in range(n_layers)]
            )
            nn.init.normal_(self.cls_token, std=0.02)
            nn.init.normal_(self.pos_emb, std=0.02)
        else:
            self.cls_token = None
            self.pos_emb = None
            self.layers = None

        self.head_norm = nn.LayerNorm(d_model)
        self.head = nn.Linear(d_model, num_classes)

    def forward(
        self,
        x_bytes: torch.Tensor,
        x_num: torch.Tensor,
        x_fc: torch.Tensor,
        return_attn: bool = False,
    ) -> torch.Tensor | tuple[torch.Tensor, torch.Tensor | None]:
        parts: list[torch.Tensor] = []
        if self.cnn is not None:
            parts.append(self.cnn(x_bytes))
        parts.append(F.gelu(self.num_proj(x_num)))
        parts.append(self.fc_emb(x_fc))
        tokens = F.gelu(self.token_proj(torch.cat(parts, dim=-1)))  # (B, T, d_model)

        if self.variant == "cnn_only":
            pooled = tokens.mean(dim=1)
            logits = self.head(self.head_norm(pooled))
            return (logits, None) if return_attn else logits

        b = tokens.size(0)
        cls = self.cls_token.expand(b, -1, -1)
        seq = torch.cat([cls, tokens], dim=1) + self.pos_emb[:, : tokens.size(1) + 1, :]

        last_attn = None
        for idx, layer in enumerate(self.layers):
            want_w = return_attn and (idx == len(self.layers) - 1)
            seq, last_attn = layer(seq, need_weights=want_w)

        cls_out = self.head_norm(seq[:, 0, :])
        logits = self.head(cls_out)
        if return_attn:
            # Return [CLS] attention over the T packet tokens: (B, T)
            cls_attn = last_attn[:, 0, 1:] if last_attn is not None else None
            return logits, cls_attn
        return logits
