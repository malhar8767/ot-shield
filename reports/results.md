# OT-Shield Model Evaluation (Held-out Test Capture)

| Model | Macro-F1 | benign | recon | unauthorized_write | flood_dos | CPU Latency (ms/win) |
|---|---:|---:|---:|---:|---:|---:|
| RandomForest | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 12.505 |
| CNN-only | 0.9971 | 1.0000 | 0.9972 | 0.9910 | 1.0000 | 1.186 |
| Transformer-only | 0.9985 | 1.0000 | 0.9986 | 0.9955 | 1.0000 | 0.958 |
| Hybrid (CNN+Transformer) | 0.9985 | 1.0000 | 0.9986 | 0.9955 | 1.0000 | 2.194 |
