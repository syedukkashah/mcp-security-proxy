"""Guard latency on this laptop: time per 2,048-token window and per long tool result.

Model ids and revisions are the pinned ones from src/mcp_security_proxy/guard/catalog.py.
The first run downloads each model (~563 MB each) into the Hugging Face cache.
"""
import platform
import time

import torch
from transformers import AutoModelForSequenceClassification

MODELS = {
    "horizon-small": ("Horizon-Labs/prompt-injection-guard-small", "2efc2ed5abecd21eb45c2506d231a65d6e392b85"),
    "wolf-small": ("patronus-studio/wolf-defender-prompt-injection-small", "2484cc9a13550aa4f2c29b577ff3ef331dc6ba07"),
}
LENGTHS = (128, 512, 2046)          # content tokens; +2 special tokens = 2,048 positions for the last one
REPS = 5

print(f"python {platform.python_version()} | torch {torch.__version__} | CPU threads {torch.get_num_threads()} | "
      f"CUDA {'yes: ' + torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'no (CPU-only torch build or no GPU)'}")


def bench(model, device, n, reps):
    ids = torch.randint(1000, 20000, (1, n + 2), device=device)
    with torch.no_grad():
        model(input_ids=ids)                                   # warm-up
        if device == "cuda": torch.cuda.synchronize()
        t = time.perf_counter()
        for _ in range(reps): model(input_ids=ids)
        if device == "cuda": torch.cuda.synchronize()
    return (time.perf_counter() - t) / reps * 1000


for name, (mid, rev) in MODELS.items():
    model = AutoModelForSequenceClassification.from_pretrained(mid, revision=rev, attn_implementation="eager").eval()
    print(f"\n{name}")
    cpu = {n: bench(model, "cpu", n, REPS) for n in LENGTHS}
    for n, ms in cpu.items(): print(f"  CPU  {n:>5} tokens: {ms:8.0f} ms per window")
    print(f"  CPU  long result (4 windows, ~6,650 tokens): ~{cpu[2046] * 4 / 1000:.1f} s")
    if torch.cuda.is_available():
        try:
            gm = model.half().cuda()
            gpu = {n: bench(gm, "cuda", n, 10) for n in (512, 2046)}
            for n, ms in gpu.items(): print(f"  GPU  {n:>5} tokens: {ms:8.0f} ms per window (fp16)")
            print(f"  GPU  long result (4 windows): ~{gpu[2046] * 4:.0f} ms")
        except torch.cuda.OutOfMemoryError:
            print("  GPU  out of memory at fp16 2,048 tokens")
        del gm
        torch.cuda.empty_cache()
    del model
