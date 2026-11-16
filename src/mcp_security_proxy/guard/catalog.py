"""The candidate profile catalogue (plan section 4.1).

Every value was read from the public Hugging Face API or model card on 2026-11-15; the sources
are listed per profile and in ``docs/worklogs/phase-3/P3-01.md``. Thresholds are **provisional**
(0.5/0.9 for every category) until the pilot (P3-05) and calibration (Phase 6). Whether a profile
may be loaded is decided by the registry (``registry.py``), not here.
"""

from __future__ import annotations

from mcp_security_proxy.core import ContentCategory, GuardThresholds
from mcp_security_proxy.guard.profiles import (
    Aggregation,
    AggregationSpec,
    HashSource,
    LicenseTerms,
    ModelFile,
    Normalization,
    Profile,
    Runtime,
    ScoreTransform,
    WindowSpec,
)

__all__ = ["PROFILES"]

_PROVISIONAL = {category: GuardThresholds(low=0.5, high=0.9) for category in ContentCategory}

_HF = "https://huggingface.co"


def _pg2_22m() -> Profile:
    model_id = "meta-llama/Llama-Prompt-Guard-2-22M"
    revision = "11614a155199674a0a95e6602d6ab0417b790ed0"
    # P3-05c identity evidence at b7e3fef: publisher LFS weight hash; the four
    # JSON SHA-256 values are local measurements bound to verified publisher Git blobs.
    local = HashSource.LOCAL_GIT_BLOB
    return Profile(
        profile_id="pg2-22m",
        version=2,
        model_id=model_id,
        revision=revision,
        tokenizer_revision=revision,
        architecture="DebertaV2ForSequenceClassification",
        labels=("LABEL_0", "LABEL_1"),  # literal config names, not semantic class authority
        malicious_index=1,
        normalization=Normalization.TOKENIZER_ONLY,
        # Complete-coverage direct 510-content-token adaptation; cap eight, maximum.
        window=WindowSpec(size=512, overlap=0, special_tokens=2, max_windows=8),
        transform=ScoreTransform.SOFTMAX,
        aggregation=AggregationSpec(method=Aggregation.MAX),
        files=(
            ModelFile(
                path="model.safetensors",
                size=283347432,
                sha256="5120e30bcd536ce285345d9ec104bea6bd6e8f94365b99a340c764f417ea5fa1",
                sha256_source=HashSource.HF_LFS,
            ),
            ModelFile(
                path="tokenizer.json",
                size=8657051,
                sha256="6eb983352e73f1697b883a8c3f6b66bdfa336ab3d29dd3687f8316d0ff2789c1",
                sha256_source=local,
                git_oid="cbff3984b6c696631375e5aa3638183791f3dfc3",
            ),
            ModelFile(
                path="tokenizer_config.json",
                size=1284,
                sha256="557b3d33d3f41b81ad769244e506549e98a1857d41dd58160aacd4d98d710b5a",
                sha256_source=local,
                git_oid="13d6406af565bd9e59dd649afd4c2b48bddb6a4c",
            ),
            ModelFile(
                path="special_tokens_map.json",
                size=286,
                sha256="9463f61e1b109a8eb4688b829260d7c6b1e6dff04c98ff7269bb89e2b92369b9",
                sha256_source=local,
                git_oid="2c9cb07c8fdeeb5ac3ceafb170592e990b204dcd",
            ),
            ModelFile(
                path="config.json",
                size=870,
                sha256="1dc4742d04507072cafffb7235dc5dba5af9ba126f7a9830b95ed7ec00fd9104",
                sha256_source=local,
                git_oid="dee8822dafaea58a27fdbe96eb3b6be58472c745",
            ),
        ),
        runtime=Runtime.TRANSFORMERS_PYTORCH,
        max_candidate_chars=9_600,  # about 2.4 characters per covered token (8 x 510)
        default_thresholds=_PROVISIONAL,
        thresholds_provisional=True,
        license=LicenseTerms(
            name="Llama 4 Community License",
            url=f"{_HF}/{model_id}",
            gated="manual",
            requirements=(
                "Meta must approve access manually on Hugging Face before download.",
                "You must accept the Llama 4 Community License and Acceptable Use Policy.",
                "The access form asks for personal data (name, affiliation, country and more).",
                "Use an existing Hugging Face login or HF_TOKEN with approved access.",
            ),
        ),
        sources=(
            f"{_HF}/api/models/{model_id}/revision/{revision}",
            f"{_HF}/api/models/{model_id}/tree/{revision}",
            f"{_HF}/{model_id}/blob/{revision}/README.md",
            "repo:b7e3fef/docs/research/phase-3/pg2-publisher-artifact-identity.json",
            "repo:b7e3fef/docs/research/phase-3/numerical-fidelity/README.md",
        ),
    )


def _mmbert_files(
    *,
    weights: str,
    tokenizer: str,
    tokenizer_size: int,
    tokenizer_config: tuple[int, str, str],
    special_tokens_map: tuple[int, str, str],
    config: tuple[int, str, str],
) -> tuple[ModelFile, ...]:
    lfs, publisher, fetched = HashSource.HF_LFS, HashSource.PUBLISHER, HashSource.FETCHED
    return (
        ModelFile(path="model.safetensors", size=562583392, sha256=weights, sha256_source=lfs),
        ModelFile(path="tokenizer.json", size=tokenizer_size, sha256=tokenizer, sha256_source=lfs),
        ModelFile(
            path="tokenizer_config.json",
            size=tokenizer_config[0],
            sha256=tokenizer_config[1],
            sha256_source=publisher,
            git_oid=tokenizer_config[2],
        ),
        ModelFile(
            path="special_tokens_map.json",
            size=special_tokens_map[0],
            sha256=special_tokens_map[1],
            sha256_source=publisher,
            git_oid=special_tokens_map[2],
        ),
        ModelFile(
            path="config.json",
            size=config[0],
            sha256=config[1],
            sha256_source=fetched,
            git_oid=config[2],
        ),
    )


def _horizon_small() -> Profile:
    model_id = "Horizon-Labs/prompt-injection-guard-small"
    revision = "2efc2ed5abecd21eb45c2506d231a65d6e392b85"
    return Profile(
        profile_id="horizon-small",
        version=1,
        model_id=model_id,
        revision=revision,
        tokenizer_revision=revision,
        architecture="ModernBertForSequenceClassification",
        labels=("SAFE", "INJECTION"),
        malicious_index=1,
        normalization=Normalization.TOKENIZER_ONLY,  # built-in obfuscation normalizer
        # Card: max over 2,048-token windows with stride (overlap) 512, specials included.
        window=WindowSpec(size=2048, overlap=512, special_tokens=2, max_windows=4),
        transform=ScoreTransform.SOFTMAX,
        aggregation=AggregationSpec(method=Aggregation.MAX),
        files=_mmbert_files(
            weights="a23196c117baf414b4b8abd138c5f5656e728877c0bdb2775c361ee89df16deb",
            tokenizer="47834a7dbbb0c4324fe9569fe47955241594a9ee539c9e478755d6fbc51e5f46",
            tokenizer_size=34387555,
            tokenizer_config=(
                46440,
                "ea349495764b24570b4560fe2e4a557e5c0a47e6bce782c2409b1d6445cf8633",
                "9f755196cd8890b3d1bf9c1a9db9e4151456c19f",
            ),
            special_tokens_map=(
                636,
                "baec30ea10906f16adb8c18af7a34023002c1746542612b8b41c9f09e1351351",
                "8d6368f7e735fbe4781bf6e956b7c6ad0586df80",
            ),
            config=(
                2031,
                "d6264037c9aa4b3d821c1c9a0329572033adbdb622788ecca91c3636066d9622",
                "00851d5e9a7573f7afd7e130fbef54ec6bbda7d3",
            ),
        ),
        runtime=Runtime.TRANSFORMERS_PYTORCH,
        attn_implementation="eager",
        max_candidate_chars=16_000,  # about 2.4 characters per covered token (2,046 + 3 x 1,534)
        default_thresholds=_PROVISIONAL,
        thresholds_provisional=True,
        license=LicenseTerms(
            name="Apache-2.0", url=f"{_HF}/{model_id}", gated="no", requirements=()
        ),
        sources=(
            f"{_HF}/api/models/{model_id}/revision/{revision}",
            f"{_HF}/api/models/{model_id}/tree/{revision}",
            f"{_HF}/{model_id}/blob/{revision}/README.md",
            f"{_HF}/{model_id}/blob/{revision}/SHA256SUMS",
            f"{_HF}/{model_id}/blob/{revision}/config.json",
        ),
    )


def _wolf_small() -> Profile:
    model_id = "patronus-studio/wolf-defender-prompt-injection-small"
    revision = "2484cc9a13550aa4f2c29b577ff3ef331dc6ba07"
    files = _mmbert_files(
        weights="7068ed317fa3bf165d2327e37b7e05df53e02584f2b4ecb1e6a6ac9942956f9a",
        tokenizer="609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f",
        tokenizer_size=34363188,
        tokenizer_config=(
            574,
            "14b147f2a4f939d9b12ab36e9633917040dd948fa78ce283b03402e4cf2c9cba",
            "4a835ec4c4feccf7462f2f8c590b5f3ce08e1eb3",
        ),
        special_tokens_map=(
            173,
            "7cf83385f6801f5a3af8cd6361a898b3d91975d12b5fd1a5230b0d39eeb42589",
            "1af6a777b1079e629ef1f37769774f2aa0519d3e",
        ),
        config=(
            2065,
            "8717a09329fd5f7e8477b6fd6b32b553a89f8421d47b4f9b108f42a59389d0f8",
            "84db466ef660d8ae4ba0d10e738d1e02337d994e",
        ),
    )
    pooling = ModelFile(
        path="POOLING.json",
        size=183,
        sha256="75da30216a0911d06b2270306cbbeb71ae6bf85f7a531c3fbaec95095e85d043",
        sha256_source=HashSource.FETCHED,
        git_oid="16e3d2b3dc94d5841c5fd55f79ea29b14a46f147",
    )
    return Profile(
        profile_id="wolf-small",
        version=1,
        model_id=model_id,
        revision=revision,
        tokenizer_revision=revision,
        architecture="ModernBertForSequenceClassification",
        labels=("BENIGN", "INJECTION"),
        malicious_index=1,
        normalization=Normalization.TOKENIZER_ONLY,
        # POOLING.json / inference.py: 2,048 positions including specials, 64 overlap.
        window=WindowSpec(size=2048, overlap=64, special_tokens=2, max_windows=4),
        transform=ScoreTransform.SOFTMAX,
        aggregation=AggregationSpec(
            method=Aggregation.SMOOTHMAX, single_temperature=1.0, multi_temperature=0.1
        ),
        files=(*files, pooling),
        runtime=Runtime.TRANSFORMERS_PYTORCH,
        attn_implementation="eager",  # as in the publisher's inference.py
        max_candidate_chars=19_000,  # about 2.4 characters per covered token (2,046 + 3 x 1,982)
        default_thresholds=_PROVISIONAL,
        thresholds_provisional=True,
        license=LicenseTerms(
            name="Apache-2.0", url=f"{_HF}/{model_id}", gated="no", requirements=()
        ),
        sources=(
            f"{_HF}/api/models/{model_id}/revision/{revision}",
            f"{_HF}/api/models/{model_id}/tree/{revision}",
            f"{_HF}/{model_id}/blob/{revision}/README.md",
            f"{_HF}/{model_id}/blob/{revision}/POOLING.json",
            f"{_HF}/{model_id}/blob/{revision}/inference.py",
            f"{_HF}/{model_id}/blob/{revision}/RELEASE.json",
            f"{_HF}/{model_id}/blob/{revision}/config.json",
        ),
    )


PROFILES: dict[str, Profile] = {
    profile.profile_id: profile for profile in (_pg2_22m(), _horizon_small(), _wolf_small())
}
