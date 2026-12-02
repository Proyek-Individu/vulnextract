"""
Orchestrates the statement-level feature pipeline: for each vulnerability
dataset row, builds hierarchical statement trees and extracts context.md's
category A-F features for every statement, producing BOTH classes needed for
ML/DL training — not just vulnerable statements:

- "vulnerable": vulnerable_code's own statements, labeled via a recursive
  diff against fixed_code when fixed_code is available (label 0 = unchanged,
  1 = actually changed), or via sink-aware labeling when unpaired.
- "fixed": fixed_code's own statements, from a row where it differs from
  vulnerable_code or from an unpaired safe row (e.g. CVEFixes safety="safe")
  — always label 0, vulnerability_type forced to "none".
- "unchanged": rows where vulnerable_code was already identical to
  fixed_code (safe from the start) — always label 0, vulnerability_type
  forced to "none". Extracted once, not twice.
"""

from dataclasses import fields
import hashlib
import logging
import re
from pathlib import Path
import fnmatch
from typing import Dict, List, Optional, Tuple, Union

import pandas as pd

from .config import (
    DEFAULT_ALLOW_SYNTHETIC_FALLBACK,
    DEFAULT_FEATURES_OUTPUT_FILE,
    DEFAULT_MAX_ROWS,
    DEFAULT_FEATURE_FILE_FILTERS,
)
from .dataset_loader import load_dataset, normalize_dataframe
from .features.feature_extractor import extract_features
from .features.labeler import label_statements
from .features.langs import get_schema
from .features.models import FeaturePipelineStats, StatementRecord
from .features.tree_builder import build_statement_tree, flatten
from .output_writer import append_statement_features
from .feature_validation import validate_feature_frame

logger = logging.getLogger(__name__)

DUPLICATE_INPUT_KEY_COLUMNS = (
    "cve_id",
    "commit_hash",
    "language",
    "file",
    "method",
    "vulnerable_code",
    "fixed_code",
)
_MISSING_DUPLICATE_KEY_VALUE = object()

_STATEMENT_RECORD_COLUMNS: List[str] = [f.name for f in fields(StatementRecord)]
_INPUT_DEDUPE_COLUMNS = (
    "cve_id", "commit_hash", "language", "file", "method",
    "vulnerable_code", "fixed_code",
)


def _vulnerability_type_for_label(label: int, source_type: str) -> str:
    if int(label) == 0:
        return "none"
    value = str(source_type or "").strip()
    return "unknown" if not value or value.lower() in {"nan", "none"} else value


def _has_dangerous_sink(record: StatementRecord) -> bool:
    return bool(
        record.is_process_exec
        or record.is_db_query
        or record.is_dynamic_eval
        or record.is_deserialization
        or record.is_file_io
        or record.is_network_call
        or record.is_output_render
        or record.uses_string_concat_or_format
    )


class FeatureExtractionPipeline:
    """
    Produces a flat, labeled, per-statement feature table matching
    context.md's schema, scoped to context.md's target languages (Go,
    Python, JavaScript/TypeScript, PHP).
    """

    def __init__(
        self,
        max_rows: Optional[int] = DEFAULT_MAX_ROWS,
        allow_synthetic_fallback: bool = DEFAULT_ALLOW_SYNTHETIC_FALLBACK,
    ) -> None:
        self.max_rows = max_rows
        self.allow_synthetic_fallback = allow_synthetic_fallback

    def process_file(
        self,
        input_path: Union[str, Path],
        output_path: Optional[Union[str, Path]] = None,
        max_rows: Optional[int] = None,
    ) -> Tuple[pd.DataFrame, FeaturePipelineStats]:
        canonical_output_path = Path(DEFAULT_FEATURES_OUTPUT_FILE).resolve()
        if output_path is not None and Path(output_path).resolve() != canonical_output_path:
            raise ValueError(
                "Statement features are stored only in the shared output file "
                f"{canonical_output_path}; per-dataset output paths are not supported."
            )

        effective_max_rows = max_rows if max_rows is not None else self.max_rows
        df = load_dataset(
            input_path,
            max_rows=effective_max_rows,
            allow_synthetic_fallback=self.allow_synthetic_fallback,
        )

        output_df, stats = self.process_dataframe(df, dataset_id=str(input_path))

        append_statement_features(output_df, canonical_output_path)
        stats.skipped_duplicate_output_rows = int(
            output_df.attrs.get("skipped_duplicate_output_rows", 0)
        )

        return output_df, stats

    def process_dataframe(
        self,
        df: pd.DataFrame,
        dataset_id: Optional[str] = None,
    ) -> Tuple[pd.DataFrame, FeaturePipelineStats]:
        dataset_id = dataset_id or str(df.attrs.get("dataset_id", ""))
        df = normalize_dataframe(df, allow_synthetic_fallback=self.allow_synthetic_fallback)
        skipped_advisory = int(df.attrs.get("skipped_advisory_no_commit_diff", 0))
        normalized_input_rows = len(df)
        duplicate_mask = df.duplicated(subset=list(_INPUT_DEDUPE_COLUMNS), keep="first")
        skipped_duplicate_inputs = int(duplicate_mask.sum())
        if skipped_duplicate_inputs:
            df = df.loc[~duplicate_mask].copy()
        stats = FeaturePipelineStats(
            total_input_rows=normalized_input_rows + skipped_advisory,
            skipped_advisory_no_commit_diff=skipped_advisory,
            skipped_duplicate_input_rows=skipped_duplicate_inputs,
        )
        rows: List[dict] = []
        seen_input_keys = set()

        for index, row in df.iterrows():
            raw_lang = str(row.get("language", "") or "").strip().lower()
            file_path = str(row.get("file", "") or "").replace("\\", "/")
            has_source_path = bool(file_path) and not re.fullmatch(r"file_\d+\.txt", file_path, re.IGNORECASE)
            target_languages = {"go", "python", "javascript", "typescript", "php"}
            if raw_lang not in target_languages and raw_lang not in {"", "unknown", "none", "nan"}:
                stats.skipped_unsupported_language += 1
                continue
            if has_source_path:
                lower_path = file_path.lower()
                patterns = DEFAULT_FEATURE_FILE_FILTERS.get("excluded_patterns", [])
                excluded = any(
                    (pattern.endswith("/") and pattern.lower() in lower_path)
                    or ("*" in pattern and fnmatch.fnmatch(lower_path.rsplit("/", 1)[-1], pattern.lower()))
                    for pattern in patterns
                )
                if excluded:
                    stats.skipped_minified_vendor += 1
                    continue
                all_extensions = {
                    str(ext).lower()
                    for extensions in DEFAULT_FEATURE_FILE_FILTERS.get("extensions", {}).values()
                    for ext in extensions
                }
                suffix = Path(file_path).suffix.lower()
                if suffix not in all_extensions:
                    stats.skipped_non_code_extensions[suffix or "<none>"] = (
                        stats.skipped_non_code_extensions.get(suffix or "<none>", 0) + 1
                    )
                    continue
                allowed = DEFAULT_FEATURE_FILE_FILTERS.get("extensions", {}).get(raw_lang)
                if allowed is not None and suffix not in {str(ext).lower() for ext in allowed}:
                    stats.skipped_non_code_extensions[suffix or "<none>"] = (
                        stats.skipped_non_code_extensions.get(suffix or "<none>", 0) + 1
                    )
                    continue
            if raw_lang in {"", "unknown", "none", "nan"}:
                stats.skipped_unknown_language += 1
                continue
            schema = get_schema(raw_lang)
            if schema is None:
                logger.warning(f"Unsupported/out-of-scope language '{raw_lang}' at row {index}")
                stats.skipped_unsupported_language += 1
                continue

            language = "typescript" if raw_lang in ("typescript", "ts", "tsx") else schema.language

            vulnerable_code = row.get("vulnerable_code")
            fixed_code = row.get("fixed_code")
            has_vulnerable_code = isinstance(vulnerable_code, str) and bool(vulnerable_code.strip())
            has_fixed_code = isinstance(fixed_code, str) and bool(fixed_code.strip())

            if not has_vulnerable_code and not has_fixed_code:
                stats.skipped_no_code += 1
                continue

            row_meta: Dict[str, str] = {
                "cve_id": str(row.get("cve_id", "") or ""),
                "vulnerability_type": str(row.get("vulnerability_type", "") or ""),
                "commit_hash": str(row.get("commit_hash", "") or ""),
                "repo": str(row.get("repo", "") or ""),
                "file": str(row.get("file", "") or ""),
                "method": str(row.get("method", "") or ""),
            }
            cve_id = base_meta["cve_id"].strip() or f"ROW-{index}"
            commit_prefix = base_meta["commit_hash"].strip()[:8] or "nohash00"
            row_material = "\0".join(str(row.get(col, "") or "") for col in (
                "cve_id", "commit_hash", "language", "repo", "file", "method",
                "vulnerable_code", "fixed_code",
            ))
            namespace_material = f"{dataset_id}\0{row_material}"
            dataset_namespace = hashlib.sha256(namespace_material.encode("utf-8")).hexdigest()
            id_base = (
                f"{cve_id}:{commit_prefix}:{dataset_namespace}:"
                f"{base_meta['repo']}:{base_meta['file']}:{base_meta['method']}:{index}"
            )
            is_unchanged = has_vulnerable_code and has_fixed_code and vulnerable_code.strip() == fixed_code.strip()

            def build_tree(source_code, id_prefix):
                unknown_counts = stats.unknown_statement_nodes.setdefault(language, {})
                return build_statement_tree(
                    source_code,
                    language,
                    schema,
                    id_prefix,
                    unknown_node_counts=unknown_counts,
                )

            try:
                if is_unchanged:
                    safe_meta = {**base_meta, "vulnerability_type": "none"}
                    safe_roots, _safe_source = build_tree(vulnerable_code, f"{id_base}:unchanged")
                    if not safe_roots:
                        stats.skipped_no_code += 1
                        continue
                    self._emit(safe_roots, schema, language, safe_meta, "unchanged", force_label_zero=True, rows=rows, stats=stats)

                elif has_vulnerable_code and has_fixed_code:
                    v_roots, v_source = build_tree(vulnerable_code, f"{id_base}:vulnerable")
                    f_roots, f_source = build_tree(fixed_code, f"{id_base}:fixed_ref")
                    label_statements(v_roots, f_roots, v_source, f_source)
                    self._emit(v_roots, schema, language, base_meta, "vulnerable", force_label_zero=False, rows=rows, stats=stats)

                    fixed_safe_meta = {**base_meta, "vulnerability_type": "none"}
                    fixed_safe_roots, _fs_source = build_tree(fixed_code, f"{id_base}:fixed")
                    self._emit(fixed_safe_roots, schema, language, fixed_safe_meta, "fixed", force_label_zero=True, rows=rows, stats=stats)

                    if not v_roots and not fixed_safe_roots:
                        stats.skipped_no_code += 1

                elif has_vulnerable_code and not has_fixed_code:
                    # Unpaired vulnerable row (e.g. code_vulnerabilities.csv or CVEFixes safety="vulnerable")
                    v_roots, _v_source = build_tree(vulnerable_code, f"{id_base}:vulnerable")
                    if not v_roots:
                        stats.skipped_no_code += 1
                        continue
                    self._emit_unpaired_vulnerable(v_roots, schema, language, base_meta, rows=rows, stats=stats)

                else:
                    # Unpaired safe/fixed row (e.g. CVEFixes safety="safe")
                    fixed_safe_meta = {**base_meta, "vulnerability_type": "none"}
                    fixed_safe_roots, _fs_source = build_tree(fixed_code, f"{id_base}:fixed")
                    if not fixed_safe_roots:
                        stats.skipped_no_code += 1
                        continue
                    self._emit(fixed_safe_roots, schema, language, fixed_safe_meta, "fixed", force_label_zero=True, rows=rows, stats=stats)

            except Exception as e:
                logger.warning(f"Statement extraction failed at row {index}: {e}")
                stats.skipped_extraction_failure += 1
                continue

            if not v_roots:
                stats.skipped_no_code += 1
                continue

            label_statements(v_roots, f_roots, v_source, f_source)

            flat_nodes = flatten(v_roots)
            id_to_node = {n.statement_id: n for n in flat_nodes}

            for node in flat_nodes:
                record = extract_features(node, id_to_node, schema, language, row_meta)
                rows.append(record.__dict__)
                if record.label:
                    stats.total_positive_labels += 1

        output_df = pd.DataFrame(rows)
        stats.total_output_rows = len(output_df)
        validation_errors = validate_feature_frame(output_df)
        if validation_errors:
            logger.warning("Feature validation issues for dataset %s: %s", dataset_id, validation_errors)

        for language_name, node_counts in sorted(stats.unknown_statement_nodes.items()):
            for node_type, count in sorted(node_counts.items()):
                logger.warning(
                    "Unknown statement node skipped: language=%s type=%s count=%d",
                    language_name,
                    node_type,
                    count,
                )

        return output_df, stats

    @staticmethod
    def _emit(
        roots,
        schema,
        language: str,
        row_meta: Dict[str, str],
        origin: str,
        force_label_zero: bool,
        rows: List[dict],
        stats: FeaturePipelineStats,
    ) -> None:
        if not roots:
            return

        flat_nodes = flatten(roots)
        if force_label_zero:
            for node in flat_nodes:
                node.label = 0
        id_to_node = {n.statement_id: n for n in flat_nodes}

        for node in flat_nodes:
            record = extract_features(node, id_to_node, schema, language, row_meta, origin=origin)
            record.vulnerability_type = _vulnerability_type_for_label(
                record.label, row_meta.get("vulnerability_type", "")
            )
            rows.append(record.__dict__)
            if record.label:
                stats.total_positive_labels += 1
            if origin == "vulnerable":
                stats.total_from_vulnerable_side += 1
            elif origin == "fixed":
                stats.total_from_fixed_side += 1
            elif origin == "unchanged":
                stats.total_from_unchanged_rows += 1

    @staticmethod
    def _emit_unpaired_vulnerable(
        roots,
        schema,
        language: str,
        row_meta: Dict[str, str],
        rows: List[dict],
        stats: FeaturePipelineStats,
    ) -> None:
        """
        Emits statements for a vulnerable row that has no `fixed_code` to diff
        against. If the code contains multiple statements and at least one
        matches a Category D dangerous sink/concat signature, only those sink
        statements receive label=1 (while non-sink boilerplate receives label=0).
        Otherwise (e.g. a single-statement snippet or a vulnerability pattern
        outside the sink dictionary), all statements in the vulnerable snippet
        receive label=1.
        """
        if not roots:
            return

        flat_nodes = flatten(roots)
        id_to_node = {n.statement_id: n for n in flat_nodes}
        records = [
            extract_features(node, id_to_node, schema, language, row_meta, origin="vulnerable")
            for node in flat_nodes
        ]

        sink_Flags = [_has_dangerous_sink(r) for r in records]
        if len(records) > 1 and any(sink_Flags):
            for rec, is_sink in zip(records, sink_Flags):
                rec.label = 1 if is_sink else 0
        else:
            for rec in records:
                rec.label = 1

        for rec in records:
            rec.vulnerability_type = _vulnerability_type_for_label(
                rec.label, row_meta.get("vulnerability_type", "")
            )

        for rec in records:
            rows.append(rec.__dict__)
            if rec.label:
                stats.total_positive_labels += 1
            stats.total_from_vulnerable_side += 1
