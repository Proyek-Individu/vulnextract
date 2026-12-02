"""Dataset-level checks for statement feature frames."""
from collections import Counter

import pandas as pd


def validate_feature_frame(df: pd.DataFrame) -> dict:
    errors = Counter()
    if df.empty:
        return {}
    ids = df.statement_id.astype(str)
    errors["duplicate_statement_id"] += int(ids.duplicated().sum())
    by_id = {str(row.statement_id): row for row in df.itertuples()}
    child_counts = df.parent_statement_id.fillna("").astype(str).value_counts().to_dict()
    for row in df.itertuples():
        parent_id = "" if pd.isna(row.parent_statement_id) else str(row.parent_statement_id)
        if parent_id and parent_id not in by_id:
            errors["orphan_parent"] += 1
        elif parent_id:
            parent = by_id[parent_id]
            if int(row.nesting_depth) != int(parent.nesting_depth) + 1:
                errors["nesting_depth"] += 1
        if int(row.num_direct_children) != int(child_counts.get(str(row.statement_id), 0)):
            errors["num_direct_children"] += 1
        if int(row.num_source_lines) != int(row.line_end) - int(row.line_start) + 1:
            errors["num_source_lines"] += 1
        if int(row.char_length) != len(str(row.raw_text)):
            errors["char_length"] += 1
        if row.uses_only_literals and int(row.num_variables_used) != 0:
            errors["uses_only_literals"] += 1
    for col in df.columns:
        errors[f"null:{col}"] += int(df[col].isna().sum()) if col not in {"parent_statement_id", "top_level_call_name"} else 0
        errors[f"non_scalar:{col}"] += int(df[col].map(lambda x: isinstance(x, (list, tuple, dict, set))).sum())
    conflicts = df.groupby(["cve_id", "commit_hash", "file_path", "raw_text"], dropna=False).label.nunique()
    errors["label_conflict"] += int((conflicts > 1).sum())
    return {name: count for name, count in errors.items() if count}
