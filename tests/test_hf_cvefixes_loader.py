import tempfile
import unittest
from pathlib import Path

import pandas as pd

from src.dataset_loader import normalize_dataframe
from src.dataset_loader import _extract_method_name
from src.feature_pipeline import FeatureExtractionPipeline
from src.features.feature_extractor import extract_features
from src.features.langs import get_schema
from src.features.tree_builder import build_statement_tree, flatten
from src.output_writer import append_statement_features


class TestHuggingFaceCvefixesAliases(unittest.TestCase):
    def test_method_fallback_does_not_mistake_control_flow_for_function(self):
        self.assertEqual(_extract_method_name("if (request.url) { return; }", "snippet_0"), "snippet_0")
        self.assertEqual(_extract_method_name("return mysqli_query($db, $sql);", "snippet_1"), "snippet_1")
        self.assertEqual(_extract_method_name("echo langHdl('en');", "snippet_2"), "snippet_2")

    def test_paired_hf_columns_map_repo_paths_cwe_hash_and_function(self):
        raw = pd.DataFrame([{
            "cve_id": "CVE-2024-0001",
            "hash": "1234567890abcdef",
            "repo_url": "https://github.com/acme/project.git",
            "file_paths": "['src/a.js' 'src/b.js']",
            "language": "JavaScript",
            "cwe_id": "CWE-79",
            "cwe_name": "Cross-site Scripting",
            "vulnerable_code": "function render(input) { return input; }",
            "fixed_code": "function render(input) { return escape(input); }",
        }])

        normalized = normalize_dataframe(raw)
        row = normalized.iloc[0]
        self.assertEqual(row["repo"], "acme/project")
        self.assertEqual(row["file"], "src/a.js;src/b.js")
        self.assertEqual(row["method"], "render")
        self.assertEqual(row["vulnerability_type"], "XSS")
        self.assertEqual(row["commit_hash"], "1234567890abcdef")

    def test_multi_file_diff_is_normalized_into_per_file_rows(self):
        diff = """diff --git a/src/a.js b/src/a.js
index 1..2 100644
--- a/src/a.js
+++ b/src/a.js
@@ -1 +1 @@
-function a(x) { return sink(x); }
+function a(x) { return x; }
diff --git a/src/b.php b/src/b.php
index 3..4 100644
--- a/src/b.php
+++ b/src/b.php
@@ -1 +1 @@
-function b($x) { return sink($x); }
+function b($x) { return $x; }
"""
        normalized = normalize_dataframe(pd.DataFrame([{
            "cve_id": "CVE-2024-0005",
            "hash": "abcdef0123456789",
            "repo_url": "https://github.com/acme/project",
            "file_paths": "['src/a.js' 'src/b.php']",
            "language": "mixed",
            "cwe_id": "CWE-79",
            "diff_with_context": diff,
            "vulnerable_code": "combined-vulnerable",
            "fixed_code": "combined-fixed",
        }]))
        self.assertEqual(normalized["file"].tolist(), ["src/a.js", "src/b.php"])
        self.assertEqual(normalized["language"].tolist(), ["javascript", "php"])
        self.assertEqual(normalized["vulnerable_code"].tolist(), [
            "function a(x) { return sink(x); }",
            "function b($x) { return sink($x); }",
        ])
        self.assertEqual(normalized["fixed_code"].tolist(), [
            "function a(x) { return x; }",
            "function b($x) { return $x; }",
        ])

        # The CLI normalizes in load_dataset and again in process_dataframe.
        # The full diff is retained on each per-file row, so a second expansion
        # would multiply rows and memory use by the number of files.
        normalized_again = normalize_dataframe(normalized)
        self.assertEqual(normalized_again["file"].tolist(), ["src/a.js", "src/b.php"])
        self.assertEqual(normalized_again["vulnerable_code"].tolist(), normalized["vulnerable_code"].tolist())

    def test_unmapped_cwe_is_retained_and_missing_cwe_becomes_unknown_for_positive(self):
        with_cwe = normalize_dataframe(pd.DataFrame([{
            "cve_id": "CVE-2024-0002",
            "hash": "abcdef0123456789",
            "language": "javascript",
            "cwe_id": "CWE-999",
            "vulnerable_code": "function f(x) { return sink(x); }",
            "fixed_code": "function f(x) { return x; }",
        }]))
        self.assertEqual(with_cwe.loc[0, "vulnerability_type"], "CWE-999")

        numeric_cwe = normalize_dataframe(pd.DataFrame([{
            "cwe_id": 79,
            "vulnerable_code": "function f() { return 1; }",
            "fixed_code": "function f() { return 2; }",
        }]))
        self.assertEqual(numeric_cwe.loc[0, "vulnerability_type"], "XSS")

        no_cwe, _stats = FeatureExtractionPipeline().process_dataframe(pd.DataFrame([{
            "cve_id": "CVE-2024-0003",
            "commit_hash": "0123456789abcdef",
            "language": "javascript",
            "vulnerable_code": "function f(x) { return sink(x); }",
            "fixed_code": "function f(x) { return x; }",
        }]))
        positive = no_cwe.loc[no_cwe["label"] == 1]
        self.assertGreater(len(positive), 0)
        self.assertEqual(set(positive["vulnerability_type"]), {"unknown"})

        single_snippet = normalize_dataframe(pd.DataFrame([{
            "cve_id": "CVE-2024-0006",
            "code": "function f(x) { return query(x); }",
            "language": "javascript",
            "cwe_id": "CWE-89",
        }]))
        self.assertEqual(single_snippet.loc[0, "vulnerability_type"], "SQL Injection")

        placeholder_type = normalize_dataframe(pd.DataFrame([{
            "vulnerability_type": "unknown",
            "cwe_id": "CWE-79",
            "vulnerable_code": "function f() { return 1; }",
            "fixed_code": "function f() { return 2; }",
        }]))
        self.assertEqual(placeholder_type.loc[0, "vulnerability_type"], "XSS")

    def test_statement_ids_start_with_cve_hash_and_separate_dataset_runs(self):
        pipeline = FeatureExtractionPipeline()
        outputs = []
        for dataset_id, code in (
            ("dataset-A.csv", "function f(x) { return x; }"),
            ("dataset-B.csv", "function f(x) { return x + 1; }"),
        ):
            frame = pd.DataFrame([{
                "cve_id": "CVE-2024-0004",
                "commit_hash": "deadbeef12345678",
                "language": "javascript",
                "vulnerable_code": code,
                "fixed_code": "",
            }])
            output, _stats = pipeline.process_dataframe(frame, dataset_id=dataset_id)
            self.assertTrue(output.iloc[0]["statement_id"].startswith("CVE-2024-0004:deadbeef:"))
            outputs.append(output)

        with tempfile.TemporaryDirectory(prefix="vulnextract-writer-") as temp_dir:
            output_path = Path(temp_dir) / "features.csv"
            for output in outputs:
                append_statement_features(output, output_path)
            written = pd.read_csv(output_path, dtype=str, keep_default_na=False)
        self.assertEqual(len(written), 2)
        self.assertEqual(written["statement_id"].nunique(), 2)


class TestCallTargetStandardLibraries(unittest.TestCase):
    def test_php_builtins_and_construct_are_classified_as_stdlib(self):
        source = """<?php
function f($value) {
  isset($value);
  header('X-Test: 1');
  mysql_real_escape_string($value);
  preg_replace('/a/', 'b', $value);
  mysqli_query($db, $value);
  var_export($value);
  empty($value);
}
"""
        schema = get_schema("php")
        roots, _source_bytes = build_statement_tree(source, "php", schema, "test")
        nodes = flatten(roots)
        records = [
            extract_features(node, {item.statement_id: item for item in nodes}, schema, "php", {})
            for node in nodes
        ]
        by_call = {record.top_level_call_name: record.call_target_kind for record in records}
        for name in ("isset", "header", "mysql_real_escape_string", "preg_replace", "empty", "mysqli_query", "var_export"):
            self.assertEqual(by_call[name], "stdlib")

    def test_meekrodb_sql_and_php_include_file_network_split(self):
        source = """<?php function f($url, $path, $db) {
DB::update('users', ['x' => 1]); DB::query('SELECT 1'); DB::queryFirst('SELECT 1');
include $path; require_once $path; file_get_contents(SECUREPATH.'/secret.txt');
file_get_contents('https://example.test/a');
}"""
        schema = get_schema("php")
        roots, _ = build_statement_tree(source, "php", schema, "test")
        records = [extract_features(n, {x.statement_id: x for x in flatten(roots)}, schema, "php", {}) for n in flatten(roots)]
        by_text = {r.raw_text: r for r in records}
        db_rows = [r for r in records if r.raw_text.startswith("DB::")]
        self.assertEqual(len(db_rows), 3)
        self.assertTrue(all(r.is_db_query for r in db_rows))
        include_rows = [r for r in records if "include" in r.raw_text or "require_once" in r.raw_text]
        self.assertTrue(all(r.is_file_io and not r.is_dynamic_eval and r.is_dynamic_include for r in include_rows),
                        [(r.raw_text, r.is_file_io, r.is_dynamic_eval, r.is_dynamic_include) for r in include_rows])
        contents = [r for r in records if "file_get_contents" in r.raw_text]
        local = next(r for r in contents if "SECUREPATH" in r.raw_text)
        remote = next(r for r in contents if "https://" in r.raw_text)
        self.assertTrue(local.is_file_io)
        self.assertFalse(local.is_network_call)
        self.assertTrue(remote.is_network_call)
        literal_roots, _ = build_statement_tree('<?php function f(){ require "connect.php"; }', "php", schema, "literal")
        literal = next(r for r in [extract_features(n, {x.statement_id: x for x in flatten(literal_roots)}, schema, "php", {}) for n in flatten(literal_roots)] if "require" in r.raw_text)
        self.assertTrue(literal.is_file_io)
        self.assertFalse(literal.is_dynamic_include)

    def test_destructured_node_child_process_exec_is_sink_and_stdlib(self):
        schema = get_schema("javascript")
        source = "function f(cmd) { const { exec: run } = require('child_process'); run(cmd); }"
        roots, _ = build_statement_tree(source, "javascript", schema, "test")
        flat = flatten(roots)
        records = [extract_features(n, {x.statement_id: x for x in flat}, schema, "javascript", {}) for n in flat]
        run = next(r for r in records if r.top_level_call_name == "run")
        self.assertTrue(run.is_process_exec)
        self.assertEqual(run.call_target_kind, "stdlib")

    def test_await_exec_from_hunk_without_import_is_recognized(self):
        schema = get_schema("javascript")
        roots, _ = build_statement_tree("async function f() { await exec(`npm ${bin}`); }", "javascript", schema, "test")
        flat = flatten(roots)
        row = next(extract_features(n, {x.statement_id: x for x in flat}, schema, "javascript", {}) for n in flat if "exec" in n.ast_node.text.decode())
        self.assertTrue(row.is_process_exec)
        self.assertEqual(row.call_target_kind, "stdlib")

    def test_hf_diff_does_not_trust_function_name_metadata(self):
        diff = """diff --git a/a.php b/a.php
--- a/a.php
+++ b/a.php
@@ -1 +1 @@
-old();
+require_once('x');
"""
        normalized = normalize_dataframe(pd.DataFrame([{
            "repo_url": "https://github.com/a/b", "file_paths": "['a.php']",
            "function_name": "mysqli_query", "diff_with_context": diff,
            "vulnerable_code": "old();", "fixed_code": "require_once('x');",
        }]))
        self.assertTrue(normalized.loc[0, "method"].startswith("snippet_"))

    def test_node_require_exec_are_stdlib(self):
        schema = get_schema("javascript")
        roots, _ = build_statement_tree("function f() { const cp = require('child_process'); require('fs'); cp.exec('cmd'); }", "javascript", schema, "test")
        records = [extract_features(n, {x.statement_id: x for x in flatten(roots)}, schema, "javascript", {}) for n in flatten(roots)]
        kinds = {r.top_level_call_name: r.call_target_kind for r in records}
        self.assertEqual(kinds["require"], "stdlib")
        self.assertEqual(kinds["cp.exec"], "stdlib")

    def test_python_stdlib_names_come_from_runtime_registry(self):
        schema = get_schema("python")
        self.assertIn("asyncio", schema.stdlib_prefixes)
        self.assertIn("json", schema.stdlib_prefixes)
        self.assertIn("print", schema.stdlib_call_names)
        self.assertIn("classmethod", schema.stdlib_call_names)

    def test_ambiguous_source_without_extension_no_longer_defaults_to_python(self):
        from src.dataset_loader import infer_language_from_code
        self.assertEqual(infer_language_from_code("opaque payload"), "unknown")


class TestCanonicalExpressionStatementName(unittest.TestCase):
    def test_expression_statement_fallback_uses_expr_stmt_for_all_schemas(self):
        examples = {
            "python": "def f(x):\n    x + 1\n",
            "javascript": "function f(x) { x + 1; }",
            "typescript": "function f(x: number) { x + 1; }",
            "php": "<?php function f($x) { $x + 1; }",
        }
        for language, source in examples.items():
            with self.subTest(language=language):
                schema = get_schema(language)
                self.assertEqual(schema.statement_type_map["expression_statement"], "expr_stmt")
                roots, _source_bytes = build_statement_tree(source, language, schema, "test")
                self.assertIn("expr_stmt", [node.statement_type for node in flatten(roots)])


if __name__ == "__main__":
    unittest.main()
