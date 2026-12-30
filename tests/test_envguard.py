"""Unit tests for envguard."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from envguard.checker import check_env, diff_env, generate_example, scan_secrets, sync_env
from envguard.cli import main
from envguard.parser import parse_env_text
from envguard.rules import validate_value


class ParserTests(unittest.TestCase):
    def test_parses_basic_and_quoted_values(self) -> None:
        text = """
        # Comment line
        export PORT=8080
        APP_NAME="My App" # trailing comment
        SINGLE='hello world'
        EMPTY=
        """
        entries, warnings = parse_env_text(text)
        self.assertEqual(warnings, [])
        self.assertEqual(entries["PORT"].value, "8080")
        self.assertEqual(entries["APP_NAME"].value, "My App")
        self.assertTrue(entries["APP_NAME"].quoted)
        self.assertEqual(entries["SINGLE"].value, "hello world")
        self.assertEqual(entries["EMPTY"].value, "")

    def test_parses_inline_and_preceding_rules(self) -> None:
        text = """
        # @envguard: type=port required
        PORT=3000
        DATABASE_URL=https://example.com # @envguard: type=url
        """
        entries, _ = parse_env_text(text)
        self.assertEqual(entries["PORT"].rules, {"type": "port", "required": True})
        self.assertEqual(entries["DATABASE_URL"].rules, {"type": "url"})

    def test_reports_malformed_and_duplicate_lines(self) -> None:
        text = "BAD_LINE\nA=1\nA=2\n"
        entries, warnings = parse_env_text(text)
        self.assertEqual(entries["A"].value, "2")
        self.assertEqual(len(warnings), 2)


class RulesTests(unittest.TestCase):
    def test_type_validators(self) -> None:
        self.assertEqual(validate_value("PORT", "8080", {"type": "port"}), [])
        self.assertTrue(validate_value("PORT", "99999", {"type": "port"}))
        self.assertEqual(validate_value("DEBUG", "true", {"type": "bool"}), [])
        self.assertTrue(validate_value("DEBUG", "maybe", {"type": "bool"}))
        self.assertEqual(validate_value("SITE", "https://example.com", {"type": "url"}), [])
        self.assertTrue(validate_value("SITE", "not-a-url", {"type": "url"}))
        self.assertEqual(validate_value("ADMIN", "a@b.com", {"type": "email"}), [])
        self.assertTrue(validate_value("ADMIN", "nope", {"type": "email"}))
        self.assertEqual(validate_value("MODE", "prod", {"enum": "dev,prod"}), [])
        self.assertTrue(validate_value("MODE", "staging", {"enum": "dev,prod"}))
        self.assertTrue(validate_value("SECRET", "abc", {"minlen": "8"}))


class CheckerAndCliTests(unittest.TestCase):
    def test_check_env_detects_missing_extra_and_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example = root / ".env.example"
            env = root / ".env"

            example.write_text(
                "# @envguard: type=port required\nPORT=3000\n"
                "API_URL=https://api.example.com # @envguard: type=url\n"
                "MISSING_KEY=value\n",
                encoding="utf-8",
            )
            env.write_text(
                "PORT=abc\nAPI_URL=https://api.example.com\nEXTRA_KEY=1\n",
                encoding="utf-8",
            )

            report = check_env(env, example)
            self.assertFalse(report.ok)
            codes = {f.code for f in report.findings}
            self.assertIn("MISSING_KEY", codes)
            self.assertIn("INVALID_VALUE", codes)
            self.assertIn("EXTRA_KEY", codes)

    def test_scan_secrets_and_generate_example(self) -> None:
        fake_openai = "sk-" + "a1b2c3d4" * 4
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env = root / ".env"
            env.write_text(
                f"APP_ENV=development\nOPENAI_API_KEY={fake_openai}\nPORT=3000\n",
                encoding="utf-8",
            )

            scan_report = scan_secrets(env)
            self.assertFalse(scan_report.ok)
            self.assertEqual(scan_report.errors[0].code, "SECRET_DETECTED")

            example_text = generate_example(env)
            self.assertNotIn(fake_openai, example_text)
            self.assertIn("OPENAI_API_KEY=your_openai_api_key_here", example_text)
            self.assertIn("APP_ENV=development", example_text)

    def test_cli_json_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example = root / ".env.example"
            env = root / ".env"
            example.write_text("PORT=3000 # @envguard: type=port\n", encoding="utf-8")
            env.write_text("PORT=3000\n", encoding="utf-8")

            rc = main(["check", "--env", str(env), "--example", str(example), "--json"])
            self.assertEqual(rc, 0)

            out = root / ".env.generated"
            rc_init = main(["init", "--env", str(env), "--output", str(out)])
            self.assertEqual(rc_init, 0)
            self.assertTrue(out.exists())
            payload = json.loads(json.dumps(check_env(env, example).to_dict()))
            self.assertTrue(payload["ok"])

    def test_sync_env_dry_run_and_append(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            example = root / ".env.example"
            env = root / ".env"

            example.write_text(
                "PORT=3000\nNEW_FLAG=true\nGREETING=\"hello world\"\n",
                encoding="utf-8",
            )
            env.write_text("# Keep my comment\nPORT=8080\n", encoding="utf-8")

            preview = sync_env(env, example, dry_run=True)
            self.assertEqual(preview, ["NEW_FLAG", "GREETING"])
            self.assertNotIn("NEW_FLAG", env.read_text(encoding="utf-8"))

            rc = main(["sync", "--env", str(env), "--example", str(example)])
            self.assertEqual(rc, 0)
            updated = env.read_text(encoding="utf-8")
            self.assertIn("# Keep my comment", updated)
            self.assertIn("PORT=8080", updated)
            self.assertIn("NEW_FLAG=true", updated)
            self.assertIn('GREETING="hello world"', updated)

            # Second sync should be a no-op.
            self.assertEqual(sync_env(env, example), [])

    def test_diff_env_redacts_by_default_and_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            left = root / ".env.staging"
            right = root / ".env.production"

            left.write_text("PORT=3000\nOLD_KEY=1\nAPI_TOKEN=stage_secret\n", encoding="utf-8")
            right.write_text("PORT=3000\nNEW_KEY=2\nAPI_TOKEN=prod_secret\n", encoding="utf-8")

            result = diff_env(left, right)
            self.assertTrue(result.has_changes)
            self.assertEqual(result.added, ["NEW_KEY"])
            self.assertEqual(result.removed, ["OLD_KEY"])
            self.assertEqual(result.changed, ["API_TOKEN"])

            redacted_dict = result.to_dict(show_values=False)
            self.assertNotIn("changes", redacted_dict)

            revealed_dict = result.to_dict(show_values=True)
            self.assertEqual(
                revealed_dict["changes"],
                {"API_TOKEN": {"left": "stage_secret", "right": "prod_secret"}},
            )

            self.assertEqual(main(["diff", str(left), str(right)]), 0)
            self.assertEqual(main(["diff", str(left), str(right), "--exit-code"]), 1)
            self.assertEqual(main(["diff", str(left), str(left), "--exit-code"]), 0)


if __name__ == "__main__":
    unittest.main()
