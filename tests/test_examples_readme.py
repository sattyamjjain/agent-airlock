"""Keep examples/README.md in sync with the examples directory."""

from pathlib import Path

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
README = EXAMPLES_DIR / "README.md"


def test_every_example_is_listed_in_readme() -> None:
        readme = README.read_text(encoding="utf-8")
        missing = [
                path.name
                for path in sorted(EXAMPLES_DIR.glob("*.py"))
                if path.name not in readme
        ]
        assert not missing, f"examples/README.md does not list: {', '.join(missing)}"


def test_readme_has_no_misspelled_owner_in_links() -> None:
        readme = README.read_text(encoding="utf-8")
        assert "sattyamjain/" not in readme
