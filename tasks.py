import re
import sys
from pathlib import Path

from invoke import Context, task

PROJECT_PATH = Path(__file__).parent

# files that contain the version, with the patterns of the version occurrences;
# group 1 is kept, the version following it is replaced
VERSION_LOCATIONS = {
    "pyproject.toml": [r'(?m)(^version = ")\d+\.\d+\.\d+'],
    # manifest of MicroPython's package manager (mip), not an npm package
    "package.json": [r'(?m)(^  "version": ")\d+\.\d+\.\d+'],
    "README.md": [
        r"(bec2format\.git@v)\d+\.\d+\.\d+",
        r"(bec2format\.git#v)\d+\.\d+\.\d+",
        r'(mip\.install\("github:baltech-ag/bec2format/package\.json", version="v)'
        r"\d+\.\d+\.\d+",
    ],
}


@task()
def install(ctx: Context) -> None:
    """install project dependencies"""
    ctx.run("uv sync --all-extras")


@task()
def test(ctx: Context) -> None:
    """runs the unit tests"""
    ctx.run(f"pytest {PROJECT_PATH / 'tests'}")


@task()
def lint(ctx: Context, fix: bool = False) -> None:
    """runs linting jobs"""
    fix_flag = "--fix" if fix else ""
    check_flag = "" if fix else "--check"
    # with --fix, fixes (e.g. import sorting) have to run before formatting
    ok = ctx.run(f"ruff check {fix_flag} {PROJECT_PATH}", warn=True).ok
    ok &= ctx.run(f"ruff format {check_flag} {PROJECT_PATH}", warn=True).ok
    ok &= ctx.run(f"mypy {PROJECT_PATH}", warn=True).ok
    ok &= ctx.run("uv lock --check", warn=True).ok
    if not ok:
        sys.exit(1)


@task(help={"version": "new version, e.g. 1.06.00"})
def apply_version(ctx: Context, version: str) -> None:
    """writes the version into all project files (called by the release pipeline)"""
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        sys.exit(f"invalid version '{version}', expected e.g. 1.06.00")
    for file_name, patterns in VERSION_LOCATIONS.items():
        path = PROJECT_PATH / file_name
        # bytes in/out: keeps line endings and a missing final newline as they are
        content = path.read_bytes().decode("utf-8")
        for pattern in patterns:
            content, count = re.subn(pattern, rf"\g<1>{version}", content)
            if count == 0:
                sys.exit(f"{file_name}: no version found for pattern {pattern}")
        path.write_bytes(content.encode("utf-8"))
    # uv.lock contains the project version in normalized form (1.06.00 -> 1.6.0).
    # It is patched instead of running "uv lock", which could also re-resolve
    # the dependencies; "uv lock --check" verifies the result.
    lock_path = PROJECT_PATH / "uv.lock"
    lock_version = ".".join(str(int(part)) for part in version.split("."))
    lock, count = re.subn(
        r'(\[\[package\]\]\r?\nname = "bec2format"\r?\nversion = ")[^"]+',
        rf"\g<1>{lock_version}",
        lock_path.read_bytes().decode("utf-8"),
    )
    if count != 1:
        sys.exit("uv.lock: version of package bec2format not found")
    lock_path.write_bytes(lock.encode("utf-8"))
    with ctx.cd(str(PROJECT_PATH)):
        ctx.run("uv lock --check")
