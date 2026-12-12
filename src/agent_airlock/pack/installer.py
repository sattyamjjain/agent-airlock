"""Pack installer — resolves every named preset factory (v0.5.8+)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from .._log import structlog
from .manifest import PackManifest, PackManifestError

if TYPE_CHECKING:
    from ..policy import SecurityPolicy

logger = structlog.get_logger("agent-airlock.pack.installer")

# Where shipped packs live inside the package.
SHIPPED_PACKS_ROOT = Path(__file__).resolve().parent.parent / "packs"


@dataclass
class InstalledPack:
    """The output of :meth:`PackInstaller.install` — every resolved preset.

    ``composed`` maps each enabled entry's factory name to what it built.
    """

    manifest: PackManifest
    composed: dict[str, Any] = field(default_factory=dict)

    def attach(
        self,
        policy: SecurityPolicy | None = None,
        *,
        unattachable: Literal["raise", "skip"] = "raise",
    ) -> SecurityPolicy:
        """A policy with every preset in the pack that attaches attached (0.13.0).

        Args:
            policy: The policy to extend (default: ``SecurityPolicy(allowed_tools=["*"])``;
                since 0.20.0 an empty allowlist would refuse every tool).
            unattachable: ``"raise"`` refuses a preset that checks another surface;
                ``"skip"`` logs it, and it still needs wiring where its ``use_instead``
                says.

        Raises:
            PresetNotAttachable: A preset does not attach and ``unattachable`` is
                ``"raise"``.
        """
        from ..policy import SecurityPolicy
        from ..policy_presets import attach_presets

        base = policy if policy is not None else SecurityPolicy(allowed_tools=["*"])
        return attach_presets(base, self.composed.items(), unattachable=unattachable)


class PackInstaller:
    """Build every preset named in a manifest, through the ``@preset`` registry.

    Disabled entries are skipped. An entry passes its factory's arguments in ``args``;
    until 0.13.0 a factory that needed arguments was skipped with a warning, and one that
    raised ``TypeError`` for any reason was skipped too.
    """

    def install(self, manifest: PackManifest) -> InstalledPack:
        """Build each enabled entry.

        Raises:
            PackManifestError: An entry names an unregistered factory, or its factory does
                not take (or refuses) its ``args``.
        """
        from ..policy_presets import PresetBuildError, build_preset  # late import: cycle

        composed: dict[str, Any] = {}
        for entry in manifest.presets:
            if not entry.enabled:
                continue
            try:
                composed[entry.factory] = build_preset(entry.factory, entry.args)
            except PresetBuildError as exc:
                raise PackManifestError(
                    f"pack {manifest.pack_id}@{manifest.version}: {exc}"
                ) from exc
        logger.info(
            "pack_installed",
            pack_id=manifest.pack_id,
            version=manifest.version,
            preset_count=len(composed),
        )
        return InstalledPack(manifest=manifest, composed=composed)


def discover_shipped_packs() -> list[Path]:
    """Return the manifest paths of every pack shipped with the wheel."""
    if not SHIPPED_PACKS_ROOT.exists():
        return []
    out: list[Path] = []
    for sub in sorted(SHIPPED_PACKS_ROOT.iterdir()):
        if not sub.is_dir():
            continue
        manifest = sub / "manifest.yaml"
        if manifest.exists():
            out.append(manifest)
    return out


def find_shipped_pack(pack_id: str) -> Path | None:
    """Return the manifest path for a shipped pack, or None."""
    candidate = SHIPPED_PACKS_ROOT / pack_id / "manifest.yaml"
    if candidate.exists():
        return candidate
    return None


__all__ = [
    "InstalledPack",
    "PackInstaller",
    "SHIPPED_PACKS_ROOT",
    "discover_shipped_packs",
    "find_shipped_pack",
]
