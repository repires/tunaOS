"""tunaOS#5779: a syft download 403 in `Setup Syft` cost the whole bonito:gnome
cell its Sign, Gate and Promote.

The scheduled Build Bonito-rawhide run 49493172186 failed at step 31 of job
152377334243 (`Setup Syft`) with
`[error] received HTTP status=403 for url='https://github.com/anchore/syft/releases/v1.39.0'`
and `##[error]The Syft installer failed to install v1.39.0`. The step carried
no `continue-on-error`, so GitHub skipped every step after it -- steps 32-38
(`Generate SBOM`, `Synthesize SBOM from the package manifest`, `Upload SBOM`,
`PR Testing Instructions`, `Create Job Outputs`, `Record Attestation Target`,
`Upload Output Artifacts`) -- and with `Create Job Outputs` missing, the
jobs behind it (`Sign`, `Desktop contract`, `Gate`, `Promote`, and every
stage-2 flavor) were skipped too, as the run's job list records: gnome
/linux-amd64 failure, gnome/linux-arm64 (and base) promoted.

The image itself was already built and pushed; syft is advisory (`Generate
SBOM` has been continue-on-error since the 2026-08-16 guppy run 31921372675,
and `attest-sbom.yml` reports a missing SBOM as its own workflow_run), and the
package manifest published two steps earlier is the designed fallback. This
test holds that shape: installing the tool is non-fatal, the scan is not run
without it, and the fallback still owns the gap.

Falsification: structural -- reverting `continue-on-error: true` from
`Setup Syft` in `.github/workflows/reusable-build-image.yml` fails
`test_setup_syft_is_not_fatal`; restoring the scan's old unconditional `if`
(which runs `generate-sbom.sh` with an empty `SYFT_CMD`, exiting on the unset
variable under `set -u`) fails `test_generate_sbom_requires_the_install_to_have_succeeded`;
dropping the fallback's `steps.sbom.outcome != 'success'` guard fails
`test_the_manifest_fallback_still_owns_a_skipped_scan` (with that guard gone a
skipped scan produces no SBOM and `Upload SBOM` finds no file).
"""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "reusable-build-image.yml"


def _sbom_steps() -> dict:
    """The SBOM steps of the build job, by step id/name."""
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    for job in doc["jobs"].values():
        steps = job.get("steps") or []
        if any(s.get("id") == "setup-syft" for s in steps):
            return {s.get("id") or s.get("name"): s for s in steps}
    raise AssertionError("no step with id 'setup-syft' in any job of the workflow")


def test_setup_syft_is_not_fatal():
    """Step 31 of run 49493172186 was fatal and took the cell's promotion with it.

    A tool installer that resolves its bytes from github.com at step time is a
    network dependency; the pipeline already publishes the SBOM's source data
    (the package manifest) step 29, so the install must degrade, not gate.
    """
    steps = _sbom_steps()
    assert steps["setup-syft"].get("continue-on-error") is True, (
        "Setup Syft must be continue-on-error: a GitHub 403 on the syft "
        "release (measured 49493172186) must not skip Create Job Outputs and "
        "therefore Sign, Gate and Promote"
    )


def test_generate_sbom_requires_the_install_to_have_succeeded():
    """With no syft binary the scan cannot report a failure it can be judged on.

    `scripts/generate-sbom.sh` runs under `set -u` and builds its command from
    `$SYFT_CMD`, which comes from the installer's output; an empty value exits
    as an unbound variable rather than as a scan result.
    """
    condition = _sbom_steps()["sbom"]["if"]
    assert "steps.setup-syft.outcome == 'success'" in condition, (
        "Generate SBOM must be conditioned on the installer succeeding, not "
        "run with an empty SYFT_CMD; got: %r" % condition
    )


def test_the_manifest_fallback_still_owns_a_skipped_scan():
    """A skipped scan is not a successful one, and the fallback must see that.

    `Synthesize SBOM from the package manifest` is the whole degradation path
    for #5779: with the scan skipped it must still run, so its condition has
    to be an outcome comparison rather than a job status.
    """
    condition = _sbom_steps()["sbom_fallback"]["if"]
    assert "steps.sbom.outcome != 'success'" in condition, (
        "the package-manifest fallback must cover every non-success sbom "
        "outcome, skipped included; got: %r" % condition
    )


def test_the_fallback_is_not_fatal_either():
    """Both SBOM producers were already advisory; they must stay that way.

    A hard failure in either producer converts the documented soft failure
    (a missing SBOM, reported by attest-sbom.yml) back into a dead cell.
    """
    steps = _sbom_steps()
    for step_id in ("sbom", "sbom_fallback"):
        assert steps[step_id].get("continue-on-error") is True, (
            "%s must stay continue-on-error" % step_id
        )