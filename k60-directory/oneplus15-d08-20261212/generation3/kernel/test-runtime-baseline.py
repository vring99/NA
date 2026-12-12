"""Exercise the release source gate with accepted, stale, missing and alternate inputs."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from runtime_baseline import ROOT, verify_baseline


class RuntimeBaselineTests(unittest.TestCase):
    """Test actual source digests rather than matching implementation text."""

    def test_missing_worker_policy(self):
        """Reject a source companion missing the policy required by the mount worker."""
        (self.root / 'module/sepolicy.rule').unlink()
        with self.assertRaisesRegex(ValueError, 'module/sepolicy.rule'):
            verify_baseline(self.root)

    def test_stale_worker_policy(self):
        """Reject an old policy independently of the current worker implementation."""
        (self.root / 'module/sepolicy.rule').write_bytes(b'old worker policy without owner/context permissions')
        with self.assertRaisesRegex(ValueError, 'module/sepolicy.rule'):
            verify_baseline(self.root)

    def test_missing_property_plan_cache(self):
        """Reject omitted generation-cache code even if its companion caller is current."""
        (self.root / 'runtime/property-edit-plan-cache.hpp').unlink()
        with self.assertRaisesRegex(ValueError, 'property-edit-plan-cache.hpp'):
            verify_baseline(self.root)

    def test_missing_gpu_metadata_policy(self):
        """Reject omitted metadata policy code before compiling a target that requests it."""
        (self.root / 'runtime/gpu-redaction.hpp').unlink()
        with self.assertRaisesRegex(ValueError, 'gpu-redaction.hpp'):
            verify_baseline(self.root)

    def test_stale_gpu_metadata_hooks(self):
        """Reject a stale loader callback even when the policy and runtime caller remain current."""
        (self.root / 'runtime/gpu-redaction-hooks.hpp').write_bytes(b'old unreviewed GPU callback')
        with self.assertRaisesRegex(ValueError, 'gpu-redaction-hooks.hpp'):
            verify_baseline(self.root)

    def test_stale_property_plan_cache(self):
        """Reject stale cache code independently of caller hashes and optional fixture files."""
        (self.root / 'runtime/property-edit-plan-cache.hpp').write_bytes(b'old unchecked property plan')
        with self.assertRaisesRegex(ValueError, 'property-edit-plan-cache.hpp'):
            verify_baseline(self.root)

    def setUp(self):
        """Build an isolated copy of the exact accepted GPU input set."""
        temporary = tempfile.TemporaryDirectory(prefix='na-gpu-baseline-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        record = json.loads((ROOT / 'runtime/RUNTIME_BASELINE.json').read_text(encoding='utf-8'))
        for name in [*record['files'], 'runtime/RUNTIME_BASELINE.json']:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)

    def test_accepted_sources(self):
        """Allow the complete accepted input set."""
        self.assertEqual(verify_baseline(self.root)['release'], '0.5.95')

    def test_missing_cpu_data_validator(self):
        """Reject a source bundle that omitted the CPU validator needed for original captured text."""
        (self.root / 'cpu_data.hpp').unlink()
        with self.assertRaisesRegex(ValueError, 'cpu_data.hpp'):
            verify_baseline(self.root)

    def test_stale_cpu_data_validator(self):
        """Reject stale CPU validation bytes before an old Hardware requirement can enter a build."""
        (self.root / 'cpu_data.hpp').write_bytes(b'old Hardware-required CPU validator')
        with self.assertRaisesRegex(ValueError, 'cpu_data.hpp'):
            verify_baseline(self.root)

    def test_stale_initialization_lifecycle(self):
        """Reject replacing the reviewed local state with a stale retained mapping before compilation."""
        target = self.root / 'runtime/runtime_tail.inc'
        source = target.read_text(encoding='utf-8')
        accepted = 'status_ = &local_status_;'
        self.assertIn(accepted, source)
        target.write_text(source.replace(accepted, 'status_ = retained_gpu_status_mapping;', 1), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'runtime/runtime_tail.inc'):
            verify_baseline(self.root)

    def test_missing_gles_source(self):
        """Reject an incomplete source snapshot before the compiler can reuse any artifacts."""
        (self.root / 'runtime/file-view.hpp').unlink()
        with self.assertRaisesRegex(ValueError, 'file-view.hpp'):
            verify_baseline(self.root)

    def test_alternate_runtime_is_checked(self):
        """Apply the baseline gate to an explicit runtime-source-directory override."""
        alternate = self.root / 'alternate'
        shutil.copytree(self.root / 'runtime', alternate)
        (alternate / 'file-view.hpp').write_bytes(b'old container implementation')
        with self.assertRaisesRegex(ValueError, 'file-view.hpp'):
            verify_baseline(self.root, alternate)

    def test_incomplete_manifest(self):
        """Reject removal of source pins from the baseline record."""
        path = self.root / 'runtime/RUNTIME_BASELINE.json'
        record = json.loads(path.read_text(encoding='utf-8'))
        del record['files']['runtime/file-view.hpp']
        path.write_text(json.dumps(record), encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            verify_baseline(self.root)


    # Protect the newly introduced propagation helper as a mandatory build input.
    def test_missing_mount_isolation_source(self):
        """Reject a candidate missing its helper before compilation."""
        (self.root / 'runtime/mount-isolation.hpp').unlink()
        with self.assertRaisesRegex(ValueError, 'mount-isolation.hpp'):
            verify_baseline(self.root)

    # A stale copied helper must fail independently of the namespace entry source.
    def test_stale_mount_isolation_source(self):
        """Reject replacing the scoped helper with stale bytes."""
        (self.root / 'runtime/mount-isolation.hpp').write_bytes(b'old root-wide propagation')
        with self.assertRaisesRegex(ValueError, 'mount-isolation.hpp'):
            verify_baseline(self.root)

    def test_stale_snapshot_parser(self):
        """Reject an old parser header even when the companion source itself is current."""
        (self.root / 'runtime/cache.hpp').write_bytes(b'previous uncached snapshot parser')
        with self.assertRaisesRegex(ValueError, 'cache.hpp'):
            verify_baseline(self.root)

    def test_missing_snapshot_client(self):
        """Reject a source closure that omitted the root-only parser reuse call site."""
        (self.root / 'runtime/cache_client.cpp').unlink()
        with self.assertRaisesRegex(ValueError, 'cache_client.cpp'):
            verify_baseline(self.root)

    def test_stale_signed_receipt_parser(self):
        """Reject old receipt decoding even when snapshot and companion callers are unchanged."""
        (self.root / 'runtime/auth_protocol.hpp').write_bytes(b'old repeated receipt decoder')
        with self.assertRaisesRegex(ValueError, 'auth_protocol.hpp'):
            verify_baseline(self.root)

    def test_stale_compact_json_decoder(self):
        """Reject missing or changed cold-parser helpers instead of accepting an incomplete runtime source closure."""
        (self.root / 'compact_json.hpp').write_bytes(b'old startup decoder')
        with self.assertRaisesRegex(ValueError, 'compact_json.hpp'):
            verify_baseline(self.root)

    def test_missing_snapshot_transport(self):
        """Reject a source bundle missing the JSON frame receiver that invokes the new decoder."""
        (self.root / 'runtime/cache_ipc.hpp').unlink()
        with self.assertRaisesRegex(ValueError, 'cache_ipc.hpp'):
            verify_baseline(self.root)

if __name__ == '__main__':
    unittest.main()
