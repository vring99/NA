"""Lock the compatibility overlay to one KMI and exactly two common-source integration edits."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('na66_builder', ROOT / 'susfs-control/compat-66/prepare.py')
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class SourceTests(unittest.TestCase):
    """Prevent accidental common-source drift or ambiguous build-time substitutions."""
    def setUp(self):
        """Read current source bytes without changing them."""
        self.base = {p.name: p.read_bytes() for p in (ROOT / 'susfs-control/source').iterdir() if p.is_file()}
        self.overlay = {name: (ROOT / 'susfs-control/compat-66' / name).read_bytes()
                        for name in ['na66_compat.c', 'na66_compat.h']}

    def test_common_sources_retain_existing_provenance(self):
        """Other KMI images continue to correspond to the exact original common compilation units."""
        record = json.loads((ROOT / 'susfs-control/artifacts.json').read_text())['groups']['susfs-lkm']
        for local, stored in record['current_sources'].items():
            if local.startswith('susfs-control/source/'):
                self.assertEqual((ROOT / local).read_bytes(), (ROOT / 'module/susfs-lkm' / stored).read_bytes())

    def test_exact_deterministic_overlay(self):
        """Add only the adapter units and edit only the Makefile and initialization gate."""
        before = dict(self.base)
        first = builder.compilation_sources(self.base, self.overlay)
        second = builder.compilation_sources(self.base, self.overlay)
        self.assertEqual(first, second)
        self.assertEqual(self.base, before)
        self.assertEqual(set(first) - set(self.base), set(self.overlay))
        self.assertEqual({name for name in self.base if self.base[name] != first[name]},
                         {'Makefile', 'susfs_main.c'})
        body = first['susfs_main.c']
        self.assertLess(body.index(b'na66_compat_init()'), body.index(b'for (i = 0; i < (int)ARRAY_SIZE(susfs_layers)'))

    def test_missing_anchor_rejected(self):
        """An upstream initialization change must stop the build instead of silently dropping validation."""
        self.base['susfs_main.c'] = self.base['susfs_main.c'].replace(b'    ksu_init_symbol_resolver();\n', b'')
        with self.assertRaises(AssertionError):
            builder.compilation_sources(self.base, self.overlay)

    def test_duplicate_anchor_rejected(self):
        """Ambiguous edits never produce a candidate source tree."""
        self.base['susfs_main.c'] += b'    ksu_init_symbol_resolver();\n'
        with self.assertRaises(AssertionError):
            builder.compilation_sources(self.base, self.overlay)


if __name__ == '__main__':
    unittest.main()
