"""Validate real namespace compiler outputs and reject broken matrix delivery/provenance."""
import copy
import hashlib
import json
import os
from pathlib import Path
import unittest
import zipfile

from cpu_artifacts import KMIS
from namespace_artifacts import verify_namespace_payloads

ROOT = Path(__file__).resolve().parent
PREFIX = 'namespace-verifier/'


class NamespaceArtifactTests(unittest.TestCase):
    """Exercise delivery boundaries using actual independently compiled ELF modules."""

    @classmethod
    def setUpClass(cls):
        """Load the staged matrix once; retain an old signed release for compatibility coverage."""
        cls.directory = Path(os.environ.get('NA_NAMESPACE_MATRIX_DIR', ROOT / 'module'))
        cls.payload = {p.relative_to(cls.directory).as_posix():p.read_bytes()
                       for p in (cls.directory / 'namespace-verifier').rglob('*') if p.is_file()}
        cls.metadata = json.loads(cls.payload[PREFIX+'provenance.json'])
        cls.signed = {PREFIX+'SHA256SUMS', 'post-fs-data.sh', 'bin/na_insmod-arm64'}

    def candidate(self):
        """Keep each mutation isolated from other cases and from the files on disk."""
        return dict(self.payload), copy.deepcopy(self.metadata)

    def verify(self, files, metadata=None, signed=None):
        """Run the production validator on exact candidate bytes and its signature chain."""
        if metadata is not None:
            files[PREFIX+'provenance.json'] = json.dumps(metadata).encode()
        return verify_namespace_payloads(files.__getitem__, list(files), self.signed if signed is None else signed)

    def refresh_ko(self, files, metadata, kmi):
        """Recompute only packaging digests so ELF/ABI checks, rather than outer hashes, catch corruption."""
        name=PREFIX+'na_namespace_verifier-'+kmi+'.ko'
        metadata['builds'][kmi]['sha256'] = hashlib.sha256(files[name]).hexdigest()
        files[PREFIX+'SHA256SUMS'] = ''.join(hashlib.sha256(files[n]).hexdigest()+'  '+n+'\n'
            for n in sorted(files) if n.startswith(PREFIX) and n.endswith('.ko')).encode()

    def test_complete_real_matrix(self):
        """All seven genuine KMI builds must pass, including the two separate 6.12 generations."""
        result=self.verify(dict(self.payload))
        self.assertEqual(set(result['builds']), set(KMIS))

    def test_previous_single_kmi_package_remains_verifiable(self):
        """New delivery checks must not invalidate previously signed 073 packages."""
        old=ROOT/'build/release-073/services-20261103'
        with zipfile.ZipFile(old/'NativeProfile-0.5.23-no-webui-release.zip') as runtime, \
             zipfile.ZipFile(old/'NativeProfile-0.5.23-kernel-sources.zip') as source:
            names=set(runtime.namelist()) | set(source.namelist())
            files={name:(runtime.read(name) if name in runtime.namelist() else source.read(name))
                   for name in names if name.startswith(PREFIX)}
            self.assertEqual(self.verify(files)['protocol'], 'nativeprofile.namespace-verifier.v1')

    def test_each_missing_build_is_rejected(self):
        """An otherwise valid package cannot silently omit a supported branch."""
        for kmi in KMIS:
            with self.subTest(kmi=kmi):
                files,_=self.candidate()
                del files[PREFIX+'na_namespace_verifier-'+kmi+'.ko']
                with self.assertRaises(AssertionError): self.verify(files)

    def test_wrong_branch_elf_is_rejected_after_outer_hashes_are_updated(self):
        """Renaming another branch's actual KO cannot create a new supported build."""
        files,metadata=self.candidate()
        kmi='android15-6.6'
        files[PREFIX+'na_namespace_verifier-'+kmi+'.ko']=files[PREFIX+'na_namespace_verifier-android14-6.1.ko']
        self.refresh_ko(files,metadata,kmi)
        with self.assertRaises(AssertionError): self.verify(files,metadata)

    def test_crc_must_match_its_own_original_symbol_table(self):
        """A recorded source hash cannot legitimize incompatible kernel symbol CRCs."""
        files,metadata=self.candidate()
        kmi='android12-5.10'
        name=PREFIX+'source/ddk/'+kmi+'/Module.symvers'
        lines=files[name].decode().splitlines(keepends=True)
        index=next(i for i,line in enumerate(lines) if line.split()[1]=='module_layout')
        parts=lines[index].split()
        lines[index]=lines[index].replace(parts[0],'0x00000001',1)
        files[name]=''.join(lines).encode()
        metadata['builds'][kmi]['input_sha256']['Module.symvers']=hashlib.sha256(files[name]).hexdigest()
        with self.assertRaises(AssertionError): self.verify(files,metadata)

    def test_source_or_locked_ddk_drift_is_rejected(self):
        """Sources and build-image identities are part of the reproducible provenance."""
        files,metadata=self.candidate()
        files[PREFIX+'source/namespace-verifier/na_namespace_verifier.c']+=b'\nchanged'
        with self.assertRaises(AssertionError): self.verify(files)
        files,metadata=self.candidate()
        metadata['builds']['android13-5.15']['ddk_digest']='sha256:'+'0'*64
        with self.assertRaises(AssertionError): self.verify(files,metadata)

    def test_checksum_list_and_loader_signature_chain_are_required(self):
        """Neither an ambiguous list nor an unsigned loader can be delivered as authenticated."""
        files,_=self.candidate()
        files[PREFIX+'SHA256SUMS']+=files[PREFIX+'SHA256SUMS'].splitlines(keepends=True)[0]
        with self.assertRaises(AssertionError): self.verify(files)
        for missing in (PREFIX+'SHA256SUMS','post-fs-data.sh','bin/na_insmod-arm64'):
            with self.subTest(missing=missing), self.assertRaises(AssertionError):
                self.verify(dict(self.payload),signed=self.signed-{missing})


if __name__ == '__main__':
    unittest.main()
