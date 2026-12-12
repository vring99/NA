"""Reject the Release version suffix that caused real Android installation verification to fail."""
import importlib.util
from pathlib import Path
import tempfile

SPEC = importlib.util.spec_from_file_location(
    'na_cloud_runtime_build', Path(__file__).with_name('cloud-runtime-build.py'))
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)


def headers(version, build, variant, code):
    """Create only public build metadata; this test never reads generated signing or configuration keys."""
    fields = {'VERSION': version, 'BUILD': build, 'VARIANT': variant, 'VERSION_CODE': code}
    return {'auth_build.hpp': '\n'.join(
        '#define NATIVEPROFILE_AUTH_' + key + ' "' + value + '"' for key, value in fields.items()) + '\n'}


def main():
    """Check valid Release/Debug records and reject suffix, build, variant, code and duplicate-field errors."""
    with tempfile.TemporaryDirectory(prefix='na-public-build-metadata-') as directory:
        root = Path(directory)
        (root / 'module').mkdir()
        (root / 'module/module.prop').write_text('version=0.6.13\nversionCode=163\n', encoding='utf-8')
        valid = headers('0.6.13', '0.6.13-release', 'release', '163')
        assert BUILD.validate_build_metadata(root, 'release', valid) == {
            'version': '0.6.13', 'build': '0.6.13-release', 'variant': 'release', 'versionCode': 163}
        debug = headers('0.6.13-debug', '0.6.13-debug', 'debug', '163')
        assert BUILD.validate_build_metadata(root, 'debug', debug)['version'] == '0.6.13-debug'
        rejected = [
            headers('0.6.13-release', '0.6.13-release', 'release', '163'),
            headers('0.6.13', '0.6.13-debug', 'release', '163'),
            headers('0.6.13', '0.6.13-release', 'debug', '163'),
            headers('0.6.13', '0.6.13-release', 'release', '162'),
            {'auth_build.hpp': valid['auth_build.hpp'] + '#define NATIVEPROFILE_AUTH_VERSION "0.6.13"\n'},
        ]
        for candidate in rejected:
            try:
                BUILD.validate_build_metadata(root, 'release', candidate)
            except ValueError:
                continue
            raise AssertionError('Invalid generated build metadata was accepted')
    print('PASS public build metadata: Release/Debug and 5 rejection controls; no native compilation')


if __name__ == '__main__':
    main()
