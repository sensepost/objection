from unittest.mock import patch

from objection.utils import update_checker


def test_check_version_recovers_from_truncated_cache(tmp_path, monkeypatch):
    version_file = tmp_path / 'version_info'
    version_file.write_text('{"remote_version":')
    monkeypatch.setattr(update_checker, 'version_file', version_file)

    with patch.object(update_checker.requests, 'get') as get:
        get.return_value.json.return_value = {'tag_name': '2.0.0'}
        update_checker.check_version()

    get.assert_called_once()
    assert update_checker.cached_version_data()['remote_version'] == '2.0.0'
