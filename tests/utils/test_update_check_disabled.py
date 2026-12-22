import unittest
from unittest import mock

from objection.utils import update_checker


class TestUpdateCheckDisabled(unittest.TestCase):
    def test_check_is_enabled_when_variable_is_not_set(self):
        with mock.patch.dict('os.environ', {}, clear=True):
            self.assertFalse(update_checker.update_check_disabled())

    def test_check_is_enabled_for_false_values(self):
        for value in ('', '0', 'false', 'No', ' FALSE '):
            with mock.patch.dict('os.environ', {'OBJECTION_NO_UPDATE_CHECK': value}):
                self.assertFalse(update_checker.update_check_disabled(), value)

    def test_check_is_disabled_for_true_values(self):
        for value in ('1', 'true', 'yes', 'YES'):
            with mock.patch.dict('os.environ', {'OBJECTION_NO_UPDATE_CHECK': value}):
                self.assertTrue(update_checker.update_check_disabled(), value)

    @mock.patch('objection.utils.update_checker.notify_newer_version')
    @mock.patch('objection.utils.update_checker.update_version_cache')
    @mock.patch('objection.utils.update_checker.requests')
    def test_check_version_makes_no_request_when_disabled(self, mock_requests, mock_cache, mock_notify):
        with mock.patch.dict('os.environ', {'OBJECTION_NO_UPDATE_CHECK': '1'}):
            update_checker.check_version()

        mock_requests.get.assert_not_called()
        mock_cache.assert_not_called()
        mock_notify.assert_not_called()
