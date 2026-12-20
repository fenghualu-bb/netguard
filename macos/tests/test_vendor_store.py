"""Synthetic CF references only. Never load frameworks or register DNS."""
import gc
import plistlib
import unittest
from unittest import mock

from netguard import vendor_store as store


class TemporaryDNS(unittest.TestCase):
    def setUp(self):
        self.cf = mock.Mock(spec=["CFRelease", "CFStringCreateWithCString", "CFDataCreate",
                                  "CFPropertyListCreateWithData"])
        self.sc = mock.Mock(spec=["SCDynamicStoreCreate", "SCDynamicStoreAddTemporaryValue"])
        self.cf.CFStringCreateWithCString.side_effect = [11, 12]
        self.cf.CFDataCreate.return_value = 13
        self.cf.CFPropertyListCreateWithData.return_value = 14
        self.sc.SCDynamicStoreCreate.return_value = 15
        self.sc.SCDynamicStoreAddTemporaryValue.return_value = 1
        frameworks = mock.patch.object(store, "_frameworks", return_value=(self.cf, self.sc))
        self.load = frameworks.start()
        self.addCleanup(frameworks.stop)

    def test_scope_and_lifetime(self):
        registration = store.register(store.DOMAINS, 49152)
        key = self.cf.CFStringCreateWithCString.call_args.args[1]
        self.assertRegex(key, rb"^State:/Network/Service/[0-9a-f-]{36}/DNS$")
        _, payload, size = self.cf.CFDataCreate.call_args.args
        self.assertEqual(size, len(payload))
        self.assertEqual(plistlib.loads(payload), {
            "ServerAddresses": ["127.0.0.1"], "ServerPort": 49152,
            "SupplementalMatchDomains": ["claude.ai", "claude.com", "anthropic.com", "claude.usercontent.com"],
            "SupplementalMatchDomainsNoSearch": 1, "SupplementalMatchOrders": [1, 1, 1, 1],
        })
        self.sc.SCDynamicStoreAddTemporaryValue.assert_called_once_with(15, 12, 14)
        self.assertEqual(self.cf.CFRelease.call_args_list, [mock.call(i) for i in [14, 13, 12, 11]])
        registration.close()
        registration.close()
        self.assertEqual(self.cf.CFRelease.call_args_list.count(mock.call(15)), 1)

    def test_registration_not_retained(self):
        registration = store.register(store.DOMAINS, 1024)
        del registration
        gc.collect()
        self.assertEqual(self.cf.CFRelease.call_args_list.count(mock.call(15)), 1)

    def test_no_fallback_if_occupied(self):
        self.sc.SCDynamicStoreAddTemporaryValue.return_value = 0
        with self.assertRaises(OSError):
            store.register(store.DOMAINS, 65535)
        self.sc.SCDynamicStoreAddTemporaryValue.assert_called_once()
        self.assertEqual(self.cf.CFRelease.call_args_list, [mock.call(i) for i in [15, 14, 13, 12, 11]])

    def test_missing_plist_never_opens_session(self):
        self.cf.CFPropertyListCreateWithData.return_value = None
        with self.assertRaises(OSError):
            store.register(store.DOMAINS, 12345)
        self.sc.SCDynamicStoreCreate.assert_not_called()
        self.assertEqual(self.cf.CFRelease.call_args_list, [mock.call(i) for i in [13, 12, 11]])

    def test_strict_inputs(self):
        for names in [(), ("",), ("com",), store.DOMAINS + ("",), store.DOMAINS + ("example.com",),
                      ("claude.ai\0",) + store.DOMAINS[1:], list(store.DOMAINS)]:
            with self.assertRaises(ValueError):
                store.register(names, 5555)
        for port in [True, 0, 53, 1023, 65536, "49152", 49152.0]:
            with self.assertRaises(ValueError):
                store.register(store.DOMAINS, port)
        self.load.assert_not_called()
