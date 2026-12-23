import io
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from link_checker import check_link_with_virustotal, extract_links


class ExtractLinksTests(unittest.TestCase):
    def test_extracts_urls_and_bare_domains_without_email_domains(self):
        links = extract_links(
            "Visit https://example.com/a?b=1, www.bad.test/path! or shop.example.org. "
            "Email help@example.net."
        )

        self.assertEqual(
            links,
            [
                "https://example.com/a?b=1",
                "https://www.bad.test/path",
                "https://shop.example.org",
            ],
        )

    def test_removes_fragment_and_deduplicates_links(self):
        self.assertEqual(
            extract_links("https://example.com/page#one https://example.com/page#two"),
            ["https://example.com/page"],
        )


class VirusTotalTests(unittest.TestCase):
    def test_flags_malicious_link_from_vendor_stats(self):
        report = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 2,
                        "suspicious": 0,
                        "harmless": 8,
                        "undetected": 3,
                    }
                }
            }
        }
        with patch("link_checker.virustotal_request", return_value=report):
            result = check_link_with_virustotal("https://example.com", "test-key")

        self.assertEqual(result["status"], "malicious")

    def test_no_detections_is_not_described_as_safe(self):
        report = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 8,
                        "undetected": 3,
                    }
                }
            }
        }
        with patch("link_checker.virustotal_request", return_value=report):
            result = check_link_with_virustotal("https://example.com", "test-key")

        self.assertEqual(result["status"], "no_detections")
        self.assertIn("does not guarantee safety", result["detail"])

    def test_submits_unknown_links_and_marks_result_pending(self):
        not_found = HTTPError(
            "https://www.virustotal.com/api/v3/urls/id",
            404,
            "Not found",
            {},
            io.BytesIO(),
        )
        with patch(
            "link_checker.virustotal_request",
            side_effect=[not_found, {"data": {"id": "analysis-id"}}],
        ) as request:
            result = check_link_with_virustotal("https://example.com", "test-key")

        self.assertEqual(result["status"], "pending")
        self.assertEqual(request.call_count, 2)

    def test_does_not_send_private_addresses_to_virustotal(self):
        with patch("link_checker.virustotal_request") as request:
            result = check_link_with_virustotal("http://192.168.1.1/login", "test-key")

        self.assertEqual(result["status"], "not_checked")
        request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
