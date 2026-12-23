import unittest
from urllib.parse import urlencode

from active_defense import SAFE_REPLIES, analyze_tactics, decode_upi_qr_image


class PsychologicalTacticTests(unittest.TestCase):
    def test_detects_urgency_authority_greed_and_fear(self):
        findings = analyze_tactics(
            "URGENT! TRAI says your account is blocked in 2 hours. "
            "Claim your prize now or face a police case."
        )

        self.assertEqual(
            {finding["tactic"] for finding in findings},
            {"Urgency", "False authority", "Greed / reward", "Fear / threat"},
        )

    def test_ordinary_message_has_no_tactic_flags(self):
        self.assertEqual(analyze_tactics("The meeting is at 4 PM tomorrow."), [])

    def test_safe_reply_templates_are_harmless_and_fixed(self):
        self.assertEqual(len(SAFE_REPLIES), 3)
        self.assertTrue(all("OTP" not in reply and "PIN" not in reply for reply in SAFE_REPLIES))


class UpiQrTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import cv2
        except ImportError:
            raise unittest.SkipTest("OpenCV is required for QR decoder tests")
        cls.cv2 = cv2

    def encode_qr(self, payload):
        import cv2

        qr = cv2.QRCodeEncoder_create().encode(payload)
        success, encoded = cv2.imencode(".png", qr)
        self.assertTrue(success)
        return encoded.tobytes()

    def test_decodes_upi_fields_without_opening_or_submitting_payment(self):
        payload = "upi://pay?" + urlencode(
            {
                "pa": "merchant@example",
                "pn": "Example Store",
                "am": "125.50",
                "cu": "INR",
            }
        )
        result = decode_upi_qr_image(self.encode_qr(payload))

        self.assertEqual(result["type"], "upi")
        self.assertEqual(result["vpa"], "merchant@example")
        self.assertEqual(result["payee"], "Example Store")
        self.assertEqual(result["amount"], "125.50")
        self.assertEqual(result["currency"], "INR")

    def test_non_upi_qr_is_returned_as_unopened_text(self):
        result = decode_upi_qr_image(self.encode_qr("https://example.test/"))

        self.assertEqual(result, {"type": "other", "payload": "https://example.test/"})

    def test_invalid_image_is_reported(self):
        with self.assertRaises(ValueError):
            decode_upi_qr_image(b"not an image")


if __name__ == "__main__":
    unittest.main()
