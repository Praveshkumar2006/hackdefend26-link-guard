import json
import unittest
from unittest.mock import patch

from ai_defense import (
    MESSAGE_MODEL_FALLBACKS,
    analyze_message_with_gemini,
    build_local_analysis,
    build_local_complaint_summary,
    generate_complaint_summary_with_gemini,
    transcribe_and_analyze_audio,
    triage_steps,
)


class LocalFallbackTests(unittest.TestCase):
    def test_local_analysis_combines_trigger_categories(self):
        result = build_local_analysis(
            "URGENT SBI alert: your account is blocked, send your OTP to claim reward."
        )

        self.assertGreaterEqual(result["risk_score"], 70)
        self.assertIn("Urgency", result["psychological_triggers"])
        self.assertIn("False Authority", result["psychological_triggers"])
        self.assertIn("Financial Lure", result["psychological_triggers"])
        self.assertEqual(len(result["decoy_replies"]), 3)

    def test_local_analysis_flags_hinglish_wrong_number_refund(self):
        result = build_local_analysis(
            "Galti se UPI paise bhej diye, hospital mein hoon, please wapas bhej do."
        )

        self.assertGreaterEqual(result["risk_score"], 70)
        self.assertIn("Financial Lure", result["psychological_triggers"])
        self.assertIn("wrong-number or refund story", result["plain_explanation"])

    def test_local_complaint_summary_marks_missing_fields(self):
        summary = build_local_complaint_summary(
            {"scenario": "Money already debited", "description": "Unexpected UPI transfer"}
        )

        self.assertIn("Money already debited", summary)
        self.assertIn("12-digit UTR/reference: [not provided]", summary)

    def test_triage_steps_cover_all_four_scenarios(self):
        scenarios = [
            "Clicked a link only",
            "Installed an APK or screen-sharing app",
            "Entered password/OTP/card details",
            "Money already debited",
        ]
        self.assertTrue(all(triage_steps(scenario) for scenario in scenarios))
        self.assertTrue(any("1930" in step for step in triage_steps(scenarios[-1])))


class GeminiWrapperTests(unittest.TestCase):
    @patch("ai_defense.time.sleep")
    @patch("ai_defense._generate_text")
    def test_message_analysis_retries_transient_error_then_uses_model(
        self, generate, sleep
    ):
        generate.side_effect = [
            RuntimeError("503 UNAVAILABLE"),
            json.dumps(
                {
                    "risk_score": 50,
                    "scam_category": "Needs review",
                    "psychological_triggers": [],
                    "plain_explanation": "Verify independently.",
                    "decoy_replies": [],
                }
            ),
        ]

        result = analyze_message_with_gemini(object(), "Please verify this message.")

        self.assertEqual(result["model_name"], MESSAGE_MODEL_FALLBACKS[0])
        self.assertEqual(
            [call.kwargs["model"] for call in generate.call_args_list],
            [MESSAGE_MODEL_FALLBACKS[0], MESSAGE_MODEL_FALLBACKS[0]],
        )
        sleep.assert_called_once_with(1)

    @patch("ai_defense.time.sleep")
    @patch("ai_defense._generate_text")
    def test_message_analysis_retries_rate_limit_once(self, generate, sleep):
        generate.side_effect = [
            RuntimeError("429 RESOURCE_EXHAUSTED"),
            json.dumps(
                {
                    "risk_score": 50,
                    "scam_category": "Needs review",
                    "psychological_triggers": [],
                    "plain_explanation": "Verify independently.",
                    "decoy_replies": [],
                }
            ),
        ]

        result = analyze_message_with_gemini(object(), "Please verify this message.")

        self.assertEqual(result["model_name"], MESSAGE_MODEL_FALLBACKS[0])
        self.assertEqual(generate.call_count, 2)
        sleep.assert_called_once_with(1)

    @patch("ai_defense._generate_text", side_effect=RuntimeError("invalid request"))
    def test_message_analysis_tries_all_models_before_raising(self, generate):
        self.assertEqual(
            MESSAGE_MODEL_FALLBACKS,
            ("gemini-3.5-flash-lite", "gemini-2.5-flash-lite", "gemini-3.8-flash"),
        )
        with self.assertRaisesRegex(RuntimeError, "All Gemini message-analysis models failed"):
            analyze_message_with_gemini(object(), "Please verify this message.")

        self.assertEqual(
            [call.kwargs["model"] for call in generate.call_args_list],
            list(MESSAGE_MODEL_FALLBACKS),
        )

    @patch("ai_defense._generate_text")
    def test_message_response_is_bounded_and_trigger_allowlisted(self, generate):
        generate.return_value = json.dumps(
            {
                "risk_score": 140,
                "scam_category": "KYC scam",
                "psychological_triggers": ["Urgency", "Invented category"],
                "plain_explanation": "Verify this through your bank.",
                "decoy_replies": ["Please explain.", "Which office?", "I am confused."],
            }
        )
        result = analyze_message_with_gemini(object(), "Your KYC will expire.")

        self.assertEqual(result["risk_score"], 100)
        self.assertEqual(result["psychological_triggers"], ["Urgency"])
        self.assertEqual(len(result["decoy_replies"]), 3)

    @patch("ai_defense._generate_text")
    def test_audio_result_is_normalized(self, generate):
        generate.return_value = json.dumps(
            {
                "transcript": "Share your OTP.",
                "risk_level": "High",
                "signals": ["OTP request"],
                "explanation": "The caller asks for a secret.",
                "safety_steps": ["Do not share it."],
            }
        )
        result = transcribe_and_analyze_audio(object(), b"audio", "audio/wav")

        self.assertEqual(result["risk_level"], "High")
        self.assertEqual(result["transcript"], "Share your OTP.")

    @patch("ai_defense._generate_text", return_value="Incident summary draft.")
    def test_complaint_summary_uses_gemini_wrapper(self, _generate):
        result = generate_complaint_summary_with_gemini(object(), "Details")
        self.assertEqual(result, "Incident summary draft.")


if __name__ == "__main__":
    unittest.main()
