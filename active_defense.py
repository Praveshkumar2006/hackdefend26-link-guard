import math
import re
from io import BytesIO
from urllib.parse import parse_qs, urlsplit


TACTIC_PATTERNS = {
    "Urgency": (
        re.compile(
            r"\b(?:urgent|immediately|right now|act now|within\s+\d+\s*"
            r"(?:minutes?|hours?|days?)|blocked?\s+(?:in|within)\s+\d+\s*"
            r"(?:minutes?|hours?|days?))\b",
            re.IGNORECASE,
        ),
        "Pushes you to act before you can verify the request.",
    ),
    "False authority": (
        re.compile(
            r"\b(?:TRAI|SBI|State Bank of India|Customs|Police|"
            r"Income Tax|RBI|Aadhaar|UIDAI|CBI)\b",
            re.IGNORECASE,
        ),
        "A name-drop is not proof of identity. Contact the organization using its official site or app.",
    ),
    "Greed / reward": (
        re.compile(
            r"\b(?:won|winner|prize|lottery|reward|cashback|free gift|"
            r"claim(?: your)? (?:bonus|gift|reward)|guaranteed returns?)\b",
            re.IGNORECASE,
        ),
        "Unexpected rewards can be bait to collect money, credentials, or personal details.",
    ),
    "Fear / threat": (
        re.compile(
            r"\b(?:account.{0,30}(?:blocked|suspended|frozen)|"
            r"(?:arrest|fine|penalty|legal action|disconnection)|"
            r"police.{0,30}(?:case|arrest)|sim.{0,20}(?:blocked|deactivated))\b",
            re.IGNORECASE,
        ),
        "Threats are used to make people panic. Verify independently before acting.",
    ),
}

SAFE_REPLIES = (
    "Sorry, I don't understand. Which official department is this regarding?",
    "Could you explain what action you need me to take, in simple terms?",
    "I may have missed the details. Please send the official public information page.",
)


def analyze_tactics(message):
    findings = []
    for tactic, (pattern, explanation) in TACTIC_PATTERNS.items():
        matches = list(dict.fromkeys(match.group(0) for match in pattern.finditer(message)))
        if matches:
            findings.append(
                {
                    "tactic": tactic,
                    "matches": matches,
                    "explanation": explanation,
                }
            )
    return findings


def decode_upi_qr_image(image_bytes):
    try:
        import cv2
        import numpy as np
        from PIL import Image, UnidentifiedImageError
    except ImportError as error:
        raise RuntimeError(
            "QR scanning dependencies are missing. Install the project requirements."
        ) from error

    try:
        image = Image.open(BytesIO(image_bytes))
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError) as error:
        raise ValueError("The uploaded file is not a readable image.") from error

    if image.width * image.height > 25_000_000:
        raise ValueError("The image is too large to scan. Upload an image under 25 megapixels.")

    image = image.convert("RGB")
    image_array = np.asarray(image)
    bgr_image = cv2.cvtColor(image_array, cv2.COLOR_RGB2BGR)
    if max(bgr_image.shape[:2]) < 300:
        scale = math.ceil(300 / max(bgr_image.shape[:2]))
        bgr_image = cv2.resize(
            bgr_image,
            None,
            fx=scale,
            fy=scale,
            interpolation=cv2.INTER_NEAREST,
        )
    try:
        decoded, _, _ = cv2.QRCodeDetector().detectAndDecode(bgr_image)
    except cv2.error as error:
        raise ValueError("Could not decode a QR code from this image.") from error

    if not decoded:
        raise ValueError("No readable QR code was found in this image.")

    parsed = urlsplit(decoded)
    if parsed.scheme.lower() != "upi" or parsed.netloc.lower() != "pay":
        return {"type": "other", "payload": decoded}

    parameters = parse_qs(parsed.query, keep_blank_values=True)
    return {
        "type": "upi",
        "payload": decoded,
        "vpa": parameters.get("pa", [""])[0],
        "payee": parameters.get("pn", [""])[0],
        "amount": parameters.get("am", [""])[0],
        "currency": parameters.get("cu", ["INR"])[0],
        "note": parameters.get("tn", [""])[0],
    }
