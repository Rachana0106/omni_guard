"""
OMNI-GUARD Local Phone Intelligence Service (Google libphonenumber)
Provides:
1. Phone Number Sanitization, Format Validation & E.164 / International Formatting.
2. Privacy Masking (+1 415-***-0199) to prevent unnecessary PII logging.
3. 100% Local Google `phonenumbers` (libphonenumber) Metadata Analysis:
   - Possible vs Valid number distinction
   - Country name, ISO region code, and calling code
   - Number type classification (Mobile, Fixed Line, Toll-Free, VoIP, Premium Rate, etc.)
   - Geographic description, time zones, and original carrier-range allocation metadata
4. Zero external API calls (no Numverify, Veriphone, Twilio, or third-party lookups).
5. Transparent source attribution and accuracy/privacy limitations disclosures.
"""

import re
import time
from datetime import datetime
from typing import Dict, Any, Optional, List

from pydantic import BaseModel, Field
import phonenumbers
from phonenumbers import geocoder, carrier, timezone, PhoneNumberType


GOOGLE_LIBPHONENUMBER_SOURCE = "Google libphonenumber (local metadata)"

ACCURACY_AND_PRIVACY_DISCLAIMER = (
    "Analysis is performed locally using Google libphonenumber metadata only (no external API requests). "
    "A valid number indicates structural conformance to national/international numbering rules—it does NOT mean "
    "the SIM is active, reachable, or safe. This tool does not identify the actual owner, registered subscriber, "
    "current ported carrier, live SIM status, or real-time location. Carrier metadata, when available, reflects "
    "original number-range allocation only."
)

LINE_TYPE_LABELS: Dict[int, str] = {
    PhoneNumberType.MOBILE: "Mobile",
    PhoneNumberType.FIXED_LINE: "Fixed Line",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
    PhoneNumberType.TOLL_FREE: "Toll-Free",
    PhoneNumberType.PREMIUM_RATE: "Premium Rate",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
    PhoneNumberType.PAGER: "Pager",
    PhoneNumberType.UAN: "Universal Access Number",
    PhoneNumberType.VOICEMAIL: "Voicemail",
    PhoneNumberType.SHARED_COST: "Shared Cost",
    PhoneNumberType.UNKNOWN: "Unknown",
}


def mask_phone_number(phone_str: str) -> str:
    """
    Masks middle digits of a phone number for privacy compliance.
    Example: '+14155550199' -> '+14-****-0199'
    """
    if not phone_str or not phone_str.strip():
        return "Not provided"

    cleaned = phone_str.strip()
    digits = re.sub(r"[^\d]", "", cleaned)
    if len(digits) < 6:
        return cleaned[:2] + "***" + cleaned[-1:] if len(cleaned) > 2 else "***"

    if cleaned.startswith("+"):
        prefix = "+" + digits[:3]
        suffix = digits[-4:]
        middle_len = max(len(digits) - 7, 3)
        return f"{prefix}-{'*' * middle_len}-{suffix}"

    prefix = digits[:2]
    suffix = digits[-4:]
    middle_len = max(len(digits) - 6, 3)
    return f"{prefix}-{'*' * middle_len}-{suffix}"


class PhoneIntelligenceResult(BaseModel):
    valid: bool
    possible: bool = False
    is_possible: bool = False
    number_submitted: str
    normalized_e164: Optional[str] = None
    formatted_international: Optional[str] = None
    international_format: Optional[str] = None
    masked_number: str
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    calling_code: Optional[str] = None
    carrier: str = "Not available"
    line_type: str = "Unknown"
    geographic_description: str = "Not available"
    geographic_circle: str = "Not available"
    time_zones: List[str] = Field(default_factory=list)
    timezone: str = "Not available"
    risk_score: int = 0
    risk_tag: str = "No Community Spam Reports"
    reputation_status: str = "NO_REPORTS"
    community_spam_reports: int = 0
    source: str = GOOGLE_LIBPHONENUMBER_SOURCE
    source_status: str
    lookup_timestamp: str
    latency_ms: float = 0.0
    limitations_disclaimer: str = ACCURACY_AND_PRIVACY_DISCLAIMER
    raw_provider_notes: Optional[str] = None
    business_identity: Optional[str] = None
    business_verified: bool = False


class PhoneIntelligenceService:
    """
    Local Google libphonenumber (`phonenumbers`) intelligence service.
    Never makes external HTTP requests, never uses paid APIs, and never fabricates
    carrier, geographic, subscriber, or reputation data.
    """

    def __init__(self):
        self.provider = "google_libphonenumber_local"
        self.enabled = True

    def get_service_status(self) -> Dict[str, Any]:
        """Returns safe operational status metadata."""
        return {
            "enabled": True,
            "provider_selected": self.provider,
            "source": GOOGLE_LIBPHONENUMBER_SOURCE,
            "external_api_requests": False,
            "api_key_configured": False,
            "offline_engine_ready": True,
            "default_region": "IN",
            "supported_providers": [self.provider],
        }

    def normalize_input(self, phone_str: str, default_region: str = "IN") -> Dict[str, Any]:
        """
        Validates, sanitizes, and parses phone numbers using Google libphonenumber.
        Handles empty input, unsupported regions, malformed numbers, and parse exceptions.
        """
        if not phone_str or not phone_str.strip():
            return {
                "valid": False,
                "is_possible": False,
                "error": "Phone number cannot be empty.",
                "error_code": "EMPTY_INPUT",
                "normalized_e164": None,
                "international_format": None,
                "sanitized": "",
            }

        raw_trimmed = phone_str.strip()
        # Preserve leading '+' and digits; strip formatting characters like spaces, dashes, parens
        sanitized = re.sub(r"[^\d+]", "", raw_trimmed)
        if not sanitized or not re.search(r"\d", sanitized):
            return {
                "valid": False,
                "is_possible": False,
                "error": "Phone number must contain digits.",
                "error_code": "INVALID_FORMAT",
                "normalized_e164": None,
                "international_format": None,
                "sanitized": raw_trimmed[:30],
            }

        if len(sanitized) > 20:
            return {
                "valid": False,
                "is_possible": False,
                "error": "Phone number exceeds maximum length of 20 characters.",
                "error_code": "INVALID_FORMAT",
                "normalized_e164": None,
                "international_format": None,
                "sanitized": sanitized[:20],
            }

        region = (default_region or "IN").strip().upper()
        if not sanitized.startswith("+"):
            supported_regions = phonenumbers.SUPPORTED_REGIONS
            if region not in supported_regions:
                return {
                    "valid": False,
                    "is_possible": False,
                    "error": f"Unsupported default region '{region}'.",
                    "error_code": "UNSUPPORTED_REGION",
                    "normalized_e164": None,
                    "international_format": None,
                    "sanitized": sanitized,
                }

        try:
            parsed = phonenumbers.parse(sanitized, None if sanitized.startswith("+") else region)
            is_possible = phonenumbers.is_possible_number(parsed)
            is_valid = phonenumbers.is_valid_number(parsed)
            formatted_e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
            formatted_intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
            region_code = phonenumbers.region_code_for_number(parsed) or None
            calling_code = f"+{parsed.country_code}" if parsed.country_code else None

            return {
                "valid": bool(is_valid),
                "is_possible": bool(is_possible),
                "parsed_obj": parsed,
                "normalized_e164": formatted_e164,
                "international_format": formatted_intl,
                "country_code": region_code,
                "calling_code": calling_code,
                "sanitized": sanitized,
            }
        except phonenumbers.NumberParseException as exc:
            return {
                "valid": False,
                "is_possible": False,
                "error": f"Invalid phone number format: {exc}",
                "error_code": "INVALID_FORMAT",
                "normalized_e164": None,
                "international_format": None,
                "country_code": None,
                "calling_code": None,
                "sanitized": sanitized,
            }

    def analyze_sync(
        self,
        phone_input: str,
        default_region: str = "IN",
        community_spam_count: int = 0,
    ) -> PhoneIntelligenceResult:
        """
        Synchronous local Google libphonenumber analysis.
        """
        start_time = time.time()
        submitted = (phone_input or "").strip()[:30]
        norm = self.normalize_input(submitted, default_region)
        result = self._get_local_itu_baseline(norm, community_spam_count, submitted=submitted)
        result.latency_ms = round((time.time() - start_time) * 1000, 2)
        return result

    def _get_local_itu_baseline(
        self,
        norm: Dict[str, Any],
        spam_count: int = 0,
        submitted: Optional[str] = None,
    ) -> PhoneIntelligenceResult:
        """Extracts real metadata locally using Google `phonenumbers` without fabricating unavailable fields."""
        raw_submitted = submitted if submitted is not None else (norm.get("sanitized") or "")
        masked = mask_phone_number(norm.get("normalized_e164") or norm.get("sanitized") or raw_submitted)
        now_ts = datetime.utcnow().isoformat() + "Z"

        parsed = norm.get("parsed_obj")
        if not parsed:
            err_code = norm.get("error_code", "INVALID_FORMAT")
            err_msg = norm.get("error") or "The submitted input could not be parsed as a valid phone number."
            res = PhoneIntelligenceResult(
                valid=False,
                possible=False,
                is_possible=False,
                number_submitted=raw_submitted,
                normalized_e164=None,
                formatted_international=None,
                international_format=None,
                masked_number=masked,
                country_code=None,
                country_name="Not available",
                calling_code=None,
                carrier="Not available",
                line_type="Unknown",
                geographic_description="Not available",
                geographic_circle="Not available",
                time_zones=[],
                timezone="Not available",
                community_spam_reports=spam_count,
                source=GOOGLE_LIBPHONENUMBER_SOURCE,
                source_status=err_code,
                lookup_timestamp=now_ts,
                limitations_disclaimer=ACCURACY_AND_PRIVACY_DISCLAIMER,
                raw_provider_notes=err_msg,
                business_identity=None,
                business_verified=False,
            )
            self._apply_community_spam_status(res, spam_count)
            return res

        carrier_raw = carrier.name_for_number(parsed, "en")
        carrier_display = carrier_raw.strip() if carrier_raw and carrier_raw.strip() else "Not available"

        geo_raw = geocoder.description_for_number(parsed, "en")
        geo_display = geo_raw.strip() if geo_raw and geo_raw.strip() else "Not available"

        tz_list = [tz for tz in timezone.time_zones_for_number(parsed) if tz and tz != "Etc/Unknown"]
        tz_display = ", ".join(tz_list) if tz_list else "Not available"

        country_raw = geocoder.country_name_for_number(parsed, "en")
        country_display = country_raw.strip() if country_raw and country_raw.strip() else (norm.get("country_code") or "Not available")

        num_type = phonenumbers.number_type(parsed)
        type_map = {
            PhoneNumberType.MOBILE: "Mobile",
            PhoneNumberType.FIXED_LINE: "Fixed Line",
            PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
            PhoneNumberType.TOLL_FREE: "Toll-Free",
            PhoneNumberType.PREMIUM_RATE: "Premium Rate",
            PhoneNumberType.VOIP: "VoIP",
            PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
            PhoneNumberType.PAGER: "Pager",
            PhoneNumberType.UAN: "Universal Access Number",
            PhoneNumberType.VOICEMAIL: "Voicemail",
            PhoneNumberType.SHARED_COST: "Shared Cost",
            PhoneNumberType.UNKNOWN: "Unknown",
        }
        line_type_label = type_map.get(num_type, "Unknown")

        is_valid = bool(norm.get("valid"))
        is_possible = bool(norm.get("is_possible"))
        if is_valid:
            source_status = "SUCCESS"
            notes = "Parsed and validated locally using Google libphonenumber metadata."
        elif is_possible:
            source_status = "POSSIBLE_ONLY"
            notes = (
                "Number length is possible for the region, but it is NOT a valid assigned number pattern "
                "according to Google libphonenumber metadata."
            )
        else:
            source_status = "INVALID_NUMBER"
            notes = "Number does not match valid or possible patterns in Google libphonenumber metadata."

        intl_fmt = norm.get("international_format")
        result = PhoneIntelligenceResult(
            valid=is_valid,
            possible=is_possible,
            is_possible=is_possible,
            number_submitted=raw_submitted,
            normalized_e164=norm.get("normalized_e164"),
            formatted_international=intl_fmt,
            international_format=intl_fmt,
            masked_number=masked,
            country_code=norm.get("country_code"),
            country_name=country_display,
            calling_code=norm.get("calling_code"),
            carrier=carrier_display,
            line_type=line_type_label,
            geographic_description=geo_display,
            geographic_circle=geo_display,
            time_zones=tz_list,
            timezone=tz_display,
            community_spam_reports=spam_count,
            source=GOOGLE_LIBPHONENUMBER_SOURCE,
            source_status=source_status,
            lookup_timestamp=now_ts,
            limitations_disclaimer=ACCURACY_AND_PRIVACY_DISCLAIMER,
            raw_provider_notes=notes,
            business_identity=None,
            business_verified=False,
        )
        self._apply_community_spam_status(result, spam_count)
        return result

    async def lookup(
        self,
        phone_input: str,
        default_region: str = "IN",
        community_spam_count: int = 0,
    ) -> PhoneIntelligenceResult:
        """Async wrapper around local Google libphonenumber analysis (zero external HTTP calls)."""
        return self.analyze_sync(
            phone_input=phone_input,
            default_region=default_region,
            community_spam_count=community_spam_count,
        )

    def _apply_community_spam_status(self, result: PhoneIntelligenceResult, community_spam_count: int):
        """
        Reflects only verified community spam reports stored in OMNI Guard's local SpamReport table.
        Never classifies a number as dangerous merely because it is unfamiliar or invalid.
        """
        if community_spam_count > 0:
            result.risk_score = min(community_spam_count * 25, 95)
            result.reputation_status = "COMMUNITY_REPORTED"
            result.risk_tag = f"{community_spam_count} Community Spam Report(s) Recorded"
        elif not result.valid:
            result.risk_score = 0
            result.reputation_status = "UNVERIFIED_FORMAT"
            result.risk_tag = "Invalid or Unrecognized Number Format (No Spam Reports)"
        else:
            result.risk_score = 0
            result.reputation_status = "NO_REPORTS"
            result.risk_tag = "No Community Spam Reports"


# Global singleton instance
phone_intel_service = PhoneIntelligenceService()
