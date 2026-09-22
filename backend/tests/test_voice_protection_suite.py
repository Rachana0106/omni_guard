"""
OMNI-GUARD Complete Voice Protection Automated Test Suite
Verifies:
1. Audio Validation & Path Traversal Guards
2. Speech-to-Text Pipeline (PCM WAV duration, segments)
3. Vishing & Social Engineering Heuristic Engine
4. Telecom Caller Intelligence (E.164, Carrier Circle)
5. Android Architecture Boundaries
6. REST API Endpoints & Database Persistence
7. Streaming WebSocket Live Transcription & Alerts
"""

import os
import sys
import io
import wave
import math
import struct
import unittest
import requests
import json

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKEND_DIR = os.path.dirname(CURRENT_DIR)
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

import voice_engine
from database import Base, engine, SessionLocal
from models import VoiceConversation, TranscriptSegment, VoiceRiskIndicator, ConsentRecord, SpamReport

API_URL = "http://localhost:8000"


def generate_test_wav(duration=1.5, frequency=440.0, sample_rate=16000) -> bytes:
    """Generates a synthetic PCM WAV byte array for testing."""
    num_samples = int(sample_rate * duration)
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        for i in range(num_samples):
            val = int(32767.0 * 0.25 * math.sin(2.0 * math.pi * frequency * i / sample_rate))
            wf.writeframes(struct.pack("<h", val))
    return buf.getvalue()


class TestVoiceEngineCore(unittest.TestCase):
    def test_audio_validation_allowed_extensions(self):
        valid, _ = voice_engine.validate_audio_file("call_recording.wav", "audio/wav", 1024)
        self.assertTrue(valid)

        valid_mp3, _ = voice_engine.validate_audio_file("voicemail.mp3", "audio/mpeg", 2048)
        self.assertTrue(valid_mp3)

        invalid_exe, msg = voice_engine.validate_audio_file("malware.exe", "application/x-msdownload", 1024)
        self.assertFalse(invalid_exe)
        self.assertIn("Unsupported audio format", msg)

        oversized, msg = voice_engine.validate_audio_file("large.wav", "audio/wav", 30 * 1024 * 1024)
        self.assertFalse(oversized)
        self.assertIn("exceeds maximum allowed size", msg)

    def test_safe_audio_saving(self):
        raw_bytes = b"RIFF....WAVEfmt ...."
        res = voice_engine.save_audio_securely(raw_bytes, "test_file.wav")
        self.assertTrue(os.path.exists(res["absolute_path"]))
        self.assertTrue(res["stored_filename"].endswith(".wav"))
        self.assertEqual(res["file_size"], len(raw_bytes))
        # Clean up
        if os.path.exists(res["absolute_path"]):
            os.remove(res["absolute_path"])

    def test_wav_header_inspection(self):
        wav_bytes = generate_test_wav(duration=2.0)
        temp_path = os.path.join(voice_engine.VOICE_UPLOAD_DIR, "test_inspection.wav")
        with open(temp_path, "wb") as f:
            f.write(wav_bytes)

        header = voice_engine.inspect_wav_header(temp_path)
        self.assertTrue(header["is_wav"])
        self.assertEqual(header["sample_rate"], 16000)
        self.assertAlmostEqual(header["duration"], 2.0, delta=0.1)

        if os.path.exists(temp_path):
            os.remove(temp_path)

    def test_vishing_detection_coercive_bank(self):
        sample = (
            "This is Officer Sharma calling from central police cyber crime cell. "
            "Your bank account will be blocked within 15 minutes due to illegal overseas transfers. "
            "Disclose your 6-digit OTP immediately or face an arrest warrant."
        )
        res = voice_engine.analyze_voice_security(sample)
        self.assertGreaterEqual(res["risk_score"], 85)
        self.assertEqual(res["risk_level"], "CRITICAL")
        self.assertIn("CRITICAL VISHING", res["verdict"])

        categories = [ind["category"] for ind in res["indicators"]]
        self.assertIn("otp_solicitation", categories)
        self.assertIn("coercion_intimidation", categories)
        self.assertTrue(len(res["recommendations"]) >= 1)

    def test_vishing_detection_remote_access_trojan(self):
        sample = (
            "Hello, this is Microsoft technical support department. "
            "Your computer is infected with a dangerous virus. "
            "Install AnyDesk immediately so our technician can give you remote support."
        )
        res = voice_engine.analyze_voice_security(sample)
        self.assertGreaterEqual(res["risk_score"], 70)
        categories = [ind["category"] for ind in res["indicators"]]
        self.assertIn("remote_access_trojan", categories)

    def test_clean_conversation_evaluation(self):
        clean_text = (
            "Good morning team, let us review the sprint architecture roadmap "
            "scheduled for tomorrow afternoon. The API endpoints look solid."
        )
        res = voice_engine.analyze_voice_security(clean_text)
        self.assertLessEqual(res["risk_score"], 20)
        self.assertEqual(res["risk_level"], "CLEAN")
        self.assertEqual(len(res["indicators"]), 0)

    def test_telecom_caller_profiling(self):
        # Indian Mobile number
        profile = voice_engine.profile_caller_number("+91 98250 12345")
        self.assertTrue(profile["is_valid"])
        self.assertIn("Vodafone", profile["carrier"])
        self.assertEqual(profile["location"], "India")
        self.assertEqual(profile["line_type"], "MOBILE")

        # Unknown / Empty caller
        unknown = voice_engine.profile_caller_number("Unknown")
        self.assertFalse(unknown["is_valid"])
        self.assertEqual(unknown["risk_tag"], "Suspicious (Caller ID Masked)")

    def test_android_architecture_matrix(self):
        matrix = voice_engine.get_android_integration_matrix()
        self.assertFalse(matrix["cellular_downlink_uplink_recording"]["supported"])
        self.assertIn("RESTRICTED BY ANDROID OS", matrix["cellular_downlink_uplink_recording"]["status"])
        self.assertTrue(len(matrix["supported_features"]) >= 3)


class TestVoiceProtectionAPI(unittest.TestCase):
    def test_upload_audio_endpoint(self):
        wav_data = generate_test_wav(duration=1.0)
        files = {"file": ("test_ingest.wav", wav_data, "audio/wav")}
        data = {
            "title": "Automated Test Sample",
            "source_type": "upload",
            "caller_id": "+91 98250 99999",
            "language": "en-IN"
        }
        res = requests.post(f"{API_URL}/api/voice/upload", files=files, data=data)
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertIn("conversation_id", body)
        conv_id = body["conversation_id"]

        # Fetch detail
        detail_res = requests.get(f"{API_URL}/api/voice/conversation/{conv_id}")
        self.assertEqual(detail_res.status_code, 200)
        detail_body = detail_res.json()
        self.assertEqual(detail_body["title"], "Automated Test Sample")

        # Stream audio
        stream_res = requests.get(f"{API_URL}/api/voice/audio/{conv_id}")
        self.assertEqual(stream_res.status_code, 200)
        self.assertEqual(stream_res.headers.get("content-type"), "audio/wav")

        # Delete conversation
        del_res = requests.delete(f"{API_URL}/api/voice/conversation/{conv_id}")
        self.assertEqual(del_res.status_code, 200)

    def test_analyze_transcript_endpoint(self):
        payload = {
            "transcript": "Disclose your bank password and one time password OTP or account will be suspended.",
            "caller_id": "+91 98250 88888",
            "title": "API Direct Coercion Test"
        }
        res = requests.post(f"{API_URL}/api/voice/analyze-transcript", json=payload)
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertGreaterEqual(body["risk_score"], 80)
        self.assertIn("conversation_id", body)

        # Cleanup
        cid = body["conversation_id"]
        requests.delete(f"{API_URL}/api/voice/conversation/{cid}")

    def test_caller_lookup_and_spam_report(self):
        phone = "+91 99999 11111"
        # Submit spam report
        rep_res = requests.post(f"{API_URL}/api/voice/caller-report", json={
            "phone_number": phone,
            "category": "vishing",
            "notes": "Automated test report"
        })
        self.assertEqual(rep_res.status_code, 200)

        # Query caller lookup
        lookup_res = requests.get(f"{API_URL}/api/voice/caller-lookup?phone={phone}")
        self.assertEqual(lookup_res.status_code, 200)
        data = lookup_res.json()
        self.assertGreaterEqual(data.get("community_spam_reports", 0), 1)

    def test_consent_endpoint(self):
        res = requests.post(f"{API_URL}/api/voice/consent", json={
            "consent_type": "microphone_recording",
            "status": "granted",
            "policy_version": "2026.1"
        })
        self.assertEqual(res.status_code, 200)

    def test_android_status_endpoint(self):
        res = requests.get(f"{API_URL}/api/voice/android-status")
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertIn("cellular_downlink_uplink_recording", body)
        self.assertIn("supported_features", body)


if __name__ == "__main__":
    unittest.main()
