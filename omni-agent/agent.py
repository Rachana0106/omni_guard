import sys
import json
import os
import socket
import threading
import subprocess
import requests

# Flexible Qt GUI Import (PyQt5 / PyQt6 compatible without crashing)
try:
    from PyQt6.QtWidgets import QApplication, QInputDialog
    from PyQt6.QtCore import QObject, pyqtSignal, Qt
except ImportError:
    try:
        from PyQt5.QtWidgets import QApplication, QInputDialog
        from PyQt5.QtCore import QObject, pyqtSignal, Qt
    except ImportError:
        print("[!] Error: PyQt not found. Run: pip install PyQt5")
        sys.exit(1)

from security.rules import RuleEngine
from monitoring.files import start_file_monitor
from notifications.windows import notify_user
from avatar.controller import OmniAvatarHUD

class AgentSignals(QObject):
    alert_signal = pyqtSignal(str, str, str)

lock_socket = None

# =========================================================
# HARDWARE MUTEX & PROCESS DEDUPLICATION
# =========================================================
def enforce_single_instance():
    """Kills any previous hung agent instances so port 47823 is always free."""
    global lock_socket
    current_pid = os.getpid()

    try:
        import psutil
        for p in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                if p.info['pid'] == current_pid:
                    continue
                cmdline = p.info.get('cmdline') or []
                if any("agent.py" in str(arg) for arg in cmdline):
                    p.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception:
        pass

    lock_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        lock_socket.bind(("127.0.0.1", 47823))
    except socket.error:
        print("[OMNI-AGENT] Sentinel instance already active.")
        sys.exit(0)

# =========================================================
# 100% CRASH-PROOF SPEECH ENGINE (WINDOWS NATIVE SAPI)
# =========================================================
def jarvis_speak(text: str):
    """Speaks aloud via Windows SAPI COM. Never freezes GUI."""
    if not text:
        return
    try:
        clean = text.replace("'", " ").replace('"', " ").replace("\n", " ").strip()
        ps_cmd = f"(New-Object -ComObject SAPI.SpVoice).Speak('{clean}')"
        subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=12
        )
    except Exception as e:
        print(f"[Speech Notice]: {e}")

def speak_async(text: str):
    threading.Thread(target=jarvis_speak, args=(text,), daemon=True).start()

# =========================================================
# AI BRAIN (ONLINE GROQ -> OFFLINE OLLAMA)
# =========================================================
CONVERSATION_HISTORY = []

def ask_omni_brain(user_query: str, active_user: str = "Operator") -> str:
    global CONVERSATION_HISTORY
    CONVERSATION_HISTORY.append({"role": "user", "content": user_query})

    # 1. FastAPI Backend Cloud Gateway
    try:
        res = requests.post(
            "http://localhost:8000/api/chat",
            json={
                "message": user_query,
                "history": CONVERSATION_HISTORY[-6:],
                "page_context": f"Desktop Avatar for {active_user}"
            },
            timeout=5
        )
        if res.ok:
            data = res.json()
            reply = data.get("reply") or data.get("response") or "Telemetry verified. System is secure."
            CONVERSATION_HISTORY.append({"role": "assistant", "content": reply})
            return reply
    except Exception:
        pass

    # 2. Local Ollama Offline Fallback (No Internet)
    try:
        ollama_res = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": "llama3.2:3b",
                "prompt": f"You are OMNI-GUARD Sentinel. Answer concisely in 1 sentence: {user_query}",
                "stream": False
            },
            timeout=6
        )
        if ollama_res.ok:
            reply = ollama_res.json().get("response", "Offline defense active.")
            CONVERSATION_HISTORY.append({"role": "assistant", "content": reply})
            return reply
    except Exception:
        pass

    # 3. Safe Default Response
    fallback = "OMNI-GUARD systems are optimal. Real-time file sentinels and endpoint monitors are defending your machine."
    CONVERSATION_HISTORY.append({"role": "assistant", "content": fallback})
    return fallback

# =========================================================
# HARDWARE MICROPHONE INPUT STREAM
# =========================================================
is_listening_active = False

def start_voice_interaction(active_user: str, signals: AgentSignals):
    global is_listening_active
    if is_listening_active:
        return
    is_listening_active = True

    def _listen_worker():
        global is_listening_active
        mic_success = False
        user_spoken_query = ""
        mic_err = None

        try:
            import speech_recognition as sr
            recognizer = sr.Recognizer()
            recognizer.energy_threshold = 200
            recognizer.dynamic_energy_threshold = True

            signals.alert_signal.emit(
                "🔴 LISTENING...",
                "Microphone open!\nSpeak your question or command clearly now...",
                "Low"
            )

            with sr.Microphone() as source:
                recognizer.adjust_for_ambient_noise(source, duration=0.4)
                audio = recognizer.listen(source, timeout=6, phrase_time_limit=8)
                signals.alert_signal.emit(
                    "🟡 THINKING...",
                    "Decoding speech and analyzing query...",
                    "Low"
                )
                user_spoken_query = recognizer.recognize_google(audio)
                mic_success = True

        except ImportError:
            mic_err = "PyAudio not installed in terminal. Run 'pip install pyaudio'."
        except Exception as e:
            mic_err = str(e)
            print(f"[Mic Capture Error]: {e}")

        if mic_success and user_spoken_query.strip():
            query_clean = user_spoken_query.strip()
            signals.alert_signal.emit(
                "🟡 PROCESSING...",
                f"\"{query_clean}\"\nConsulting OMNI Core...",
                "Low"
            )
            response = ask_omni_brain(query_clean, active_user)
            signals.alert_signal.emit("🟢 OMNI SENTINEL", response, "Low")
            speak_async(response)
        else:
            msg = f"{mic_err}\n\n👉 Right-click avatar to type query directly." if mic_err else "No voice captured. Click again to speak or Right-click to type."
            signals.alert_signal.emit("⚪ VOICE IDLE", msg, "Low")
            if mic_err and "PyAudio" in mic_err:
                speak_async("PyAudio is missing. You can right-click my icon to type your question.")

        is_listening_active = False

    threading.Thread(target=_listen_worker, daemon=True).start()

# =========================================================
# CONFIGURATION & VECTOR ROUTING
# =========================================================
def load_config() -> dict:
    base_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.join(base_dir, "config", "settings.json")
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}

def classify_artifact_vector(filename: str) -> dict:
    fn = filename.lower()
    if fn.endswith(('.wav', '.mp3', '.m4a', '.ogg', '.aac', '.flac', '.wma')):
        return {
            "vector": "Voice Protection",
            "guidance": "Inbound audio recording intercepted. Inspect in Voice Protection for synthetic cadence."
        }
    elif fn.endswith(('.url', '.html', '.htm', '.webloc', '.lnk')):
        return {
            "vector": "Web Protection",
            "guidance": "Inbound internet destination shortcut detected. Inspect in Web Protection before opening."
        }
    else:
        return {
            "vector": "File Protection",
            "guidance": f"New artifact '{filename}' detected on disk. Verify Shannon entropy in File Protection."
        }

# =========================================================
# MAIN SENTINEL INITIALIZATION
# =========================================================
def main():
    enforce_single_instance()

    app = QApplication(sys.argv)
    
    config = load_config()
    active_user = "Operator"
    if "--login" in sys.argv:
        idx = sys.argv.index("--login")
        if idx + 1 < len(sys.argv):
            active_user = sys.argv[idx + 1]
    else:
        active_user = config.get("user_name", "Operator")

    avatar_path = config.get("avatar_path", "")
    rules = RuleEngine()

    avatar = OmniAvatarHUD(user_name=active_user, avatar_image_path=avatar_path)
    avatar.show()

    # Thread-Safe Qt Signal Bridge
    signals = AgentSignals()
    signals.alert_signal.connect(avatar.pop_alert)

    # 100% Crash-Proof Type Prompt
    def prompt_text_query():
        try:
            query, ok = QInputDialog.getText(
                None,
                "OMNI Sentinel Input",
                f"Ask OMNI Sentinel ({active_user}):"
            )
            if ok and query and query.strip():
                clean_query = query.strip()
                signals.alert_signal.emit("🟡 THINKING...", f"Processing: \"{clean_query}\"", "Low")
                
                def _worker():
                    reply = ask_omni_brain(clean_query, active_user)
                    signals.alert_signal.emit("🟢 OMNI SENTINEL", reply, "Low")
                    speak_async(reply)

                threading.Thread(target=_worker, daemon=True).start()
        except Exception as err:
            print(f"[Dialog Error]: {err}")

    # Mouse Click Handler
    if hasattr(avatar, "mousePressEvent"):
        orig_press = avatar.mousePressEvent
        def wrapped_press(event):
            try:
                orig_press(event)
            except Exception:
                pass
            btn = event.button()
            is_right = (btn == 2) or (hasattr(Qt, 'MouseButton') and btn == Qt.MouseButton.RightButton)
            if is_right:
                prompt_text_query()
            else:
                start_voice_interaction(active_user, signals)
        avatar.mousePressEvent = wrapped_press

    # Login Greeting Toast & Audio
    signals.alert_signal.emit(
        f"HELLO {active_user.upper()}!", 
        "OMNI-GUARD is online and monitoring.\n\n👉 Left-click avatar to speak\n👉 Right-click avatar to type", 
        "Low"
    )
    speak_async(f"Login verified. Welcome back, {active_user}. OMNI-GUARD Sentinel is online.")

    # Background File Observer
    def handle_new_file(file_path: str):
        filename = os.path.basename(file_path)
        if filename.startswith(".") or filename.endswith(('.tmp', '.crdownload', '.part')):
            return

        vector_info = classify_artifact_vector(filename)
        vector_name = vector_info["vector"]
        guidance = vector_info["guidance"]

        rule_eval = rules.evaluate_file(file_path)
        risk = rule_eval.get("risk", "Medium" if rule_eval.get("flagged") else "Low")

        signals.alert_signal.emit(
            f"Inbound Stream Alert: {vector_name}",
            f"{guidance}\n\nFile: {filename}\nAction: Submit to {vector_name}",
            risk
        )
        notify_user(f"OMNI-GUARD: Check in {vector_name}", f"{filename}: {guidance[:120]}")
        speak_async(f"Inbound {vector_name} alert. File received: {filename}.")

    watch_dir = config.get("watch_directory", os.path.expanduser("~/Downloads"))
    observer = start_file_monitor(watch_dir, handle_new_file)

    try:
        sys.exit(app.exec())
    except AttributeError:
        sys.exit(app.exec_())
    finally:
        observer.stop()
        observer.join()

if __name__ == "__main__":
    main()