import os

DANGEROUS_EXTENSIONS = {".exe", ".bat", ".vbs", ".ps1", ".cmd", ".scr", ".js", ".iso"}

class RuleEngine:
    @staticmethod
    def evaluate_file(file_path: str) -> dict:
        _, ext = os.path.splitext(file_path.lower())
        file_name = os.path.basename(file_path)

        if ext in DANGEROUS_EXTENSIONS:
            return {
                "flagged": True,
                "risk": "HIGH",
                "reason": f"New executable or script file detected: '{file_name}'"
            }

        parts = file_name.split(".")
        if len(parts) > 2 and f".{parts[-1]}" in DANGEROUS_EXTENSIONS:
            return {
                "flagged": True,
                "risk": "CRITICAL",
                "reason": f"Double extension deception detected: '{file_name}'"
            }

        return {"flagged": False, "risk": "LOW", "reason": "Normal file"}