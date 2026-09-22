import requests

class OllamaProvider:
    def __init__(self, endpoint: str, model: str):
        self.endpoint = endpoint
        self.model = model

    def analyze(self, prompt: str, system_prompt: str) -> str:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": prompt}
            ],
            "stream": False
        }
        res = requests.post(self.endpoint, json=payload, timeout=8)
        res.raise_for_status()
        return res.json()["message"]["content"]